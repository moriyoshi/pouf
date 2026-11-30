// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package gvnicvfio

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	"pouf/internal/gce/gvnic"
	"pouf/internal/vfiouser"
)

var errBackpressure = errors.New("gVNIC packet stream is full")

type irqSink struct{ relay *vfiouser.IRQRelay }

func (s irqSink) Notify(v uint32) { s.relay.Notify(uint16(v)) }
func (s irqSink) ResetPending()   { s.relay.ResetPending() }

type networkDevice interface {
	receiveEpoch([]byte, *packetBackend, uint64) (bool, bool, error)
	PumpTX() error
	StatsSchedule() (uint64, gvnic.StatsToken)
	RefreshStatsIfCurrent(gvnic.StatsToken) error
}

type packetBackend struct {
	ctx     context.Context
	cancel  context.CancelFunc
	conn    net.Conn
	peer    *vfiouser.Peer
	irq     *vfiouser.IRQRelay
	regs    networkDevice
	tx      chan []byte
	wg      sync.WaitGroup
	mu      sync.Mutex
	failure error
	onTX    func(uint32)
	rxEpoch atomic.Uint64
}

func newPacketBackend(ctx context.Context, conn net.Conn, peer *vfiouser.Peer, irq *vfiouser.IRQRelay) *packetBackend {
	ctx, cancel := context.WithCancel(ctx)
	return &packetBackend{ctx: ctx, cancel: cancel, conn: conn, peer: peer, irq: irq, tx: make(chan []byte, 64)}
}
func (b *packetBackend) SendPacket(frame []byte) error {
	if len(frame) < 14 || len(frame) > 65535 {
		return unix.EINVAL
	}
	if err := b.ctx.Err(); err != nil {
		return err
	}
	data := append([]byte(nil), frame...)
	select {
	case <-b.ctx.Done():
		return b.ctx.Err()
	case b.tx <- data:
		return nil
	default:
		return errBackpressure
	}
}

// SendPacketOnQueue records only frames accepted by the bounded stream queue.
// The optional observer must not block or reenter the device.
func (b *packetBackend) SendPacketOnQueue(queue uint32, frame []byte) error {
	if err := b.SendPacket(frame); err != nil {
		return err
	}
	if b.onTX != nil {
		b.onTX(queue)
	}
	return nil
}

// DiscardPendingPackets drops frames not yet taken by the stream worker.
// A frame already taken by that worker is in flight and may still be sent.
// The caller must serialize this with SendPacket, as RegisterRegion does.
func (b *packetBackend) DiscardPendingPackets() {
	b.rxEpoch.Add(1)
	// Wake an idle first-byte read so it can observe the new epoch. A
	// timeout during a partial frame is resumed without losing framing.
	_ = b.conn.SetReadDeadline(time.Now())
	for {
		select {
		case <-b.tx:
		default:
			return
		}
	}
}
func (b *packetBackend) fail(err error) {
	b.mu.Lock()
	if b.failure == nil {
		b.failure = err
	}
	b.mu.Unlock()
	b.cancel()
	_ = b.conn.Close()
	_ = b.peer.Close()
}
func (b *packetBackend) Err() error { b.mu.Lock(); defer b.mu.Unlock(); return b.failure }
func (b *packetBackend) start(regs networkDevice) {
	b.regs = regs
	b.wg.Add(3)
	go func() { defer b.wg.Done(); b.readLoop() }()
	go func() { defer b.wg.Done(); b.writeLoop() }()
	go func() { defer b.wg.Done(); b.statsLoop() }()
}
func (b *packetBackend) Close() { b.cancel(); _ = b.conn.Close(); b.wg.Wait() }
func (b *packetBackend) readLoop() {
	for {
		frame, epoch, err := b.readFrame()
		if err != nil {
			if b.ctx.Err() == nil {
				b.fail(err)
			}
			return
		}
		accepted, stale, err := b.regs.receiveEpoch(frame, b, epoch)
		if irqErr := b.irq.Err(); irqErr != nil {
			b.fail(fmt.Errorf("gVNIC IRQ: %w", irqErr))
			return
		}
		if stale {
			continue
		}
		if !accepted && (errors.Is(err, gvnic.ErrNoRXQueue) || errors.Is(err, gvnic.ErrNoReceiveBuffer) || errors.Is(err, gvnic.ErrCompletionPending)) {
			continue
		}
		if err != nil {
			b.fail(fmt.Errorf("gVNIC receive: %w", err))
			return
		}
	}
}

// readResetAwareFull preserves partially read frames when reset wakes a read
// via its deadline. The read worker clears reset-induced deadlines.
func (b *packetBackend) readResetAwareFull(dst []byte) error {
	for len(dst) != 0 {
		n, err := b.conn.Read(dst)
		if n < 0 || n > len(dst) {
			return io.ErrUnexpectedEOF
		}
		dst = dst[n:]
		if len(dst) == 0 {
			return nil
		}
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() && b.ctx.Err() == nil {
				if err := b.conn.SetReadDeadline(time.Time{}); err != nil {
					return err
				}
				continue
			}
			return err
		}
		if n == 0 {
			return io.ErrNoProgress
		}
	}
	return nil
}

func (b *packetBackend) readFrame() ([]byte, uint64, error) {
	var header [4]byte
	// Take a new snapshot after every reset-induced wakeup. If reset races
	// a successful first-byte read, conservatively retain the old epoch.
	var epoch uint64
	for {
		before := b.rxEpoch.Load()
		n, err := b.conn.Read(header[:1])
		if n == 1 {
			after := b.rxEpoch.Load()
			epoch = after
			if before != after {
				epoch = before
			}
			break
		}
		if n != 0 {
			return nil, 0, io.ErrUnexpectedEOF
		}
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() && b.ctx.Err() == nil {
				if err := b.conn.SetReadDeadline(time.Time{}); err != nil {
					return nil, 0, err
				}
				continue
			}
			return nil, 0, err
		}
		return nil, 0, io.ErrNoProgress
	}
	if err := b.readResetAwareFull(header[1:]); err != nil {
		return nil, 0, fmt.Errorf("gVNIC network header: %w", err)
	}
	n := binary.BigEndian.Uint32(header[:])
	if n < 14 || n > 65535 {
		return nil, 0, fmt.Errorf("invalid gVNIC frame length %d", n)
	}
	frame := make([]byte, int(n))
	if err := b.readResetAwareFull(frame); err != nil {
		return nil, 0, fmt.Errorf("gVNIC network body: %w", err)
	}
	return frame, epoch, nil
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if n < 0 || n > len(data) {
			return io.ErrShortWrite
		}
		data = data[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
func (b *packetBackend) writeLoop() {
	for {
		select {
		case <-b.ctx.Done():
			return
		case frame := <-b.tx:
			var header [4]byte
			binary.BigEndian.PutUint32(header[:], uint32(len(frame)))
			if err := writeAll(b.conn, header[:]); err != nil {
				if b.ctx.Err() == nil {
					b.fail(err)
				}
				return
			}
			if err := writeAll(b.conn, frame); err != nil {
				if b.ctx.Err() == nil {
					b.fail(err)
				}
				return
			}
			if err := b.regs.PumpTX(); err != nil && !errors.Is(err, gvnic.ErrNoTXQueue) && !errors.Is(err, errBackpressure) {
				b.fail(fmt.Errorf("gVNIC TX: %w", err))
				return
			}
			if err := b.irq.Err(); err != nil {
				b.fail(fmt.Errorf("gVNIC IRQ: %w", err))
				return
			}
		}
	}
}

// This experimental timer uses host time; it is not paused with virtual time.
func (b *packetBackend) statsLoop() {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	var next time.Time
	var old uint64
	var previous gvnic.StatsToken
	for {
		select {
		case <-b.ctx.Done():
			return
		case now := <-ticker.C:
			period, token := b.regs.StatsSchedule()
			if period != old || token != previous {
				old = period
				previous = token
				next = time.Time{}
			}
			if period == 0 {
				continue
			}
			if next.IsZero() {
				next = now.Add(time.Duration(period) * time.Millisecond)
				continue
			}
			if !now.Before(next) {
				if err := b.regs.RefreshStatsIfCurrent(token); err != nil {
					b.fail(fmt.Errorf("gVNIC statistics: %w", err))
					return
				}
				next = now.Add(time.Duration(period) * time.Millisecond)
			}
		}
	}
}
