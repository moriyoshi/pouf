// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package enavfio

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
	"pouf/internal/nitro/ena"
	"pouf/internal/vfiouser"
)

var errNetworkBackpressure = errors.New("ENA network transmit queue full")

// packetBackend bridges the same big-endian length-prefixed Ethernet stream
// used by the isolated network. SendPacket never blocks under the ENA lock.
// A failed stream operation closes the peer so the owner stops device DMA.
type packetBackend struct {
	ctx     context.Context
	cancel  context.CancelFunc
	conn    net.Conn
	peer    *vfiouser.Peer
	regs    *RegisterRegion
	irq     *vfiouser.IRQRelay
	tx      chan []byte
	wg      sync.WaitGroup
	mu      sync.Mutex
	failure error
	rxEpoch atomic.Uint64
}

func newPacketBackend(ctx context.Context, conn net.Conn, peer *vfiouser.Peer, irq *vfiouser.IRQRelay) *packetBackend {
	ctx, cancel := context.WithCancel(ctx)
	return &packetBackend{ctx: ctx, cancel: cancel, conn: conn, peer: peer, irq: irq, tx: make(chan []byte, 64)}
}
func (b *packetBackend) SendPacket(packet []byte) error {
	if len(packet) < 14 || len(packet) > 65535 {
		return unix.EINVAL
	}
	if err := b.ctx.Err(); err != nil {
		return err
	}
	copyOfPacket := append([]byte(nil), packet...)
	select {
	case <-b.ctx.Done():
		return b.ctx.Err()
	case b.tx <- copyOfPacket:
		return nil
	default:
		return errNetworkBackpressure
	}
}

// DiscardPendingPackets drops frames not yet taken by the stream worker. A
// frame already taken is in flight and may still be sent. The caller must
// serialize this with device packet submissions through RegisterRegion.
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
func (b *packetBackend) start(regs *RegisterRegion) {
	b.regs = regs
	b.wg.Add(3)
	go func() { defer b.wg.Done(); b.readLoop() }()
	go func() { defer b.wg.Done(); b.writeLoop() }()
	go func() { defer b.wg.Done(); b.timerLoop() }()
}
func (b *packetBackend) Close() {
	b.cancel()
	_ = b.conn.Close()
	b.wg.Wait()
}
func (b *packetBackend) readLoop() {
	for {
		frame, epoch, err := b.readFrame()
		if err != nil {
			if b.ctx.Err() == nil {
				b.fail(err)
			}
			return
		}
		_, accepted, stale, err := b.regs.receiveAutoEpoch(frame, b, epoch)
		if irqErr := b.irq.Err(); irqErr != nil {
			b.fail(fmt.Errorf("ENA IRQ: %w", irqErr))
			return
		}
		if stale {
			continue
		}
		// Ethernet can be dropped while the guest has no available receive
		// buffers. Ambiguous DMA failures are never retried or ignored.
		if !accepted && (errors.Is(err, ena.ErrRegister) || errors.Is(err, ena.ErrNoReceiveBuffer) || errors.Is(err, ena.ErrCompletionPending)) {
			continue
		}
		if err != nil {
			b.fail(fmt.Errorf("ENA receive: %w", err))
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
		return nil, 0, fmt.Errorf("ENA network header: %w", err)
	}
	n := binary.BigEndian.Uint32(header[:])
	if n < 14 || n > 65535 {
		return nil, 0, fmt.Errorf("invalid ENA frame length %d", n)
	}
	frame := make([]byte, int(n))
	if err := b.readResetAwareFull(frame); err != nil {
		return nil, 0, fmt.Errorf("ENA network body: %w", err)
	}
	return frame, epoch, nil
}

func (b *packetBackend) writeLoop() {
	for {
		select {
		case <-b.ctx.Done():
			return
		case frame := <-b.tx:
			var header [4]byte
			binary.BigEndian.PutUint32(header[:], uint32(len(frame)))
			if err := writeNetworkBytes(b.conn, header[:]); err != nil {
				if b.ctx.Err() == nil {
					b.fail(fmt.Errorf("write network frame header: %w", err))
				}
				return
			}
			if err := writeNetworkBytes(b.conn, frame); err != nil {
				if b.ctx.Err() == nil {
					b.fail(fmt.Errorf("write network frame: %w", err))
				}
				return
			}
			if err := b.regs.PumpTX(); err != nil && !errors.Is(err, errNetworkBackpressure) {
				b.fail(fmt.Errorf("ENA transmit: %w", err))
				return
			}
			if err := b.irq.Err(); err != nil {
				b.fail(fmt.Errorf("ENA IRQ: %w", err))
				return
			}
		}
	}
}
func (b *packetBackend) timerLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-b.ctx.Done():
			return
		case <-ticker.C:
			if err := b.regs.KeepAliveTick(); err != nil {
				b.fail(fmt.Errorf("ENA keepalive: %w", err))
				return
			}
			if err := b.irq.Err(); err != nil {
				b.fail(fmt.Errorf("ENA IRQ: %w", err))
				return
			}
		}
	}
}
func writeNetworkBytes(w io.Writer, data []byte) error {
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
