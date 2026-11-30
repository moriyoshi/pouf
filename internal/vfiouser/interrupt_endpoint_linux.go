// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package vfiouser

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"golang.org/x/sys/unix"
)

// InterruptEndpoint is an experimental PCI MSI or MSI-X endpoint. A
// VM owner must program its MSI route and synchronize route changes with
// Signal. Signal returns ENXIO until the client assigns an eventfd; it does
// not queue an interrupt for a later, potentially different route. It does not
// supply SynIC acknowledgement, guest memory, or a device scheduler.
type InterruptEndpoint struct {
	mu     sync.Mutex
	irq    *IRQSet
	index  uint32
	count  uint32
	closed bool
}

// MSIXInterruptBARSize is the BAR size used by the experimental endpoint.
const MSIXInterruptBARSize = 0x4000

func NewInterruptEndpoint() (*InterruptEndpoint, error) {
	irq, err := NewIRQSet(1, 1)
	if err != nil {
		return nil, err
	}
	return &InterruptEndpoint{irq: irq, index: 1, count: 1}, nil
}

// NewMSIXInterruptEndpoint creates an experimental endpoint with up to 512
// independently routed vectors. The QEMU vfio-user client owns MSI-X table
// masking; callers must coordinate programming, reset and shutdown.
func NewMSIXInterruptEndpoint(count uint32) (*InterruptEndpoint, error) {
	if count == 0 || count > 512 {
		return nil, unix.EINVAL
	}
	irq, err := NewIRQSet(2, count)
	if err != nil {
		return nil, err
	}
	return &InterruptEndpoint{irq: irq, index: 2, count: count}, nil
}

// Signal may be called concurrently with Serve and Close. The caller must
// serialize it with PCI route changes and prevent stale in-flight signals.
func (e *InterruptEndpoint) Signal() error {
	return e.SignalVector(0)
}

// SignalVector signals an already assigned MSI-X vector (or MSI vector zero).
func (e *InterruptEndpoint) SignalVector(vector uint32) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return ErrClosed
	}
	return e.irq.Signal(vector)
}

func (e *InterruptEndpoint) configure(m Message) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return ErrClosed
	}
	return e.irq.Configure(m)
}

func (e *InterruptEndpoint) reset() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return ErrClosed
	}
	var data [20]byte
	binary.LittleEndian.PutUint32(data[:], uint32(len(data)))
	binary.LittleEndian.PutUint32(data[4:], 0x21) // trigger, no data
	binary.LittleEndian.PutUint32(data[8:], e.index)
	return e.irq.Configure(Message{Data: data[:]})
}

// Close invalidates future signals and releases owned eventfds.
func (e *InterruptEndpoint) Close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.closed {
		e.closed = true
		e.irq.Close()
	}
}

// Serve owns peer for one connection. This is not a Hyper-V PCI or VMBus
// device. The VM
// owner must stop signaling before changing routes, resetting, or shutting
// down. DMA mappings are tracked only to satisfy the vfio-user client.
func (e *InterruptEndpoint) Serve(ctx context.Context, peer *Peer) error {
	if e == nil || ctx == nil || peer == nil {
		return unix.EINVAL
	}
	defer e.Close()
	defer peer.Close()
	if err := peer.EnableRequestBackpressure(); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { peer.Close() })
	defer stop()
	limits, dmaPeer, err := NegotiateServerWithDMA(ctx, peer)
	if err != nil {
		return err
	}
	if dmaPeer != peer {
		defer dmaPeer.Close()
	}
	space, err := NewDMASpace(ctx, dmaPeer, limits.MaxDataTransfer)
	if err != nil {
		return err
	}
	defer func() { peer.Close(); dmaPeer.Close(); space.Close(context.Background()) }()
	le := binary.LittleEndian
	var config [256]byte
	le.PutUint16(config[:], 0x1b36)
	le.PutUint16(config[2:], 0xf00d)
	config[0x0b] = 0xff                                   // Vendor-specific diagnostic function.
	config[6], config[0x34], config[0x50] = 0x10, 0x50, 5 // MSI capability.
	var bar [MSIXInterruptBARSize]byte
	initMSIX := func() {
		clear(bar[:])
		for i := uint32(0); i < e.count; i++ {
			bar[i*16+12] = 1
		}
		config[0x50] = 0x11
		le.PutUint16(config[0x52:], uint16(e.count-1))
		le.PutUint32(config[0x54:], 0)      // Table in BAR0.
		le.PutUint32(config[0x58:], 0x2000) // Pending-bit array in BAR0.
	}
	if e.index == 2 {
		initMSIX()
	}
	for {
		m, err := peer.Receive(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		var reply []byte
		var requestErr error
		b := m.Data
		if len(m.FDs) != 0 && m.Command != 2 && m.Command != 8 {
			requestErr = unix.EINVAL
		} else {
			switch m.Command {
			case 2:
				requestErr = space.Map(m)
			case 3:
				reply, requestErr = space.Unmap(ctx, m)
			case 4:
				if len(b) != 16 || le.Uint32(b) < 16 {
					requestErr = unix.EINVAL
					break
				}
				reply = make([]byte, 16)
				le.PutUint32(reply, 16)
				le.PutUint32(reply[4:], 3)
				le.PutUint32(reply[8:], 9)
				le.PutUint32(reply[12:], 5)
			case 5:
				if len(b) != 32 || le.Uint32(b) < 32 || le.Uint32(b[8:]) >= 9 {
					requestErr = unix.EINVAL
					break
				}
				reply = make([]byte, 32)
				le.PutUint32(reply, 32)
				index := le.Uint32(b[8:])
				le.PutUint32(reply[8:], index)
				if index == 7 {
					le.PutUint32(reply[4:], 3)
					le.PutUint64(reply[16:], uint64(len(config)))
				} else if index == 0 && e.index == 2 {
					le.PutUint32(reply[4:], 3)
					le.PutUint64(reply[16:], uint64(len(bar)))
				}
			case 7:
				if len(b) != 16 || le.Uint32(b) < 16 || le.Uint32(b[8:]) >= 5 {
					requestErr = unix.EINVAL
					break
				}
				reply = make([]byte, 16)
				le.PutUint32(reply, 16)
				index := le.Uint32(b[8:])
				le.PutUint32(reply[8:], index)
				if index == e.index {
					le.PutUint32(reply[4:], 1)
					le.PutUint32(reply[12:], e.count)
				}
			case 8:
				requestErr = e.configure(m)
			case 9, 10:
				if len(b) < 16 {
					requestErr = unix.EINVAL
					break
				}
				off, index, size := le.Uint64(b), le.Uint32(b[8:]), le.Uint32(b[12:])
				if index == 0 && e.index == 2 {
					if size == 0 || off > uint64(len(bar)) || uint64(size) > uint64(len(bar))-off || (m.Command == 9 && len(b) != 16) || (m.Command == 10 && uint64(len(b)) != 16+uint64(size)) {
						requestErr = unix.EINVAL
						break
					}
					reply = append(reply, b[:16]...)
					if m.Command == 9 {
						reply = append(reply, bar[off:off+uint64(size)]...)
					} else if off < 0x2000 && uint64(size) <= 0x2000-off {
						copy(bar[off:], b[16:])
					}
					break
				}
				if index != 7 || size == 0 || off > uint64(len(config)) || uint64(size) > uint64(len(config))-off || (m.Command == 9 && len(b) != 16) || (m.Command == 10 && uint64(len(b)) != 16+uint64(size)) {
					requestErr = unix.EINVAL
					break
				}
				reply = append(reply, b[:16]...)
				if m.Command == 9 {
					reply = append(reply, config[off:off+uint64(size)]...)
				} else {
					// The client handles interrupt routing locally. Retain
					// writable PCI fields without changing MSI-X table size or
					// its read-only table/PBA locations.
					for i, v := range b[16:] {
						p := off + uint64(i)
						if p == 4 || p == 5 || (e.index == 2 && p >= 0x10 && p < 0x14) || (e.index == 1 && p >= 0x52 && p < 0x5c) {
							config[p] = v
						} else if e.index == 2 && p == 0x53 {
							config[p] = config[p]&0x07 | v&0xc0
						}
					}
				}
			case 13:
				// The owner must quiesce Signal before reset. Discard the
				// old eventfd so a stale route cannot be reused.
				if len(b) != 0 {
					requestErr = unix.EINVAL
				} else {
					requestErr = e.reset()
					if requestErr == nil {
						clear(config[4:6])
						clear(config[0x52:0x5c])
						if e.index == 2 {
							clear(config[0x10:0x14])
							initMSIX()
						}
					}
				}
			default:
				requestErr = unix.EOPNOTSUPP
			}
		}
		m.CloseFDs()
		if m.Flags&0x10 != 0 {
			if requestErr != nil {
				return fmt.Errorf("posted interrupt endpoint command %d: %w", m.Command, requestErr)
			}
			continue
		}
		var errno uint32
		if requestErr != nil {
			var code unix.Errno
			if errors.As(requestErr, &code) {
				errno = uint32(code)
			} else {
				errno = uint32(unix.EIO)
			}
		}
		if err := peer.Reply(m, reply, nil, errno); err != nil {
			return err
		}
	}
}
