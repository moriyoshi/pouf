// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

// Package ebsvfio exposes the experimental independent EBS NVMe model as a
// vfio-user PCI function. Complete MSI-X behavior is not yet established.
package ebsvfio

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
	"pouf/internal/nitro/nvme"
	"pouf/internal/vfiouser"
)

// EBS PCI identity is observable in NetBSD's EC2 hardware report:
// https://mail-index.netbsd.org/netbsd-bugs/2021/06/24/msg072247.html
const vendorID, deviceID = 0x1d0f, 0x8061
const vectorCount = nvme.MaxIOQueues + 1 // Admin plus one per I/O queue.

// Serve owns peer for one device connection; disk remains owned by the caller
// and must be at least identity.CapacityBytes long. The caller must prevent
// concurrent disk mutations and keep the backend open until Serve returns.
// Use shared DMA memory or a negotiated twin socket: the control peer applies
// inbound backpressure and cannot issue outbound DMA calls on the same socket.
// TraceEvent describes a register/PCI access or a command DMA. For a command,
// Region is ^uint32(0), Command is 0x100, Offset is the NVMe opcode, Width is
// NSID and Value contains command dwords 10 and 11. For a two-byte completion
// status publication Command is 0x101 and Value is the status field. For an
// I/O completion, Command is 0x102, Region is NSID, Offset is the opcode,
// Width is the submission queue ID, Value is dwords 10–11, and Errno is the
// NVMe status code. Callbacks
// run synchronously on the server loop and must not block or reenter it.
type TraceEvent struct {
	Command uint16
	Region  uint32
	Offset  uint64
	Width   uint32
	Value   uint64
	Errno   uint32
}

func Serve(ctx context.Context, peer *vfiouser.Peer, disk nvme.BlockBackend, identity nvme.Identity) error {
	return ServeWithTrace(ctx, peer, disk, identity, nil)
}

// ServeWithTrace enables optional register tracing for diagnosing guest setup.
func ServeWithTrace(ctx context.Context, peer *vfiouser.Peer, disk nvme.BlockBackend, identity nvme.Identity, trace func(TraceEvent)) error {
	if ctx == nil || peer == nil || disk == nil || identity.Validate() != nil {
		return unix.EINVAL
	}
	defer peer.Close()
	if err := peer.EnableRequestBackpressure(); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { peer.Close() })
	defer stop()
	limits, dmaPeer, err := vfiouser.NegotiateServerWithDMA(ctx, peer)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	if dmaPeer != peer {
		go func() {
			select {
			case <-peer.Done():
				dmaPeer.Close()
			case <-dmaPeer.Done():
				peer.Close()
			}
		}()
		defer dmaPeer.Close()
	}
	space, err := vfiouser.NewDMASpace(ctx, dmaPeer, limits.MaxDataTransfer)
	if err != nil {
		return err
	}
	defer func() { peer.Close(); dmaPeer.Close(); space.Close(context.Background()) }()
	relay, err := vfiouser.NewIRQRelay(2, vectorCount)
	if err != nil {
		return err
	}
	defer relay.Close()
	var mem nvme.GuestMemory = space
	if trace != nil {
		mem = tracedMemory{space: space, trace: trace}
	}
	regs, err := nvme.NewRegistersWithBackendVectors(mem, identity, disk, vectorCount, relay.Signal)
	if err != nil {
		return err
	}
	if trace != nil {
		regs.ObserveIOCompletions(func(qid uint16, op byte, nsid uint32, dwords uint64, status uint16) {
			trace(TraceEvent{Command: 0x102, Region: nsid, Offset: uint64(op), Width: uint32(qid), Value: dwords, Errno: uint32(status)})
		})
	}
	state := newDevice(space, regs, relay, identity)
	le := binary.LittleEndian
	for {
		request, err := peer.Receive(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		reply, errno, fatal := state.handle(ctx, request)
		if trace != nil && (request.Command == 9 || request.Command == 10) && len(request.Data) >= 16 {
			b := request.Data
			event := TraceEvent{Command: request.Command, Offset: le.Uint64(b), Region: le.Uint32(b[8:]), Width: le.Uint32(b[12:]), Errno: errno}
			data := b[16:]
			if request.Command == 9 && len(reply) >= 16 {
				data = reply[16:]
			}
			if len(data) == 4 {
				event.Value = uint64(le.Uint32(data))
			} else if len(data) == 8 {
				event.Value = le.Uint64(data)
			}
			trace(event)
		}
		request.CloseFDs()
		if fatal != nil {
			return fatal
		}
		if request.Flags&0x10 != 0 {
			if errno != 0 {
				if (request.Command == 9 || request.Command == 10) && len(request.Data) >= 16 {
					return fmt.Errorf("posted EBS vfio-user command %d region %d offset %#x length %d: %w", request.Command, le.Uint32(request.Data[8:]), le.Uint64(request.Data), le.Uint32(request.Data[12:]), syscall.Errno(errno))
				}
				return fmt.Errorf("posted EBS vfio-user command %d: %w", request.Command, syscall.Errno(errno))
			}
			continue
		}
		if err := peer.Reply(request, reply, nil, errno); err != nil {
			return err
		}
	}
}

func newDevice(space *vfiouser.DMASpace, regs registerAccess, relay *vfiouser.IRQRelay, identity nvme.Identity) device {
	state := device{space: space, regs: regs, irq: relay}
	le := binary.LittleEndian
	vid, did := uint16(vendorID), uint16(deviceID)
	if identity.Provider == nvme.GCE {
		// Observed on a Google Axion guest:
		// https://mail-index.netbsd.org/port-arm/2025/12/25/msg009497.html
		vid, did = 0x1ae0, 0x001f
		state.config[8] = 1
	}
	le.PutUint16(state.config[:], vid)
	le.PutUint16(state.config[2:], did)
	state.config[0x0b], state.config[0x0a], state.config[0x09] = 1, 8, 2 // NVM Express.
	state.config[0x10] = 4                                               // BAR0 is a 64-bit memory BAR.
	le.PutUint16(state.config[0x2c:], vid)
	le.PutUint16(state.config[0x2e:], did)
	state.config[6], state.config[0x34], state.config[0x50] = 0x10, 0x50, 0x11
	le.PutUint16(state.config[0x52:], vectorCount-1)
	le.PutUint32(state.config[0x54:], 2)
	le.PutUint32(state.config[0x58:], 0x802) // MSI-X table and PBA in BAR2.
	for vector := 0; vector < vectorCount; vector++ {
		state.msix[vector*16+12] = 1
	}
	return state
}

type tracedMemory struct {
	space *vfiouser.DMASpace
	trace func(TraceEvent)
}

func (m tracedMemory) ReadGuest(address uint64, data []byte) error {
	err := m.space.ReadGuest(address, data)
	if err == nil && len(data) == 64 {
		m.trace(TraceEvent{Command: 0x100, Region: ^uint32(0), Offset: uint64(data[0]), Width: binary.LittleEndian.Uint32(data[4:]), Value: binary.LittleEndian.Uint64(data[40:])})
	}
	return err
}
func (m tracedMemory) WriteGuest(address uint64, data []byte) error {
	err := m.space.WriteGuest(address, data)
	if err == nil && len(data) == 2 {
		m.trace(TraceEvent{Command: 0x101, Region: ^uint32(0), Value: uint64(binary.LittleEndian.Uint16(data))})
	}
	return err
}

type registerAccess interface {
	Read(uint32, int) (uint64, error)
	Write(uint32, int, uint64) error
	Reset()
}

type device struct {
	space  *vfiouser.DMASpace
	regs   registerAccess
	irq    *vfiouser.IRQRelay
	config [256]byte
	msix   [4096]byte
}

func errno(err error) uint32 {
	var e syscall.Errno
	if errors.As(err, &e) && e > 0 {
		return uint32(e)
	}
	return uint32(unix.EIO)
}
func (d *device) handle(ctx context.Context, m vfiouser.Message) ([]byte, uint32, error) {
	if len(m.FDs) != 0 && m.Command != 2 && m.Command != 8 {
		return nil, uint32(unix.EINVAL), nil
	}
	b := m.Data
	le := binary.LittleEndian
	switch m.Command {
	case 2:
		if err := d.space.Map(m); err != nil {
			return nil, errno(err), nil
		}
		return nil, 0, nil
	case 3:
		reply, err := d.space.Unmap(ctx, m)
		if err != nil {
			return nil, errno(err), nil
		}
		return reply, 0, nil
	case 4:
		if len(b) != 16 || le.Uint32(b) < 16 {
			return nil, uint32(unix.EINVAL), nil
		}
		reply := make([]byte, 16)
		le.PutUint32(reply, 16)
		le.PutUint32(reply[4:], 3)
		le.PutUint32(reply[8:], 9)
		le.PutUint32(reply[12:], 5)
		return reply, 0, nil
	case 5:
		if len(b) != 32 || le.Uint32(b) < 32 || le.Uint32(b[8:]) >= 9 {
			return nil, uint32(unix.EINVAL), nil
		}
		index := le.Uint32(b[8:])
		reply := make([]byte, 32)
		le.PutUint32(reply, 32)
		le.PutUint32(reply[8:], index)
		size := uint64(0)
		switch index {
		case 0:
			size = 0x2000
		case 2:
			size = uint64(len(d.msix))
		case 7:
			size = uint64(len(d.config))
		}
		if size != 0 {
			le.PutUint32(reply[4:], 3)
			le.PutUint64(reply[16:], size)
		}
		return reply, 0, nil
	case 7:
		if len(b) != 16 || le.Uint32(b) < 16 || le.Uint32(b[8:]) >= 5 {
			return nil, uint32(unix.EINVAL), nil
		}
		reply := make([]byte, 16)
		le.PutUint32(reply, 16)
		le.PutUint32(reply[8:], le.Uint32(b[8:]))
		if le.Uint32(b[8:]) == 2 {
			le.PutUint32(reply[4:], 3) // EVENTFD and MASKABLE.
			le.PutUint32(reply[12:], vectorCount)
		}
		return reply, 0, nil
	case 8:
		if err := d.irq.Configure(m); err != nil {
			if d.irq.Err() != nil {
				return nil, 0, fmt.Errorf("EBS IRQ: %w", err)
			}
			return nil, errno(err), nil
		}
		return nil, 0, nil
	case 9, 10:
		if len(b) < 16 {
			return nil, uint32(unix.EINVAL), nil
		}
		offset, index, count := le.Uint64(b), le.Uint32(b[8:]), le.Uint32(b[12:])
		if count == 0 || (m.Command == 9 && len(b) != 16) || (m.Command == 10 && uint64(len(b)) != 16+uint64(count)) {
			return nil, uint32(unix.EINVAL), nil
		}
		reply := append([]byte(nil), b[:16]...)
		if index == 0 {
			if offset > 0xffffffff || (count != 4 && count != 8) || offset%uint64(count) != 0 {
				return nil, uint32(unix.EINVAL), nil
			}
			if m.Command == 9 {
				v, err := d.regs.Read(uint32(offset), int(count))
				if err != nil {
					return nil, uint32(unix.EINVAL), nil
				}
				if count == 4 {
					reply = le.AppendUint32(reply, uint32(v))
				} else {
					reply = le.AppendUint64(reply, v)
				}
				return reply, 0, nil
			}
			v := uint64(le.Uint32(b[16:]))
			if count == 8 {
				v = le.Uint64(b[16:])
			}
			var oldCC uint64
			if offset == nvme.RegCC && count == 4 {
				oldCC, _ = d.regs.Read(nvme.RegCC, 4)
			}
			if err := d.regs.Write(uint32(offset), int(count), v); err != nil {
				if errors.Is(err, nvme.ErrRegister) || errors.Is(err, nvme.ErrAdminQueue) {
					return nil, uint32(unix.EINVAL), nil
				}
				return nil, 0, fmt.Errorf("NVMe register write %#x: %w", offset, err)
			}
			// Disabling the NVMe controller drops its queues and pending
			// interrupts. Do not replay a retained old completion if QEMU
			// later assigns an eventfd. An already signalled eventfd cannot
			// be recalled here.
			if offset == nvme.RegCC && count == 4 && oldCC&1 != 0 && v&1 == 0 {
				// An asynchronous register owner must clear pending IRQs when
				// the disable is applied, after earlier commands finish.
				if _, deferred := d.regs.(interface{ deferredIRQReset() }); !deferred {
					d.irq.ResetPending()
				}
			}
			return reply, 0, nil
		}
		if index == 2 {
			if offset > uint64(len(d.msix)) || uint64(count) > uint64(len(d.msix))-offset {
				return nil, uint32(unix.EINVAL), nil
			}
			if m.Command == 9 {
				reply = append(reply, d.msix[offset:offset+uint64(count)]...)
				d.irq.OverlayPending(reply[16:], offset, 0x800)
				return reply, 0, nil
			}
			if offset < 0x800 && uint64(count) <= 0x800-offset {
				copy(d.msix[offset:], b[16:])
			}
			return reply, 0, nil
		}
		if index != 7 || offset > uint64(len(d.config)) || uint64(count) > uint64(len(d.config))-offset {
			return nil, uint32(unix.EINVAL), nil
		}
		if m.Command == 9 {
			return append(reply, d.config[offset:offset+uint64(count)]...), 0, nil
		}
		for i, v := range b[16:] {
			p := offset + uint64(i)
			if p == 4 {
				d.config[p] = v & 7
			} else if p >= 0x10 && p < 0x1c {
				d.config[p] = v
			} else if p == 0x53 {
				d.config[p] = v & 0xc0
			}
		}
		return reply, 0, nil
	case 13:
		if len(b) != 0 {
			return nil, uint32(unix.EINVAL), nil
		}
		if async, ok := d.regs.(interface{ TryReset() error }); ok {
			if err := async.TryReset(); err != nil {
				return nil, 0, fmt.Errorf("cannot safely reset asynchronous NVMe controller: %w", err)
			}
		} else {
			d.regs.Reset()
		}
		d.irq.ResetPending()
		return nil, 0, nil
	default:
		return nil, uint32(unix.EOPNOTSUPP), nil
	}
}
