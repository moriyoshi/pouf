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
	"syscall"

	"golang.org/x/sys/unix"
	"pouf/internal/nitro/ena"
	"pouf/internal/vfiouser"
)

// The PCI identity is documented by the DPDK ENA guide:
// https://doc.dpdk.org/guides-25.03/nics/ena.html
const (
	vendorID        = 0x1d0f
	deviceID        = 0xec20
	registerBARSize = 0x4000
)

// ServeControl serves one experimental ENA control-only vfio-user endpoint.
// It owns peer and closes it on return or context cancellation. It provides
// PCI discovery, BAR0 register accesses, message-based DMA and device reset;
// it does not expose interrupts, packet queues or a network backend. It must
// not be presented as a complete ENA device to a guest driver.
func ServeControl(ctx context.Context, peer *vfiouser.Peer, mac [6]byte) error {
	return serveControl(ctx, peer, mac, false, nil, 0, nil)
}

// ServeInterruptControl adds one experimental MSI-X admin vector. QEMU owns
// the MSI-X table and masks an assigned eventfd; guest-visible pending-bit
// fidelity is incomplete. There is no network backend or I/O queue support.
func ServeInterruptControl(ctx context.Context, peer *vfiouser.Peer, mac [6]byte) error {
	return serveControl(ctx, peer, mac, true, nil, 1, nil)
}

// ServeNetwork enables experimental ENA queues over a length-prefixed Ethernet
// connection. It owns the connection and peer. Full MSI-X PBA fidelity and
// guest-driver compatibility remain unverified; this is not launcher-ready.
func ServeNetwork(ctx context.Context, peer *vfiouser.Peer, mac [6]byte, conn net.Conn, vectors uint32) error {
	if conn == nil {
		return unix.EINVAL
	}
	defer conn.Close()
	if vectors < 2 || vectors > 64 {
		return unix.EINVAL
	}
	return serveControl(ctx, peer, mac, true, conn, vectors, nil)
}

// MediatedOptions defines guest address translation and fail-stop lifecycle.
// StopGuest must terminate and reap QEMU and must not wait for endpoint workers.
// Identity translation is valid only if the caller rules out an IOMMU.
type MediatedOptions struct {
	Writer    *vfiouser.QTestMemoryWriter
	Translate func(uint64, int) (uint64, error)
	StopGuest func()
}
type mediatedMemory struct {
	space *vfiouser.DMASpace
	guard *vfiouser.MediatedDMAGuard
}

func (m mediatedMemory) ReadGuest(a uint64, b []byte) error  { return m.space.ReadGuest(a, b) }
func (m mediatedMemory) WriteGuest(a uint64, b []byte) error { return m.guard.WriteGuest(a, b) }

// ServeNetworkMediated owns peer, conn and Writer. It is experimental;
// asynchronous failures, unsafe reset and overlapping unmap stop the guest.
func ServeNetworkMediated(ctx context.Context, peer *vfiouser.Peer, mac [6]byte, conn net.Conn, vectors uint32, opts MediatedOptions) error {
	if ctx == nil || peer == nil || conn == nil || vectors < 2 || vectors > 64 || opts.Writer == nil || opts.Translate == nil || opts.StopGuest == nil {
		return unix.EINVAL
	}
	defer conn.Close()
	return serveControl(ctx, peer, mac, true, conn, vectors, &opts)
}

func serveControl(ctx context.Context, peer *vfiouser.Peer, mac [6]byte, withMSIX bool, conn net.Conn, vectors uint32, mediated *MediatedOptions) error {
	if ctx == nil || peer == nil {
		return unix.EINVAL
	}
	var stopGuest func()
	if mediated != nil {
		var once sync.Once
		stopGuest = func() { once.Do(mediated.StopGuest) }
		defer stopGuest()
		defer mediated.Writer.Close()
		if err := peer.EnableRequestBackpressure(); err != nil {
			return err
		}
	}
	stop := context.AfterFunc(ctx, func() { _ = peer.Close() })
	defer stop()
	defer peer.Close()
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
				_ = dmaPeer.Close()
			case <-dmaPeer.Done():
				_ = peer.Close()
			}
		}()
		defer dmaPeer.Close()
	}
	space, err := vfiouser.NewDMASpace(ctx, dmaPeer, limits.MaxDataTransfer)
	if err != nil {
		return err
	}
	defer func() { _ = peer.Close(); _ = dmaPeer.Close(); _ = space.Close(context.Background()) }()
	var relay *vfiouser.IRQRelay
	var sink ena.InterruptSink
	if withMSIX {
		relay, err = vfiouser.NewIRQRelay(2, vectors)
		if err != nil {
			return err
		}
		defer relay.Close()
		sink = relay
	}
	var guard *vfiouser.MediatedDMAGuard
	var memory ena.AdminMemory = space
	if mediated != nil {
		guard, err = vfiouser.NewMediatedDMAGuard(space, mediated.Writer, mediated.Translate, stopGuest)
		if err != nil {
			return err
		}
		memory = mediatedMemory{space, guard}
	}
	registers, err := NewRegisterRegion(0, memory, mac, sink)
	if err != nil {
		return err
	}
	var backend *packetBackend
	if conn != nil {
		backend = newPacketBackend(ctx, conn, peer, relay)
		if err := registers.EnableIO(backend, vectors); err != nil {
			backend.Close()
			return err
		}
		defer func() {
			// DMA may be in flight in a packet worker. Closing the peer
			// releases it before waiting for those workers to stop.
			_ = peer.Close()
			_ = dmaPeer.Close()
			backend.Close()
		}()
	}
	var worker *registerWorker
	if mediated != nil {
		worker, err = newRegisterWorkerWithCheck(registers, 4096, relay.Err)
		if err != nil {
			return err
		}
		watchDone := make(chan struct{})
		go func() {
			defer close(watchDone)
			<-worker.done
			if worker.Err() != nil {
				stopGuest()
				_ = peer.Close()
			}
		}()
		defer func() {
			_ = mediated.Writer.Close()
			stopGuest()
			_ = peer.Close()
			_ = worker.Close(context.Background())
			<-watchDone
		}()
	}
	if backend != nil {
		backend.start(registers)
	}
	var config [256]byte
	binary.LittleEndian.PutUint16(config[:], vendorID)
	binary.LittleEndian.PutUint16(config[2:], deviceID)
	config[0x0b] = 2 // Ethernet controller.
	binary.LittleEndian.PutUint16(config[0x2c:], vendorID)
	binary.LittleEndian.PutUint16(config[0x2e:], deviceID)
	var msixBAR [4096]byte
	if relay != nil {
		config[6], config[0x34], config[0x50] = 0x10, 0x50, 0x11
		binary.LittleEndian.PutUint16(config[0x52:], uint16(vectors-1))
		binary.LittleEndian.PutUint32(config[0x54:], 1)     // Table in BAR1.
		binary.LittleEndian.PutUint32(config[0x58:], 0x801) // PBA in BAR1.
		for i := uint32(0); i < vectors; i++ {
			msixBAR[i*16+12] = 1
		}
	}
	for {
		request, err := peer.Receive(ctx)
		if err != nil {
			if worker != nil && worker.Err() != nil {
				return worker.Err()
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if backend != nil && backend.Err() != nil {
				return backend.Err()
			}
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		var reply []byte
		var errno uint32
		var fatal error
		if worker != nil {
			reply, errno, fatal = mediatedControlRequest(ctx, request, space, guard, worker, registers, &config, relay, &msixBAR, vectors)
		} else {
			reply, errno, fatal = controlRequest(ctx, request, space, registers, &config, relay, &msixBAR, vectors)
		}
		request.CloseFDs()
		if fatal != nil {
			return fatal
		}
		if request.Flags&0x10 != 0 {
			// A posted request cannot report an error to the caller. Stop the
			// endpoint instead of silently continuing with inconsistent state.
			if errno != 0 {
				return fmt.Errorf("posted vfio-user command %d failed: %w", request.Command, syscall.Errno(errno))
			}
			continue
		}
		if err := peer.Reply(request, reply, nil, errno); err != nil {
			return err
		}
	}
}

func mediatedControlRequest(ctx context.Context, m vfiouser.Message, space *vfiouser.DMASpace, guard *vfiouser.MediatedDMAGuard, worker *registerWorker, regs *RegisterRegion, config *[256]byte, relay *vfiouser.IRQRelay, msixBAR *[4096]byte, vectors uint32) ([]byte, uint32, error) {
	if m.Command == 3 {
		out, err := guard.Unmap(ctx, m)
		if err != nil {
			if code, ok := vfiouser.RejectedDMAUnmapErrno(err); ok {
				return nil, code, nil
			}
			return nil, 0, fmt.Errorf("ENA mediated DMA unmap: %w", err)
		}
		return out, 0, nil
	}
	if m.Command == 13 {
		if len(m.Data) != 0 || len(m.FDs) != 0 {
			return nil, uint32(unix.EINVAL), nil
		}
		if err := worker.TryReset(); err != nil {
			return nil, 0, fmt.Errorf("ENA mediated reset: %w", err)
		}
		return nil, 0, nil
	}
	if (m.Command == 9 || m.Command == 10) && len(m.Data) >= 16 && binary.LittleEndian.Uint32(m.Data[8:]) == 0 {
		out, err := worker.Handle(m)
		if err == unix.EINVAL || err == ena.ErrRegister {
			return nil, uint32(unix.EINVAL), nil
		}
		if err != nil {
			return nil, 0, fmt.Errorf("ENA mediated register: %w", err)
		}
		return out, 0, nil
	}
	return controlRequest(ctx, m, space, regs, config, relay, msixBAR, vectors)
}

func controlRequest(ctx context.Context, m vfiouser.Message, space *vfiouser.DMASpace, regs *RegisterRegion, config *[256]byte, relay *vfiouser.IRQRelay, msixBAR *[4096]byte, vectors uint32) ([]byte, uint32, error) {
	if len(m.FDs) != 0 && m.Command != 2 && !(m.Command == 8 && relay != nil) {
		return nil, uint32(unix.EINVAL), nil
	}
	b := m.Data
	le := binary.LittleEndian
	switch m.Command {
	case 2:
		if err := space.Map(m); err != nil {
			return nil, errnoOf(err), nil
		}
		return nil, 0, nil
	case 3:
		reply, err := space.Unmap(ctx, m)
		if err != nil {
			return nil, errnoOf(err), nil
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
		if len(b) != 32 || le.Uint32(b) < 32 {
			return nil, uint32(unix.EINVAL), nil
		}
		index := le.Uint32(b[8:])
		if index >= 9 {
			return nil, uint32(unix.EINVAL), nil
		}
		reply := make([]byte, 32)
		le.PutUint32(reply, 32)
		le.PutUint32(reply[8:], index)
		if index == 0 {
			le.PutUint32(reply[4:], 3)
			le.PutUint64(reply[16:], registerBARSize)
		}
		if index == 1 && relay != nil {
			le.PutUint32(reply[4:], 3)
			le.PutUint64(reply[16:], uint64(len(msixBAR)))
		}
		if index == 7 {
			le.PutUint32(reply[4:], 3)
			le.PutUint64(reply[16:], uint64(len(config)))
		}
		return reply, 0, nil
	case 7:
		if len(b) != 16 || le.Uint32(b) < 16 || le.Uint32(b[8:]) >= 5 {
			return nil, uint32(unix.EINVAL), nil
		}
		reply := make([]byte, 16)
		le.PutUint32(reply, 16)
		le.PutUint32(reply[8:], le.Uint32(b[8:]))
		if relay != nil && le.Uint32(b[8:]) == 2 {
			le.PutUint32(reply[4:], 3) // EVENTFD and MASKABLE.
			le.PutUint32(reply[12:], vectors)
		}
		return reply, 0, nil
	case 8:
		if relay == nil {
			return nil, uint32(unix.EOPNOTSUPP), nil
		}
		if err := relay.Configure(m); err != nil {
			if relay.Err() != nil {
				return nil, 0, fmt.Errorf("ENA IRQ: %w", err)
			}
			return nil, errnoOf(err), nil
		}
		return nil, 0, nil
	case 9, 10:
		if len(b) < 16 {
			return nil, uint32(unix.EINVAL), nil
		}
		offset, index, count := le.Uint64(b), le.Uint32(b[8:]), le.Uint32(b[12:])
		if index == 0 {
			reply, err := regs.Handle(m)
			if errors.Is(err, errNetworkBackpressure) {
				reply = append([]byte(nil), b[:16]...)
				err = nil
			}
			if relay != nil && relay.Err() != nil {
				return nil, 0, fmt.Errorf("ENA IRQ: %w", relay.Err())
			}
			// Only a direct EINVAL is adapter validation. A wrapped EINVAL
			// can be a DMA fault, whose write may already have committed.
			if err == unix.EINVAL || errors.Is(err, ena.ErrRegister) || errors.Is(err, ena.ErrAdminQueue) || errors.Is(err, ena.ErrDoorbell) || errors.Is(err, ena.ErrRingSize) {
				return nil, uint32(unix.EINVAL), nil
			}
			if err != nil {
				return nil, 0, fmt.Errorf("ENA register DMA: %w", err)
			}
			return reply, 0, nil
		}
		if index == 1 && relay != nil {
			if count == 0 || offset > uint64(len(msixBAR)) || uint64(count) > uint64(len(msixBAR))-offset || (m.Command == 9 && len(b) != 16) || (m.Command == 10 && uint64(len(b)) != 16+uint64(count)) {
				return nil, uint32(unix.EINVAL), nil
			}
			reply := append([]byte(nil), b[:16]...)
			if m.Command == 9 {
				reply = append(reply, msixBAR[offset:offset+uint64(count)]...)
				relay.OverlayPending(reply[16:], offset, 0x800)
				return reply, 0, nil
			}
			// QEMU owns the live MSI-X table. The relay exposes only events
			// retained before eventfd assignment in the backend's PBA.
			if offset < 0x800 && uint64(count) <= 0x800-offset {
				copy(msixBAR[offset:], b[16:])
			}
			return reply, 0, nil
		}
		if index != 7 || count == 0 || offset > uint64(len(config)) || uint64(count) > uint64(len(config))-offset || (m.Command == 9 && len(b) != 16) || (m.Command == 10 && uint64(len(b)) != 16+uint64(count)) {
			return nil, uint32(unix.EINVAL), nil
		}
		reply := append([]byte(nil), b[:16]...)
		if m.Command == 9 {
			return append(reply, config[offset:offset+uint64(count)]...), 0, nil
		}
		// Only command, BARs and MSI-X control are writable here.
		for i, value := range b[16:] {
			p := offset + uint64(i)
			if p == 4 {
				config[p] = value & 7
			} else if p >= 0x10 && p < 0x18 {
				config[p] = value
			} else if relay != nil && p == 0x53 {
				config[p] = value & 0xc0
			}
		}
		return reply, 0, nil
	case 13:
		if len(b) != 0 {
			return nil, uint32(unix.EINVAL), nil
		}
		regs.Reset()
		return nil, 0, nil
	default:
		return nil, uint32(unix.EOPNOTSUPP), nil
	}
}

func errnoOf(err error) uint32 {
	var e syscall.Errno
	if errors.As(err, &e) && e > 0 {
		return uint32(e)
	}
	return uint32(unix.EIO)
}
