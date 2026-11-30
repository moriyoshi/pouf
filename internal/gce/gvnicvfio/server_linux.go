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
	"syscall"

	"golang.org/x/sys/unix"
	"pouf/internal/gce/gvnic"
	"pouf/internal/vfiouser"
)

const (
	vendorID = 0x1ae0
	deviceID = 0x0042
	barSize  = 4096
)

// ServeControl owns one vfio-user peer and serves PCI identification, BAR0,
// admin discovery and reset. It has no interrupts, packet queues or network
// backend and must not be presented as a complete guest NIC. Every endpoint
// applies request backpressure to peer, so guest memory must be shared-memfd
// mapped or reached through a negotiated twin socket.
func ServeControl(ctx context.Context, peer *vfiouser.Peer, mac [6]byte) error {
	return serve(ctx, peer, mac, nil, 0, nil, nil)
}

// ServeNetwork adds experimental GQI packet queues and MSI-X to the control
// endpoint. The connection carries big-endian length-prefixed Ethernet frames.
// The endpoint owns conn and peer. MSI-X pending-bit fidelity is incomplete.
func ServeNetwork(ctx context.Context, peer *vfiouser.Peer, mac [6]byte, conn net.Conn, vectors uint32) error {
	return ServeNetworkObserved(ctx, peer, mac, conn, vectors, nil)
}

// ServeNetworkObserved optionally observes each accepted TX frame's queue.
// The callback runs under the device lock; it must not block or reenter it.
func ServeNetworkObserved(ctx context.Context, peer *vfiouser.Peer, mac [6]byte, conn net.Conn, vectors uint32, onTX func(uint32)) error {
	if conn == nil || vectors < 3 || vectors > 2*gvnic.MaxQueuePairs+1 || vectors%2 == 0 {
		return unix.EINVAL
	}
	defer conn.Close()
	return serve(ctx, peer, mac, conn, vectors, onTX, nil)
}

// MediatedOptions supplies an experimental TCG-coherent write path. Translate
// must map IOVAs to guest physical addresses; identity mapping is valid only
// without an IOMMU. StopGuest must kill and reap QEMU, be safe concurrently,
// and never wait for endpoint or DMA goroutines.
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

// ServeNetworkMediated is an experimental endpoint; it owns peer, conn and
// Writer. Any asynchronous operation failure, unsafe reset or unmap stops
// the guest. It has not established general PCI or guest-driver compatibility.
func ServeNetworkMediated(ctx context.Context, peer *vfiouser.Peer, mac [6]byte, conn net.Conn, vectors uint32, opts MediatedOptions) error {
	if ctx == nil || peer == nil || conn == nil || vectors < 3 || vectors > 2*gvnic.MaxQueuePairs+1 || vectors%2 == 0 || opts.Writer == nil || opts.Translate == nil || opts.StopGuest == nil {
		return unix.EINVAL
	}
	defer conn.Close()
	return serve(ctx, peer, mac, conn, vectors, nil, &opts)
}

func serve(ctx context.Context, peer *vfiouser.Peer, mac [6]byte, conn net.Conn, vectors uint32, onTX func(uint32), mediated *MediatedOptions) error {
	if ctx == nil || peer == nil {
		return unix.EINVAL
	}
	var stopGuest func()
	if mediated != nil {
		var once sync.Once
		stopGuest = func() { once.Do(mediated.StopGuest) }
		defer stopGuest()
		defer mediated.Writer.Close()
	}
	// A posted-write burst while the loop is busy must pause the socket, not
	// overflow the request queue and close it. As for EBS, this forbids
	// outbound calls on the control peer: message DMA needs a twin socket,
	// and without one only descriptor-backed (shared) mappings are usable;
	// message DMA through a single socket fails explicitly.
	if err := peer.EnableRequestBackpressure(); err != nil {
		_ = peer.Close()
		return err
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
	}
	space, err := vfiouser.NewDMASpace(ctx, dmaPeer, limits.MaxDataTransfer)
	if err != nil {
		_ = dmaPeer.Close()
		return err
	}
	defer func() { _ = peer.Close(); _ = dmaPeer.Close(); _ = space.Close(context.Background()) }()
	var guard *vfiouser.MediatedDMAGuard
	var memory gvnic.AdminMemory = space
	if mediated != nil {
		guard, err = vfiouser.NewMediatedDMAGuard(space, mediated.Writer, mediated.Translate, stopGuest)
		if err != nil {
			return err
		}
		memory = mediatedMemory{space, guard}
	}
	regs, err := NewRegisterRegion(memory, mac)
	if err != nil {
		return err
	}
	var relay *vfiouser.IRQRelay
	var backend *packetBackend
	var msixBAR [4096]byte
	if conn != nil {
		relay, err = vfiouser.NewIRQRelay(2, vectors)
		if err != nil {
			return err
		}
		defer relay.Close()
		backend = newPacketBackend(ctx, conn, peer, relay)
		backend.onTX = onTX
		if err := regs.EnableNetwork(vectors, irqSink{relay}, backend); err != nil {
			backend.Close()
			return err
		}
		defer func() { _ = peer.Close(); _ = dmaPeer.Close(); backend.Close() }()
		for i := uint32(0); i < vectors; i++ {
			msixBAR[16*i+12] = 1
		}
	}
	var worker *registerWorker
	if mediated != nil {
		worker, err = newRegisterWorkerWithCheck(regs, 4096, relay.Err)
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
		// QEMU must be reaped before backend/worker shutdown waits for mediated DMA.
		defer func() {
			_ = mediated.Writer.Close()
			stopGuest()
			_ = peer.Close()
			_ = worker.Close(context.Background())
			<-watchDone
		}()
	}
	if backend != nil {
		backend.start(regs)
	}
	var config [256]byte
	binary.LittleEndian.PutUint16(config[:], vendorID)
	binary.LittleEndian.PutUint16(config[2:], deviceID)
	config[0x0b] = 2 // Ethernet controller.
	binary.LittleEndian.PutUint16(config[0x2c:], vendorID)
	binary.LittleEndian.PutUint16(config[0x2e:], deviceID)
	if relay != nil {
		config[6], config[0x34], config[0x50] = 0x10, 0x50, 0x11
		binary.LittleEndian.PutUint16(config[0x52:], uint16(vectors-1))
		binary.LittleEndian.PutUint32(config[0x54:], 1)
		binary.LittleEndian.PutUint32(config[0x58:], 0x801)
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
		var body []byte
		var errno uint32
		var fatal error
		if worker != nil {
			body, errno, fatal = mediatedControlRequest(ctx, request, space, guard, worker, regs, &config, relay, &msixBAR, vectors)
		} else {
			body, errno, fatal = controlRequest(ctx, request, space, regs, &config, relay, &msixBAR, vectors)
		}
		request.CloseFDs()
		if fatal != nil {
			return fatal
		}
		if request.Flags&0x10 != 0 {
			if errno != 0 {
				if (request.Command == 9 || request.Command == 10) && len(request.Data) >= 16 {
					return fmt.Errorf("posted gVNIC command %d region %d offset %#x length %d: %w", request.Command, binary.LittleEndian.Uint32(request.Data[8:]), binary.LittleEndian.Uint64(request.Data), binary.LittleEndian.Uint32(request.Data[12:]), syscall.Errno(errno))
				}
				return fmt.Errorf("posted gVNIC command %d: %w", request.Command, syscall.Errno(errno))
			}
			continue
		}
		if err := peer.Reply(request, body, nil, errno); err != nil {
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
			return nil, 0, fmt.Errorf("gVNIC mediated DMA unmap: %w", err)
		}
		return out, 0, nil
	}
	if m.Command == 13 {
		if len(m.Data) != 0 || len(m.FDs) != 0 {
			return nil, uint32(unix.EINVAL), nil
		}
		if err := worker.TryReset(); err != nil {
			return nil, 0, fmt.Errorf("gVNIC mediated reset: %w", err)
		}
		return nil, 0, nil
	}
	if (m.Command == 9 || m.Command == 10) && len(m.Data) >= 16 {
		index := binary.LittleEndian.Uint32(m.Data[8:])
		if index == 0 || index == 2 {
			out, err := worker.Handle(m)
			if err == unix.EINVAL {
				return nil, uint32(unix.EINVAL), nil
			}
			if err != nil {
				return nil, 0, fmt.Errorf("gVNIC mediated register: %w", err)
			}
			return out, 0, nil
		}
	}
	return controlRequest(ctx, m, space, regs, config, relay, msixBAR, vectors)
}

func controlRequest(ctx context.Context, m vfiouser.Message, space *vfiouser.DMASpace, regs *RegisterRegion, config *[256]byte, relay *vfiouser.IRQRelay, msixBAR *[4096]byte, vectors uint32) ([]byte, uint32, error) {
	if len(m.FDs) != 0 && m.Command != 2 && !(m.Command == 8 && relay != nil) {
		return nil, uint32(unix.EINVAL), nil
	}
	b, le := m.Data, binary.LittleEndian
	switch m.Command {
	case 2:
		if err := space.Map(m); err != nil {
			return nil, errnoOf(err), nil
		}
		return nil, 0, nil
	case 3:
		out, err := space.Unmap(ctx, m)
		if err != nil {
			return nil, errnoOf(err), nil
		}
		return out, 0, nil
	case 4:
		if len(b) != 16 || le.Uint32(b) < 16 {
			return nil, uint32(unix.EINVAL), nil
		}
		out := make([]byte, 16)
		le.PutUint32(out, 16)
		le.PutUint32(out[4:], 3)
		le.PutUint32(out[8:], 9)
		le.PutUint32(out[12:], 5)
		return out, 0, nil
	case 5:
		if len(b) != 32 || le.Uint32(b) < 32 || le.Uint32(b[8:]) >= 9 {
			return nil, uint32(unix.EINVAL), nil
		}
		index := le.Uint32(b[8:])
		out := make([]byte, 32)
		le.PutUint32(out, 32)
		le.PutUint32(out[8:], index)
		if index == 0 || index == 7 || (relay != nil && (index == 1 || index == 2)) {
			le.PutUint32(out[4:], 3)
			if index == 0 || index == 1 || index == 2 {
				le.PutUint64(out[16:], barSize)
			} else {
				le.PutUint64(out[16:], uint64(len(config)))
			}
		}
		return out, 0, nil
	case 7:
		if len(b) != 16 || le.Uint32(b) < 16 || le.Uint32(b[8:]) >= 5 {
			return nil, uint32(unix.EINVAL), nil
		}
		out := make([]byte, 16)
		le.PutUint32(out, 16)
		le.PutUint32(out[8:], le.Uint32(b[8:]))
		if relay != nil && le.Uint32(b[8:]) == 2 {
			le.PutUint32(out[4:], 3) // EVENTFD and MASKABLE.
			le.PutUint32(out[12:], vectors)
		}
		return out, 0, nil
	case 8:
		if relay == nil {
			return nil, uint32(unix.EOPNOTSUPP), nil
		}
		if err := relay.Configure(m); err != nil {
			if relay.Err() != nil {
				return nil, 0, fmt.Errorf("gVNIC IRQ: %w", err)
			}
			return nil, errnoOf(err), nil
		}
		return nil, 0, nil
	case 9, 10:
		if len(b) < 16 {
			return nil, uint32(unix.EINVAL), nil
		}
		offset, index, size := le.Uint64(b), le.Uint32(b[8:]), le.Uint32(b[12:])
		if index == 0 {
			out, err := regs.Handle(m)
			if relay != nil && relay.Err() != nil {
				return nil, 0, fmt.Errorf("gVNIC IRQ: %w", relay.Err())
			}
			if err == unix.EINVAL || errors.Is(err, gvnic.ErrRegister) || errors.Is(err, gvnic.ErrAdmin) {
				return nil, uint32(unix.EINVAL), nil
			}
			if err != nil {
				return nil, 0, fmt.Errorf("gVNIC register DMA: %w", err)
			}
			return out, 0, nil
		}
		if index == 2 && relay != nil {
			out, err := regs.Doorbell(m)
			if relay.Err() != nil {
				return nil, 0, fmt.Errorf("gVNIC IRQ: %w", relay.Err())
			}
			if errors.Is(err, errBackpressure) {
				return out, 0, nil
			}
			if err == unix.EINVAL || errors.Is(err, gvnic.ErrQueue) || errors.Is(err, gvnic.ErrDescriptor) {
				return nil, uint32(unix.EINVAL), nil
			}
			if err != nil {
				return nil, 0, fmt.Errorf("gVNIC queue DMA: %w", err)
			}
			return out, 0, nil
		}
		if index == 1 && relay != nil {
			if size == 0 || offset > uint64(len(msixBAR)) || uint64(size) > uint64(len(msixBAR))-offset || (m.Command == 9 && len(b) != 16) || (m.Command == 10 && uint64(len(b)) != 16+uint64(size)) {
				return nil, uint32(unix.EINVAL), nil
			}
			out := append([]byte(nil), b[:16]...)
			if m.Command == 9 {
				out = append(out, msixBAR[offset:offset+uint64(size)]...)
				relay.OverlayPending(out[16:], offset, 0x800)
				return out, 0, nil
			}
			if offset < 0x800 && uint64(size) <= 0x800-offset {
				copy(msixBAR[offset:], b[16:])
			}
			return out, 0, nil
		}
		if index != 7 || size == 0 || offset > uint64(len(config)) || uint64(size) > uint64(len(config))-offset || (m.Command == 9 && len(b) != 16) || (m.Command == 10 && uint64(len(b)) != 16+uint64(size)) {
			return nil, uint32(unix.EINVAL), nil
		}
		out := append([]byte(nil), b[:16]...)
		if m.Command == 9 {
			return append(out, config[offset:offset+uint64(size)]...), 0, nil
		}
		for i, value := range b[16:] {
			p := offset + uint64(i)
			if p == 4 {
				config[p] = value & 7
			} else if p >= 0x10 && (p < 0x14 || (relay != nil && p < 0x1c)) {
				config[p] = value
			} else if relay != nil && p == 0x53 {
				config[p] = value & 0xc0
			}
		}
		return out, 0, nil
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
	var errno syscall.Errno
	if errors.As(err, &errno) && errno > 0 {
		return uint32(errno)
	}
	return uint32(unix.EIO)
}
