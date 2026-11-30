// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package ebsvfio

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"golang.org/x/sys/unix"
	"pouf/internal/nitro/nvme"
	"pouf/internal/vfiouser"
)

func handleMediatedUnmap(ctx context.Context, guard *vfiouser.MediatedDMAGuard, m vfiouser.Message) ([]byte, uint32, error) {
	out, err := guard.Unmap(ctx, m)
	if err != nil {
		if code, ok := vfiouser.RejectedDMAUnmapErrno(err); ok {
			return nil, code, nil
		}
		return nil, 0, err
	}
	return out, 0, nil
}

// MediatedOptions supplies the experimental TCG-coherent DMA transport.
// Translate must map the device I/O virtual range to guest physical memory;
// identity mapping is valid only when the caller has ruled out an IOMMU.
// StopGuest must terminate and reap QEMU before returning, must be safe from
// the register worker and server goroutines, and must not wait for either.
// OnTransportReset and OnWorkerStopped are optional nonblocking observers.
type MediatedOptions struct {
	Writer           *vfiouser.QTestMemoryWriter
	Translate        func(uint64, int) (uint64, error)
	StopGuest        func()
	OnTransportReset func()
	OnWorkerStopped  func(nvme.RegisterWorkerStats)
}

type mediatedMemory struct {
	space *vfiouser.DMASpace
	guard *vfiouser.MediatedDMAGuard
}

func (m mediatedMemory) ReadGuest(address uint64, data []byte) error {
	return m.space.ReadGuest(address, data)
}
func (m mediatedMemory) WriteGuest(address uint64, data []byte) error {
	return m.guard.WriteGuest(address, data)
}

type mediatedRegisters struct {
	*nvme.RegisterWorker
	onReset func()
}

func (*mediatedRegisters) Reset()            { panic("mediated reset must use TryReset") }
func (*mediatedRegisters) deferredIRQReset() {}
func (r *mediatedRegisters) TryReset() error { return r.RegisterWorker.TryReset(r.onReset) }

// ServeMediated serves one experimental vfio-user NVMe function with writes
// mediated by QEMU. It owns peer and opts.Writer; the caller retains disk.
// Register writes execute asynchronously and reads see the latest completed
// snapshot. On a failed operation, busy reset, or overlapping unmap, the guest
// is stopped rather than resuming after an ambiguous write. This experimental
// endpoint does not establish full NVMe, PCI, IOMMU, reset-under-load, or
// guest-driver compatibility.
func ServeMediated(ctx context.Context, peer *vfiouser.Peer, disk nvme.BlockBackend, identity nvme.Identity, opts MediatedOptions) error {
	if ctx == nil || peer == nil || disk == nil || identity.Validate() != nil || opts.Writer == nil || opts.Translate == nil || opts.StopGuest == nil {
		return unix.EINVAL
	}
	var once sync.Once
	stopGuest := func() { once.Do(opts.StopGuest) }
	defer stopGuest()
	defer peer.Close()
	defer opts.Writer.Close()
	if err := peer.EnableRequestBackpressure(); err != nil {
		return err
	}
	stopOnCancel := context.AfterFunc(ctx, func() { _ = peer.Close() })
	defer stopOnCancel()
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
	defer space.Close(context.Background())
	irq, err := vfiouser.NewIRQRelay(2, vectorCount)
	if err != nil {
		return err
	}
	defer irq.Close()
	guard, err := vfiouser.NewMediatedDMAGuard(space, opts.Writer, opts.Translate, stopGuest)
	if err != nil {
		return err
	}
	regs, err := nvme.NewRegistersWithBackendVectors(mediatedMemory{space, guard}, identity, disk, vectorCount, irq.Signal)
	if err != nil {
		return err
	}
	var lastCC uint64
	worker, err := nvme.NewRegisterWorker(regs, 4096, func(off uint32, width int, value uint64) {
		if off == nvme.RegCC && width == 4 {
			if lastCC&1 != 0 && value&1 == 0 {
				irq.ResetPending()
			}
			lastCC = value
		}
	})
	if err != nil {
		return err
	}
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		<-worker.Done()
		if worker.Err() != nil {
			stopGuest()
			_ = peer.Close()
		}
	}()
	defer func() {
		// An outstanding qtest request may only be abandoned after QEMU is
		// reaped; the guard keeps its mapping lease until stopGuest returns.
		_ = opts.Writer.Close()
		stopGuest()
		_ = peer.Close()
		_ = worker.Close(context.Background())
		<-watchDone
		if opts.OnWorkerStopped != nil {
			opts.OnWorkerStopped(worker.Stats())
		}
	}()
	state := newDevice(space, &mediatedRegisters{RegisterWorker: worker, onReset: func() { lastCC = 0 }}, irq, identity)
	for {
		m, err := peer.Receive(ctx)
		if err != nil {
			if workerErr := worker.Err(); workerErr != nil {
				return workerErr
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		var reply []byte
		var code uint32
		var fatal error
		if m.Command == 3 {
			reply, code, fatal = handleMediatedUnmap(ctx, guard, m)
		} else {
			reply, code, fatal = state.handle(ctx, m)
			if m.Command == 13 && code == 0 && fatal == nil && opts.OnTransportReset != nil {
				opts.OnTransportReset()
			}
		}
		m.CloseFDs()
		if fatal != nil {
			return fatal
		}
		if m.Flags&0x10 != 0 {
			if code != 0 {
				return fmt.Errorf("posted NVMe vfio-user command %d: errno %d", m.Command, code)
			}
			continue
		}
		if err := peer.Reply(m, reply, nil, code); err != nil {
			return err
		}
	}
}
