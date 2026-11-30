// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package vfiouser

import (
	"context"
	"errors"
	"sync"

	"golang.org/x/sys/unix"
)

// ErrMediatedDMAStopped means mediated DMA was interrupted or failed. Before
// returning it, the guard waits for its stopGuest callback to stop and reap the
// guest. A write may have partially committed; the device must not resume it.
var ErrMediatedDMAStopped = errors.New("mediated DMA interrupted; guest stopped")

// ErrDMAUnmapRejected identifies a request rejected before any mapping or
// guest state changed. It is accompanied by EINVAL or ENOENT.
var ErrDMAUnmapRejected = errors.New("DMA unmap rejected before quiescence")

// RejectedDMAUnmapErrno is suitable for a protocol reply only for a request
// rejected before quiescence. A joined fail-stop error must remain fatal.
func RejectedDMAUnmapErrno(err error) (uint32, bool) {
	if errors.Is(err, ErrMediatedDMAStopped) || !errors.Is(err, ErrDMAUnmapRejected) {
		return 0, false
	}
	if errors.Is(err, unix.EINVAL) {
		return uint32(unix.EINVAL), true
	}
	if errors.Is(err, unix.ENOENT) {
		return uint32(unix.ENOENT), true
	}
	return 0, false
}

// MediatedDMAGuard is experimental lifecycle coordination for a qtest writer.
// It is not a complete device implementation. Device command ordering and
// non-DMA state changes remain the caller's responsibility. All DMA writes
// and unmaps for this DMASpace must be coordinated by this guard; bypassing it
// invalidates the quiescence guarantee.
//
// stopGuest MUST terminate the QEMU process and wait for its exit before it
// returns. It must be safe to call from a DMA worker or the unmap handler and
// must not wait for those goroutines. This is necessary because closing qtest
// does not prove QEMU discarded a previously received memory write.
type MediatedDMAGuard struct {
	space     *DMASpace
	writer    *QTestMemoryWriter
	translate func(uint64, int) (uint64, error)
	stopGuest func()
	stopOnce  sync.Once
	mu        sync.Mutex
	active    int
	idle      chan struct{}
	paused    bool
	resumed   chan struct{} // closed when the current unmap pause ends
	failed    bool
}

// NewMediatedDMAGuard requires an explicit device-I/O-to-guest-physical
// translation. Identity translation is correct only when the caller has
// established that the guest and QEMU configuration cannot introduce an IOMMU.
func NewMediatedDMAGuard(space *DMASpace, writer *QTestMemoryWriter, translate func(uint64, int) (uint64, error), stopGuest func()) (*MediatedDMAGuard, error) {
	if space == nil || writer == nil || translate == nil || stopGuest == nil {
		return nil, unix.EINVAL
	}
	return &MediatedDMAGuard{space: space, writer: writer, translate: translate, stopGuest: stopGuest}, nil
}

func (g *MediatedDMAGuard) stop() {
	g.mu.Lock()
	g.failed = true
	g.mu.Unlock()
	g.stopOnce.Do(func() { _ = g.writer.Close(); g.stopGuest() })
}

// WriteGuest validates and leases a writable shared mapping. Once a qtest
// request is attempted, an error is ambiguous: QEMU is stopped and reaped
// before the mapping lease is released. Translation errors occur before any
// qtest request and do not themselves stop the guest. A write that has not
// started when an unmap pauses the guard waits for that unmap to finish and
// then proceeds against the updated mappings (or reports the guard stopped).
// The wait holds no mapping lease, so it cannot delay the unmap itself.
func (g *MediatedDMAGuard) WriteGuest(address uint64, data []byte) error {
	if g == nil {
		return ErrClosed
	}
	g.mu.Lock()
	for {
		if g.failed {
			g.mu.Unlock()
			// Another operation may still be stopping QEMU. Join it before
			// reporting that this guard has stopped.
			g.stop()
			return ErrMediatedDMAStopped
		}
		if !g.paused {
			break
		}
		resumed := g.resumed
		g.mu.Unlock()
		<-resumed
		g.mu.Lock()
	}
	if g.active == 0 {
		g.idle = make(chan struct{})
	}
	g.active++
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		g.active--
		if g.active == 0 {
			close(g.idle)
		}
		g.mu.Unlock()
	}()
	return g.space.WriteSharedGuestWith(address, data, func(ctx context.Context, iova uint64, b []byte) error {
		physical, err := g.translate(iova, len(b))
		if err != nil {
			return err
		}
		if err = g.writer.WriteGuest(ctx, physical, b); err != nil {
			g.stop()
			return errors.Join(ErrMediatedDMAStopped, err)
		}
		return nil
	})
}

// Unmap holds new mediated writes until it finishes removing one mapping. If
// any write is in progress, it closes qtest and stops and reaps QEMU before
// waiting for the lease and unmapping. It then returns ErrMediatedDMAStopped
// even if the cleanup succeeded; the caller must terminate the device session.
// This is a fail-stop fallback, not transparent memory hotplug or reset
// support.
//
// The in-flight fence is temporal, not address-based: any active write stops
// the guest, even one leasing a different mapping. A write's lease covers its
// IOVA mapping, but qtest writes the guest-physical address produced by the
// caller's translate function, and a DMA_MAP does not tell the guard which
// guest-physical range backs the mapping being removed. IOVA disjointness
// therefore does not prove the in-flight write cannot land in memory the
// client reuses after this unmap is acknowledged.
func (g *MediatedDMAGuard) Unmap(ctx context.Context, message Message) ([]byte, error) {
	if g == nil {
		return nil, ErrClosed
	}
	if ctx == nil {
		return nil, unix.EINVAL
	}
	address, size, err := parseDMAUnmap(message)
	if err != nil {
		return nil, errors.Join(ErrDMAUnmapRejected, err)
	}
	g.mu.Lock()
	if g.failed {
		g.mu.Unlock()
		// A failed write can mark the guard before the process is reaped.
		// Never return this result while its stop callback is in flight.
		g.stop()
		return nil, ErrMediatedDMAStopped
	}
	if g.paused {
		g.mu.Unlock()
		return nil, unix.EBUSY
	}
	// No mapping change can follow a missing-range response. Check under
	// the guard before deciding whether in-flight work requires fail-stop.
	if err := g.space.checkUnmapMapping(address, size); err != nil {
		g.mu.Unlock()
		return nil, errors.Join(ErrDMAUnmapRejected, err)
	}
	g.paused = true
	g.resumed = make(chan struct{})
	active, idle := g.active, g.idle
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		g.paused = false
		close(g.resumed)
		g.mu.Unlock()
	}()
	if active != 0 {
		g.stop()
		// Once QEMU has exited, active writes can release their leases.
		<-idle
	}
	result, err := g.space.Unmap(ctx, message)
	if active != 0 {
		return result, errors.Join(ErrMediatedDMAStopped, err)
	}
	return result, err
}
