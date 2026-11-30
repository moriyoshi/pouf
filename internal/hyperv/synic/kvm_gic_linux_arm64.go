// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"context"
	"fmt"
	"runtime"
	"sync/atomic"
	"syscall"
	"unsafe"
)

const (
	kvmSetDeviceAttributeRequest = 0x4018aee1
	kvmGetDeviceAttributeRequest = 0x4018aee2
	kvmVGICRedistributorGroup    = 5
	kvmGICRPendingOffset         = 0x10200
	kvmIRQLineRequest            = 0x4008ae61
)

// SetSPILevel sets the level of an ARM GIC shared peripheral interrupt. id is
// the absolute GIC interrupt ID, not an SPI index. KVM reports an error if the
// interrupt lies outside this VM's configured GIC range. Calls may run while a
// vCPU executes, but the owner must serialize calls for each line and quiesce
// all callers before closing the machine. A device must deassert its line when
// its interrupt condition clears.
func (m *KVMARM64Machine) SetSPILevel(id uint32, asserted bool) error {
	if m == nil || m.vmFD < 0 || m.closed || id < 32 || id >= 1020 {
		return ErrConfig
	}
	line := struct{ IRQ, Level uint32 }{IRQ: 1<<24 | id}
	if asserted {
		line.Level = 1
	}
	if err := machinePtr(m.vmFD, kvmIRQLineRequest, unsafe.Pointer(&line)); err != nil {
		return fmt.Errorf("set GIC SPI %d level: %w", id, err)
	}
	return nil
}

type kvmGICAttribute struct {
	flags, group uint32
	attribute    uint64
	address      uint64
}

// KVMGICPendingInjector implements Injector for a single configured vector and
// PPI. It sets the virtual GIC's pending latch while all vCPUs are quiescent,
// preserving other pending bits. The VM must serialize every other GIC writer
// through the same coordinator, configure the guest's GIC and PPI, and choose
// a vector-to-PPI mapping that matches its firmware and SynIC implementation.
// The context and borrowed GIC fd must remain valid until all calls complete.
// It must not be called from inside VPQuiescer.Run or Exclusive. This is not a
// complete ARM SynIC interrupt-routing implementation.
type KVMGICPendingInjector struct {
	ctx        context.Context
	closed     atomic.Bool
	fd         int
	quiescer   *VPQuiescer
	vector     uint8
	ppi        uint32
	affinities []uint32
}

// NewKVMGICPendingInjector takes one KVM redistributor affinity encoding per
// VP, in VP-index order. Each encoding packs Aff3:Aff2:Aff1:Aff0 into 32 bits,
// as required by KVM_DEV_ARM_VGIC_GRP_REDIST_REGS; it is not a raw MPIDR.
func NewKVMGICPendingInjector(ctx context.Context, gicFD int, q *VPQuiescer, vector uint8, ppi uint32, affinities []uint32) (*KVMGICPendingInjector, error) {
	if ctx == nil || gicFD < 0 || q == nil || vector < 16 || ppi < 16 || ppi > 31 || len(affinities) == 0 || len(affinities) != len(q.running) {
		return nil, ErrConfig
	}
	seen := make(map[uint32]bool, len(affinities))
	for _, affinity := range affinities {
		if seen[affinity] {
			return nil, ErrConfig
		}
		seen[affinity] = true
	}
	return &KVMGICPendingInjector{ctx: ctx, fd: gicFD, quiescer: q, vector: vector, ppi: ppi, affinities: append([]uint32(nil), affinities...)}, nil
}

// CanInject reports whether vector is the single vector this injector maps to
// its PPI. The sink uses it to reject other SINT vectors at register-write
// time, before a delivery attempt could fault the partition.
func (i *KVMGICPendingInjector) CanInject(vector uint8) bool { return vector == i.vector }

var _ VectorInjector = (*KVMGICPendingInjector)(nil)

func (i *KVMGICPendingInjector) Inject(vp uint32, vector uint8) (bool, error) {
	if i.closed.Load() || vp >= uint32(len(i.affinities)) || vector != i.vector {
		return false, ErrConfig
	}
	err := i.quiescer.Exclusive(i.ctx, func() error {
		value := uint32(0)
		var pin runtime.Pinner
		pin.Pin(&value)
		defer pin.Unpin()
		attr := kvmGICAttribute{group: kvmVGICRedistributorGroup, attribute: uint64(i.affinities[vp])<<32 | kvmGICRPendingOffset, address: uint64(uintptr(unsafe.Pointer(&value)))}
		call := func(request uintptr) error {
			_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(i.fd), request, uintptr(unsafe.Pointer(&attr)))
			runtime.KeepAlive(&attr)
			runtime.KeepAlive(&value)
			if errno != 0 {
				return fmt.Errorf("KVM GIC pending attribute: %w", errno)
			}
			return nil
		}
		if err := call(kvmGetDeviceAttributeRequest); err != nil {
			return err
		}
		value |= uint32(1) << i.ppi
		return call(kvmSetDeviceAttributeRequest)
	})
	return err == nil, err
}
