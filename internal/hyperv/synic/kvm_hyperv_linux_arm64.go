// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"context"
	"encoding/binary"
	"time"

	"pouf/internal/hyperv/vmbus"
)

// KVMARM64HyperVConfig describes a Hyper-V partition attached to
// an existing KVM machine. Authorize must enforce the caller and partition
// privilege policy; validating an HVC instruction alone is not authorization.
type KVMARM64HyperVConfig struct {
	Machine           *KVMARM64Machine
	HeartbeatInstance vmbus.GUID
	Devices           []vmbus.AdapterDevice
	ReferenceCounter  func() (uint64, error)
	// SyntheticTimers enables message-mode registers; the owner must schedule Tick.
	SyntheticTimers bool
	Authorize       func(KVMARM64SMCCCTrap) error
	LegacySMCCC     bool
}

// KVMARM64HyperV joins SynIC overlays and the standard SMCCC dispatcher to a
// machine. The owner serializes all methods, vCPU execution,
// device DMA and mappings. In particular, it must stabilize guest page tables
// and TLB state throughout instruction validation and dispatch. It drives
// Tick while idle, handles other KVM exits, and stops execution and workers
// before Close. The construction context must stay live through successful
// Close, because overlay removal uses it. This is not a complete VM runner or
// a firmware loader.
type KVMARM64HyperV struct {
	machine     *KVMARM64Machine
	partition   *Partition
	vps         []kvmARM64HyperVVP
	closed      bool
	legacySMCCC bool
}

type kvmARM64HyperVVP struct {
	fd       int
	run      []byte
	validate func(KVMARM64SMCCCTrap) error
}

func NewKVMARM64HyperV(ctx context.Context, c KVMARM64HyperVConfig) (*KVMARM64HyperV, error) {
	if ctx == nil || c.Machine == nil || c.Machine.closed || (len(c.Machine.VCPUs) == 0 || (len(c.Machine.VCPUs) > 1 && !c.Machine.psci)) || c.Authorize == nil || c.LegacySMCCC != c.Machine.legacySMCCC {
		return nil, ErrConfig
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	vps := make([]kvmARM64HyperVVP, len(c.Machine.VCPUs))
	for i := range vps {
		fd, run, err := c.Machine.VCPUAccess(uint32(i))
		if err != nil {
			return nil, err
		}
		validate, err := NewKVMARM64HVCValidator(fd, c.Machine.Memory, c.Authorize)
		if err != nil {
			return nil, err
		}
		vps[i] = kvmARM64HyperVVP{fd: fd, run: run, validate: validate}
	}
	overlay, err := newKVMSynICOverlay(ctx, c.Machine.Memory, c.Machine.Quiescer, c.Machine.remappableRAM)
	if err != nil {
		return nil, err
	}
	p, err := NewPartition(PartitionConfig{Memory: c.Machine.Memory, Injector: c.Machine.Injector, VPCount: uint32(len(vps)), HeartbeatInstance: c.HeartbeatInstance, SynICInitiallyEnabled: true, SynICPageOverlay: overlay, Devices: c.Devices, ReferenceCounter: c.ReferenceCounter, SyntheticTimers: c.SyntheticTimers, RejectGPADLOverlayAliases: true})
	if err != nil {
		return nil, err
	}
	return &KVMARM64HyperV{machine: c.Machine, partition: p, vps: vps, legacySMCCC: c.LegacySMCCC}, nil
}

// Snapshot returns device state for diagnostics while the runtime is live.
func (h *KVMARM64HyperV) Snapshot() (vmbus.AdapterSnapshot, error) {
	if h == nil || h.closed {
		return vmbus.AdapterSnapshot{}, ErrConfig
	}
	return h.partition.Snapshot(), nil
}

// HandleSMCCC handles a stopped vCPU's KVM hypercall exit. It does not enter
// the vCPU or poll devices. On error, the caller must stop the VM.
func (h *KVMARM64HyperV) HandleSMCCC() error { return h.HandleSMCCCFor(0) }

// HandleSMCCCFor dispatches a hypercall from the indicated stopped vCPU.
func (h *KVMARM64HyperV) HandleSMCCCFor(vp uint32) error {
	if h == nil || h.closed || vp >= uint32(len(h.vps)) {
		return ErrConfig
	}
	v := h.vps[vp]
	if h.legacySMCCC && isLegacySMCCCControl(binary.LittleEndian.Uint64(v.run[32:])) {
		return HandleKVMARM64LegacySMCCC(v.fd, v.run, h.partition, 1, vp, v.validate)
	}
	return HandleKVMARM64SMCCC(v.fd, v.run, h.partition, 1, vp, v.validate)
}

func (h *KVMARM64HyperV) Tick(now time.Time) error {
	if h == nil || h.closed {
		return ErrConfig
	}
	return h.partition.Tick(1, now)
}

// Close resets device and overlay state; failures are retryable while the
// machine remains stopped. The machine itself remains owned by the caller.
func (h *KVMARM64HyperV) Close() error {
	if h == nil {
		return ErrConfig
	}
	if h.closed {
		return nil
	}
	if _, err := h.partition.Reset(); err != nil {
		return err
	}
	h.closed = true
	return nil
}
