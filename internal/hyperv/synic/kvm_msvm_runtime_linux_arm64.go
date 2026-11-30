// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"context"
	"errors"
	"time"

	"pouf/internal/hyperv/vmbus"
)

// KVMARM64MSVMRuntimeConfig supplies the resources for an experimental,
// MSVM runtime. Firmware must use the Hyper-V SMCCC conduit.
// Platform.Memory, Platform.Now and Platform.SerialInterrupt must be nil; the
// runtime binds them to Machine and Clock. All other platform callbacks and
// the hypercall authorization policy are supplied explicitly by the owner.
type KVMARM64MSVMRuntimeConfig struct {
	Machine               *KVMARM64Machine
	Firmware              []byte
	FirmwareConfiguration []byte
	Clock                 *VMClock
	HeartbeatInstance     vmbus.GUID
	Devices               []vmbus.AdapterDevice
	Authorize             func(KVMARM64SMCCCTrap) error
	// LegacySMCCC must match Machine's legacy-control filter configuration.
	// SyntheticTimers enables experimental message-mode register handling.
	// Timer privileges are not yet advertised to guests.
	SyntheticTimers bool
	LegacySMCCC     bool
	Platform        MSVMARM64PlatformConfig
	PollInterval    time.Duration
}

// KVMARM64MSVMRuntime combines firmware loading, volatile platform devices,
// the Hyper-V partition and a serialized vCPU frontend. The owner supplies and retains
// the machine, RAM, clock, backends and firmware, must keep ctx live through
// Close, serialize all VM/device operations, enforce guest instruction and
// DMA stability, and handle unrecognized KVM exits. Start the clock before
// stepping and stop vCPUs/workers before pausing it or calling Close. This
// type does not provide a complete VM lifecycle, pause or reset implementation.
type KVMARM64MSVMRuntime struct {
	hyperv   *KVMARM64HyperV
	platform *MSVMARM64Platform
	frontend *KVMARM64Frontend
	clock    *VMClock
	closed   bool
}

// NewKVMARM64MSVMRuntime loads firmware into an already created, stopped KVM
// machine and attaches the runtime devices. If loading or register setup fails,
// guest state may be partial: discard or fully reinitialize the machine.
func NewKVMARM64MSVMRuntime(ctx context.Context, c KVMARM64MSVMRuntimeConfig) (_ *KVMARM64MSVMRuntime, err error) {
	if ctx == nil || c.Machine == nil || c.Machine.closed || c.Clock == nil || c.Authorize == nil || c.Platform.Memory != nil || c.Platform.Now != nil || c.Platform.SerialInterrupt != nil {
		return nil, ErrConfig
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	pc := c.Platform
	pc.Memory, pc.Now, pc.SerialInterrupt = c.Machine.Memory, c.Clock.Now, c.Machine.SetSPILevel
	platform, err := NewMSVMARM64VolatilePlatform(pc)
	if err != nil {
		return nil, err
	}
	h, err := NewKVMARM64HyperV(ctx, KVMARM64HyperVConfig{Machine: c.Machine, HeartbeatInstance: c.HeartbeatInstance, Devices: c.Devices, ReferenceCounter: c.Clock.ReferenceCounter, SyntheticTimers: c.SyntheticTimers, Authorize: c.Authorize, LegacySMCCC: c.LegacySMCCC})
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, h.Close())
		}
	}()
	if err = c.Machine.LoadMSVMARM64Firmware(c.Firmware, c.FirmwareConfiguration); err != nil {
		return nil, err
	}
	frontend, err := NewKVMARM64Frontend(h, platform.Peripherals.MMIOBus(), c.PollInterval, c.Clock.Now, platform.Peripherals.Poll)
	if err != nil {
		return nil, err
	}
	return &KVMARM64MSVMRuntime{hyperv: h, platform: platform, frontend: frontend, clock: c.Clock}, nil
}

func (r *KVMARM64MSVMRuntime) Step(ctx context.Context) (KVMARM64Step, error) {
	if r == nil || r.closed || !r.clock.Running() {
		return KVMARM64Step{}, ErrConfig
	}
	return r.frontend.Step(ctx)
}

func (r *KVMARM64MSVMRuntime) AcknowledgeUnhandled() error {
	if r == nil || r.closed {
		return ErrConfig
	}
	return r.frontend.AcknowledgeUnhandled()
}

func (r *KVMARM64MSVMRuntime) Snapshot() (vmbus.AdapterSnapshot, error) {
	if r == nil || r.closed {
		return vmbus.AdapterSnapshot{}, ErrConfig
	}
	return r.hyperv.Snapshot()
}

func (r *KVMARM64MSVMRuntime) ReceiveSerial(base uint64, data []byte) (int, error) {
	if r == nil || r.closed {
		return 0, ErrConfig
	}
	return r.platform.ReceiveSerial(base, data)
}

// ReceiveSerialBuffered injects available bytes while the vCPU is stopped.
func (r *KVMARM64MSVMRuntime) ReceiveSerialBuffered(base uint64, data []byte) (int, error) {
	if r == nil || r.closed {
		return 0, ErrConfig
	}
	return r.platform.ReceiveSerialBuffered(base, data)
}

// Close stops the vCPU wakeup worker before resetting VMBus and SynIC pages.
// Failed teardown must be retried while the machine remains stopped and alive.
// It does not close the borrowed machine, disk, network or clock.
func (r *KVMARM64MSVMRuntime) Close() error {
	if r == nil {
		return ErrConfig
	}
	if r.closed {
		return nil
	}
	if err := r.frontend.Close(); err != nil {
		return err
	}
	if err := r.hyperv.Close(); err != nil {
		return err
	}
	r.closed = true
	return nil
}
