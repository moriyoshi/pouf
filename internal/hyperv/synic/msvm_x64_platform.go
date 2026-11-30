// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"time"

	"pouf/internal/hyperv/vmbus"
)

// MSVMX64PlatformConfig supplies VM-owned services. Now must follow VM time
// while paused; callbacks must not reenter the platform. BootFinalize must
// configure the virtual CPUs' MTRRs, and errors must stop the VM.
type MSVMX64PlatformConfig struct {
	Memory           vmbus.Memory
	Now              func() time.Time
	GenerationID     [16]byte
	GenerationNotify func() error
	WatchdogExpired  func() error
	BootFinalize     func(physicalAddressBits uint32) error
	Diagnostics      func(gpa uint64) error
	EventLog         func(gpa uint64) error
}

// MSVMX64Platform contains firmware port services with volatile NVRAM. The
// owner routes I/O operations, serializes VM/device access, and polls the
// watchdog even when the guest is idle. It is not a complete VM backend and
// provides neither authenticated variables nor secure boot.
type MSVMX64Platform struct {
	IO         *MSVMFirmwareIO
	watchdog   *MSVMWatchdog
	generation *MSVMGenerationID
}

func NewMSVMX64VolatilePlatform(c MSVMX64PlatformConfig) (*MSVMX64Platform, error) {
	if c.Memory == nil || c.Now == nil || c.GenerationNotify == nil || c.WatchdogExpired == nil || c.BootFinalize == nil || c.Diagnostics == nil || c.EventLog == nil {
		return nil, ErrConfig
	}
	nvram, err := NewMSVMInMemoryNVRAM(c.Memory)
	if err != nil {
		return nil, err
	}
	generation, err := NewMSVMGenerationID(c.Memory, c.GenerationID, c.GenerationNotify)
	if err != nil {
		return nil, err
	}
	clock, err := NewMSVMClock(c.Memory, c.Now)
	if err != nil {
		return nil, err
	}
	crypto, err := NewMSVMCrypto(c.Memory)
	if err != nil {
		return nil, err
	}
	watchdog, err := NewMSVMWatchdog(c.Now, c.WatchdogExpired)
	if err != nil {
		return nil, err
	}
	firmware, err := NewMSVMFirmwareMMIO(nvram, generation, clock, crypto, watchdog, c.Diagnostics, c.EventLog)
	if err != nil {
		return nil, err
	}
	port, err := NewMSVMFirmwareIOWithBootFinalize(firmware, c.BootFinalize)
	if err != nil {
		return nil, err
	}
	return &MSVMX64Platform{IO: port, watchdog: watchdog, generation: generation}, nil
}

// Poll checks the firmware watchdog. The VM owner must call it at its deadline.
func (p *MSVMX64Platform) Poll() error {
	if p == nil || p.watchdog == nil {
		return ErrConfig
	}
	return p.watchdog.Poll()
}

// Deadline reports when the VM-time watchdog must next be polled.
func (p *MSVMX64Platform) Deadline() (time.Time, bool) {
	if p == nil || p.watchdog == nil {
		return time.Time{}, false
	}
	return p.watchdog.Deadline()
}

// UpdateGenerationID publishes a new identity and notifies the guest as needed.
func (p *MSVMX64Platform) UpdateGenerationID(id [16]byte) error {
	if p == nil || p.generation == nil {
		return ErrConfig
	}
	return p.generation.Update(id)
}
