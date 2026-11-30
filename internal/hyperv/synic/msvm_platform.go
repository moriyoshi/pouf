// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"time"

	"pouf/internal/hyperv/vmbus"
)

// MSVMARM64PlatformConfig supplies VM-owned memory, VM time and callbacks for
// the ARM64 firmware's platform devices. Callbacks must not reenter a device;
// the owner must serialize device access and stop the VM on callback errors.
type MSVMARM64PlatformConfig struct {
	Memory           vmbus.Memory
	Now              func() time.Time
	GenerationID     [16]byte
	GenerationNotify func() error
	WatchdogExpired  func() error
	SerialTransmit   func(base uint64, value byte) error
	SerialInterrupt  func(irq uint32, level bool) error
	Diagnostics      func(gpa uint64) error
	EventLog         func(gpa uint64) error
}

// MSVMARM64Platform assembles the fixed MSVM firmware-register and PL011
// layout. NVRAM is volatile, authenticated variables and secure boot are not
// implemented, and the owner must not treat this device as a security boundary.
// The owner supplies a pause-aware clock and drives Peripherals.Poll, including
// while the vCPU is idle. Reset, device lifetime and interrupt delivery remain
// the owner's responsibility.
type MSVMARM64Platform struct {
	Peripherals *MSVMARM64Peripherals
	firmware    *MSVMFirmwareMMIO
	watchdog    *MSVMWatchdog
	generation  *MSVMGenerationID
	uarts       [2]*MSVMPL011
}

// NewMSVMARM64VolatilePlatform explicitly opts into an in-memory NVRAM store.
func NewMSVMARM64VolatilePlatform(c MSVMARM64PlatformConfig) (*MSVMARM64Platform, error) {
	if c.Memory == nil || c.Now == nil || c.GenerationNotify == nil || c.WatchdogExpired == nil || c.SerialTransmit == nil || c.SerialInterrupt == nil || c.Diagnostics == nil || c.EventLog == nil {
		return nil, ErrConfig
	}
	nvram, err := NewMSVMInMemoryNVRAM(c.Memory)
	if err != nil {
		return nil, err
	}
	gen, err := NewMSVMGenerationID(c.Memory, c.GenerationID, c.GenerationNotify)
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
	firmware, err := NewMSVMFirmwareMMIO(nvram, gen, clock, crypto, watchdog, c.Diagnostics, c.EventLog)
	if err != nil {
		return nil, err
	}
	p := &MSVMARM64Platform{firmware: firmware, watchdog: watchdog, generation: gen}
	for i, port := range []struct {
		base uint64
		irq  uint32
	}{{MSVMPL011SecondBase, MSVMPL011SecondInterrupt}, {MSVMPL011ConsoleBase, MSVMPL011ConsoleInterrupt}} {
		uart, err := NewMSVMPL011(port.base, 24_000_000, c.Now, func(b byte) error { return c.SerialTransmit(port.base, b) }, func(level bool) error { return c.SerialInterrupt(port.irq, level) })
		if err != nil {
			return nil, err
		}
		p.uarts[i] = uart
	}
	p.Peripherals, err = NewMSVMARM64Peripherals(firmware, watchdog, p.uarts[0], p.uarts[1])
	if err != nil {
		return nil, err
	}
	return p, nil
}

// ReceiveSerial delivers bytes to the selected PL011 FIFO while stopped.
func (p *MSVMARM64Platform) ReceiveSerial(base uint64, data []byte) (int, error) {
	if p == nil {
		return 0, ErrConfig
	}
	switch base {
	case MSVMPL011SecondBase:
		return p.uarts[0].Receive(data)
	case MSVMPL011ConsoleBase:
		return p.uarts[1].Receive(data)
	default:
		return 0, ErrConfig
	}
}

// ReceiveSerialBuffered injects as many bytes as fit without FIFO overrun.
// The owner must keep the guest stopped and retry bytes that were not accepted.
func (p *MSVMARM64Platform) ReceiveSerialBuffered(base uint64, data []byte) (int, error) {
	if p == nil {
		return 0, ErrConfig
	}
	switch base {
	case MSVMPL011SecondBase:
		return p.uarts[0].ReceiveBuffered(data)
	case MSVMPL011ConsoleBase:
		return p.uarts[1].ReceiveBuffered(data)
	default:
		return 0, ErrConfig
	}
}

// UpdateGenerationID publishes a clone/restore ID and notifies the guest.
func (p *MSVMARM64Platform) UpdateGenerationID(id [16]byte) error {
	if p == nil {
		return ErrConfig
	}
	return p.generation.Update(id)
}
