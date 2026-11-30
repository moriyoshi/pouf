// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import "time"

// MSVMARM64Peripherals groups the firmware registers, watchdog and both PL011
// ports for the MSVM ARM64 layout. The owner serializes all accesses, drives
// Poll at or before Deadline even when the vCPU is idle, and stops the VM if
// any callback fails. The devices' clocks must advance with VM time, not while
// the VM is paused. This object does not own or reset the supplied devices.
type MSVMARM64Peripherals struct {
	bus      *KVMARM64MMIOBus
	watchdog *MSVMWatchdog
	uarts    [2]*MSVMPL011
}

func NewMSVMARM64Peripherals(firmware *MSVMFirmwareMMIO, watchdog *MSVMWatchdog, second, console *MSVMPL011) (*MSVMARM64Peripherals, error) {
	if firmware == nil || watchdog == nil || firmware.watchdog != watchdog || second == nil || console == nil || second.base != MSVMPL011SecondBase || console.base != MSVMPL011ConsoleBase {
		return nil, ErrConfig
	}
	bus, err := NewKVMARM64MMIOBus([]KVMARM64MMIORegion{
		{Base: MSVMFirmwareMMIOBase, Size: 8, Access: firmware.Access},
		{Base: MSVMPL011SecondBase, Size: 4096, Access: second.Access},
		{Base: MSVMPL011ConsoleBase, Size: 4096, Access: console.Access},
	})
	if err != nil {
		return nil, err
	}
	return &MSVMARM64Peripherals{bus: bus, watchdog: watchdog, uarts: [2]*MSVMPL011{second, console}}, nil
}

// MMIOBus returns the borrowed immutable routing table.
func (p *MSVMARM64Peripherals) MMIOBus() *KVMARM64MMIOBus {
	if p == nil {
		return nil
	}
	return p.bus
}

// Deadline is the earliest armed device deadline in VM time.
func (p *MSVMARM64Peripherals) Deadline() (time.Time, bool) {
	if p == nil {
		return time.Time{}, false
	}
	deadline, armed := p.watchdog.Deadline()
	for _, uart := range p.uarts {
		if d, ok := uart.Deadline(); ok && (!armed || d.Before(deadline)) {
			deadline, armed = d, true
		}
	}
	return deadline, armed
}

// Poll runs all due watchdog and serial receive timers.
func (p *MSVMARM64Peripherals) Poll() error {
	if p == nil {
		return ErrConfig
	}
	if err := p.watchdog.Poll(); err != nil {
		return err
	}
	for _, uart := range p.uarts {
		if err := uart.Poll(); err != nil {
			return err
		}
	}
	return nil
}
