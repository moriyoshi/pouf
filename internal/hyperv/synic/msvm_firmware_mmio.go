// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
)

// MSVMFirmwareMMIOBase is the ARM firmware's address/data register pair.
const MSVMFirmwareMMIOBase uint64 = 0xeffed000

// MSVMFirmwareWatchdog is supplied by the VM owner. Register is 0x27 (config),
// 0x28 (resolution), or 0x29 (count). A watchdog must actually arrange expiry
// rather than silently accepting an enable command.
type MSVMFirmwareWatchdog interface {
	ReadFirmwareWatchdog(register uint32) (uint32, error)
	WriteFirmwareWatchdog(register, value uint32) error
}

// MSVMFirmwareMMIO routes synchronous firmware accesses to platform services.
// It describes a VM with no persistent-memory NFIT. The callbacks must not call
// back into this dispatcher. The VMM must stop on returned errors and retain
// the service objects for the lifetime of the VM.
type MSVMFirmwareMMIO struct {
	mu             sync.Mutex
	address        uint32
	diagnosticsGPA uint32
	nvram          *MSVMNVRAM
	generation     *MSVMGenerationID
	clock          *MSVMClock
	crypto         *MSVMCrypto
	watchdog       MSVMFirmwareWatchdog
	diagnostics    func(gpa uint64) error
	eventLog       func(gpa uint64) error
}

func NewMSVMFirmwareMMIO(nvram *MSVMNVRAM, generation *MSVMGenerationID, clock *MSVMClock, crypto *MSVMCrypto, watchdog MSVMFirmwareWatchdog, diagnostics, eventLog func(gpa uint64) error) (*MSVMFirmwareMMIO, error) {
	if nvram == nil || generation == nil || clock == nil || crypto == nil || watchdog == nil || diagnostics == nil || eventLog == nil {
		return nil, errors.New("MSVM firmware MMIO requires all services")
	}
	return &MSVMFirmwareMMIO{nvram: nvram, generation: generation, clock: clock, crypto: crypto, watchdog: watchdog, diagnostics: diagnostics, eventLog: eventLog}, nil
}

// Access handles one 32-bit little-endian MMIO access, updating data on reads.
// The selector is shared across vCPUs, as it is a device register. Callers must
// serialize complete guest execution as required by their VMM's MMIO model.
func (f *MSVMFirmwareMMIO) Access(addr uint64, data []byte, write bool) error {
	return f.access(addr, data, write, nil)
}

// access dispatches the x86-only finalization callback under the same lock as
// the shared selector. ARM MMIO callers pass nil and reject this command.
func (f *MSVMFirmwareMMIO) access(addr uint64, data []byte, write bool, finalize func(uint32) error) error {
	if len(data) != 4 || (addr != MSVMFirmwareMMIOBase && addr != MSVMFirmwareMMIOBase+4) {
		return fmt.Errorf("invalid MSVM firmware MMIO access %#x size %d", addr, len(data))
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if addr == MSVMFirmwareMMIOBase {
		if write {
			f.address = binary.LittleEndian.Uint32(data)
		} else {
			binary.LittleEndian.PutUint32(data, f.address)
		}
		return nil
	}
	if !write {
		var value uint32
		switch f.address {
		case 0x27, 0x28, 0x29:
			var err error
			value, err = f.watchdog.ReadFirmwareWatchdog(f.address)
			if err != nil {
				return err
			}
		case 0x37: // NFIT size: this platform has no persistent memory.
		default:
			return fmt.Errorf("unsupported MSVM firmware read command %#x", f.address)
		}
		binary.LittleEndian.PutUint32(data, value)
		return nil
	}
	value := binary.LittleEndian.Uint32(data)
	switch f.address {
	case 0x1a: // x86 boot finalization; the host must configure MTRRs.
		if finalize == nil {
			return fmt.Errorf("unsupported MSVM firmware write command %#x", f.address)
		}
		if value < 32 || value > 52 {
			return fmt.Errorf("invalid x86 physical address width %d", value)
		}
		return finalize(value)
	case 0x0e:
		return f.generation.WritePointerLow(value)
	case 0x0f:
		return f.generation.WritePointerHigh(value)
	case 0x24:
		return f.nvram.HandleDescriptor(uint64(value))
	case 0x26:
		return f.crypto.HandleDescriptor(uint64(value))
	case 0x27, 0x28, 0x29:
		return f.watchdog.WriteFirmwareWatchdog(f.address, value)
	case 0x2b:
		f.diagnosticsGPA = value
		return nil
	case 0x2c:
		return f.diagnostics(uint64(f.diagnosticsGPA))
	case 0x30:
		return f.eventLog(uint64(value))
	case 0x34:
		return f.clock.GetTime(uint64(value))
	case 0x35:
		return f.clock.SetTime(uint64(value))
	default:
		return fmt.Errorf("unsupported MSVM firmware write command %#x", f.address)
	}
}
