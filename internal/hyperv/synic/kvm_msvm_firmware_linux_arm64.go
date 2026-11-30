// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"encoding/binary"
	"fmt"
)

const (
	MSVMARM64ImageSize  = 8 << 20
	MSVMARM64StackBase  = uint64(0x800000)
	MSVMARM64PageTables = uint64(0x820000)
	MSVMARM64ConfigBase = uint64(0x824000)
	msvmARM64MaxConfig  = 1 << 20
)

// msvmBootstrapRAMEnd bounds the initial 4 GiB identity map. The remaining
// low-address aperture must be reserved for MMIO, including fixed MSVM devices.
func (m *KVMARM64Machine) msvmBootstrapRAMEnd() (uint64, error) {
	if m == nil || m.Memory == nil {
		return 0, ErrConfig
	}
	var end uint64
	for _, r := range m.Memory.regions {
		size := uint64(len(r.Data))
		if size == 0 || r.GPA > (3<<30) || size > (3<<30)-r.GPA {
			return 0, fmt.Errorf("firmware bootstrap RAM outside supported window: %w", ErrConfig)
		}
		if r.GPA+size > end {
			end = r.GPA + size
		}
	}
	if end == 0 || end%4096 != 0 {
		return 0, ErrConfig
	}
	return end, nil
}

// msvmARM64BootstrapTables builds four 4 KiB ARM64 translation tables. A
// single boundary may need L2 and L3 tables for MiB- and 4 KiB-sized RAM.
func msvmARM64BootstrapTables(normalEnd uint64) ([]byte, error) {
	const gib = uint64(1 << 30)
	const mib2 = uint64(2 << 20)
	if normalEnd == 0 || normalEnd > 3*gib || normalEnd%4096 != 0 {
		return nil, ErrConfig
	}
	tables := make([]byte, 4*4096)
	binary.LittleEndian.PutUint64(tables, MSVMARM64PageTables+4096|3)
	leaf := func(addr uint64, normal, page bool) uint64 {
		result := addr | 1<<54 | 0x701
		if !normal {
			result |= 4
		}
		if page {
			result |= 2
		}
		return result
	}
	for l1 := uint64(0); l1 < 4; l1++ {
		start := l1 * gib
		switch {
		case normalEnd <= start:
			binary.LittleEndian.PutUint64(tables[4096+l1*8:], leaf(start, false, false))
		case normalEnd >= start+gib:
			binary.LittleEndian.PutUint64(tables[4096+l1*8:], leaf(start, true, false))
		default:
			binary.LittleEndian.PutUint64(tables[4096+l1*8:], MSVMARM64PageTables+8192|3)
			for l2 := uint64(0); l2 < 512; l2++ {
				base := start + l2*mib2
				switch {
				case normalEnd <= base:
					binary.LittleEndian.PutUint64(tables[8192+l2*8:], leaf(base, false, false))
				case normalEnd >= base+mib2:
					binary.LittleEndian.PutUint64(tables[8192+l2*8:], leaf(base, true, false))
				default:
					binary.LittleEndian.PutUint64(tables[8192+l2*8:], MSVMARM64PageTables+12288|3)
					for l3 := uint64(0); l3 < 512; l3++ {
						addr := base + l3*4096
						binary.LittleEndian.PutUint64(tables[12288+l3*8:], leaf(addr, addr < normalEnd, true))
					}
				}
			}
		}
	}
	return tables, nil
}

// LoadMSVMARM64Firmware installs an 8 MiB Microsoft ARM64 UEFI image and its
// caller-supplied platform configuration blob, then sets the bootstrap vCPU's
// initial EL1 state. This layout follows the MIT-licensed OpenVMM ARM64 loader.
// A nil blob is useful only for diagnosing early firmware startup: the firmware
// requires a valid platform configuration to boot. This function does not
// construct that configuration or implement the firmware's MMIO services.
// BuildMSVMARM64Config can build the required platform records separately.
//
// The initial identity mapping treats the range below the highest RAM end as
// normal memory and the remainder of the low 4 GiB as device memory. This
// loader supports RAM below 3 GiB and requires all MMIO to be above that RAM.
// The owner must stop all vCPUs and quiesce devices before calling it, must
// not race any machine method, and must
// discard or completely reinitialize the machine if a register write fails.
func (m *KVMARM64Machine) LoadMSVMARM64Firmware(image, config []byte) error {
	if m == nil || m.closed || len(m.VCPUs) == 0 || len(image) != MSVMARM64ImageSize || len(config) > msvmARM64MaxConfig {
		return ErrConfig
	}
	for _, v := range m.VCPUs {
		if v.running.Load() {
			return ErrConfig
		}
	}
	normalEnd, err := m.msvmBootstrapRAMEnd()
	if err != nil {
		return err
	}
	if m.distributor < normalEnd || m.redistributor < normalEnd || m.distributor >= 1<<32 || m.redistributor >= 1<<32 {
		return fmt.Errorf("firmware bootstrap GIC outside device window: %w", ErrConfig)
	}
	tables, err := msvmARM64BootstrapTables(normalEnd)
	if err != nil {
		return err
	}
	configSize := (uint64(len(config)) + 4095) &^ uint64(4095)
	if configSize == 0 {
		configSize = 4096
	}
	total := MSVMARM64ConfigBase + configSize
	if err := m.Memory.Validate(0, total); err != nil {
		return err
	}
	if err := m.Memory.Write(0, image); err != nil {
		return err
	}
	// Reserve a 128 KiB stack and four zeroed page-table pages.
	clearArea := make([]byte, MSVMARM64ConfigBase-MSVMARM64StackBase)
	copy(clearArea[MSVMARM64PageTables-MSVMARM64StackBase:], tables)
	if err := m.Memory.Write(MSVMARM64StackBase, clearArea); err != nil {
		return err
	}
	configPage := make([]byte, configSize)
	copy(configPage, config)
	if err := m.Memory.Write(MSVMARM64ConfigBase, configPage); err != nil {
		return err
	}
	state := KVMARM64BootState{PC: 0x1000, PSTATE: 5, SystemRegisters: true, TTBR0EL1: MSVMARM64PageTables, TCREL1: 0x903510, MAIREL1: 0x44aa00ff44aa00ff, SCTLREL1: 0x30d01805}
	state.X[0], state.X[1], state.X[2] = 0x1000, MSVMARM64PageTables, 0 // Hyper-V platform
	return m.SetBootState(0, state)
}
