// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"encoding/binary"
	"fmt"
)

// MSVMARM64MMIORange describes a page-aligned guest physical MMIO aperture.
// A zero size is permitted only for the absent high MMIO aperture.
type MSVMARM64MMIORange struct{ Base, Size uint64 }

// MSVMARM64Config supplies VM-specific firmware configuration. BIOSGUID is
// the 16-byte EFI GUID representation (first three fields little-endian).
// Entropy must come from a cryptographically secure per-boot source. ACPI
// tables must be complete, checksum-valid ACPI description tables. The owner
// is responsible for matching them to actual emulated hardware. SerialConsole
// selects COM1 for the firmware console and requires Serial to be enabled.
type MSVMARM64Config struct {
	BIOSGUID          [16]byte
	SystemSerial      string
	ChassisAssetTag   string
	Entropy           [64]byte
	LowMMIO, HighMMIO MSVMARM64MMIORange
	Serial, VMBus     bool
	SerialConsole     bool
	ACPITables        [][]byte
}

func msvmSMBIOSStringValid(s string) bool {
	if len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func msvmRangeValid(r MSVMARM64MMIORange) bool {
	return r.Base%4096 == 0 && r.Size%4096 == 0 && r.Base <= ^uint64(0)-r.Size && (r.Size != 0 || r.Base == 0)
}

// BuildMSVMARM64Config encodes the mandatory MSVM platform records and GIC
// location using the MIT-licensed OpenVMM firmware configuration format. It
// does not construct ACPI, establish device availability, or validate firmware
// compatibility. Callers must keep the machine stopped and serialize teardown.
func (m *KVMARM64Machine) BuildMSVMARM64Config(c MSVMARM64Config) ([]byte, error) {
	if m == nil || m.closed || m.Memory == nil || len(m.VCPUs) == 0 || c.BIOSGUID == [16]byte{} || c.Entropy == [64]byte{} || c.SerialConsole && !c.Serial || !msvmSMBIOSStringValid(c.SystemSerial) || !msvmSMBIOSStringValid(c.ChassisAssetTag) || !msvmRangeValid(c.LowMMIO) || !msvmRangeValid(c.HighMMIO) || c.LowMMIO.Size == 0 || c.LowMMIO.Base < 1<<30 || c.LowMMIO.Base+c.LowMMIO.Size > 1<<32 || (c.HighMMIO.Size != 0 && c.HighMMIO.Base < 1<<32) {
		return nil, ErrConfig
	}
	lowEnd := c.LowMMIO.Base + c.LowMMIO.Size
	redistSize := uint64(len(m.VCPUs)) * 131072
	if m.distributor < c.LowMMIO.Base || m.distributor+65536 > lowEnd || m.redistributor < c.LowMMIO.Base || m.redistributor+redistSize > lowEnd {
		return nil, fmt.Errorf("GIC outside firmware MMIO aperture: %w", ErrConfig)
	}
	normalEnd, err := m.msvmBootstrapRAMEnd()
	if err != nil {
		return nil, err
	}
	if c.LowMMIO.Base < normalEnd {
		return nil, fmt.Errorf("firmware MMIO overlaps bootstrap normal memory: %w", ErrConfig)
	}
	for _, r := range m.Memory.regions {
		size := uint64(len(r.Data))
		if overlaps(r.GPA, size, c.LowMMIO.Base, c.LowMMIO.Size) || (c.HighMMIO.Size != 0 && overlaps(r.GPA, size, c.HighMMIO.Base, c.HighMMIO.Size)) {
			return nil, ErrConfig
		}
	}
	for _, table := range c.ACPITables {
		if len(table) < 36 || len(table) > msvmARM64MaxConfig || uint64(binary.LittleEndian.Uint32(table[4:8])) != uint64(len(table)) {
			return nil, ErrConfig
		}
		var sum byte
		for _, v := range table {
			sum += v
		}
		if sum != 0 {
			return nil, ErrConfig
		}
	}
	blob := make([]byte, 0, 512)
	count := uint32(0)
	add := func(kind uint32, data []byte) error {
		padded := (len(data) + 7) &^ 7
		if padded > msvmARM64MaxConfig-8-len(blob) {
			return ErrConfig
		}
		start := len(blob)
		blob = append(blob, make([]byte, 8+padded)...)
		binary.LittleEndian.PutUint32(blob[start:], kind)
		binary.LittleEndian.PutUint32(blob[start+4:], uint32(8+padded))
		copy(blob[start+8:], data)
		count++
		return nil
	}
	if err := add(0, make([]byte, 8)); err != nil {
		return nil, err
	}
	bios := make([]byte, 8)
	binary.LittleEndian.PutUint32(bios, MSVMARM64ImageSize/4096)
	if err := add(1, bios); err != nil {
		return nil, err
	}
	memory := make([]byte, len(m.Memory.regions)*24)
	for j, r := range m.Memory.regions {
		binary.LittleEndian.PutUint64(memory[j*24:], r.GPA)
		binary.LittleEndian.PutUint64(memory[j*24+8:], uint64(len(r.Data)))
	}
	if err := add(3, memory); err != nil {
		return nil, err
	}
	if err := add(4, c.Entropy[:]); err != nil {
		return nil, err
	}
	if err := add(5, c.BIOSGUID[:]); err != nil {
		return nil, err
	}
	for _, entry := range []struct {
		kind  uint32
		value string
	}{{6, c.SystemSerial}, {9, c.ChassisAssetTag}} {
		if entry.value != "" {
			if err := add(entry.kind, append([]byte(entry.value), 0)); err != nil {
				return nil, err
			}
		}
	}
	mmio := make([]byte, 32)
	binary.LittleEndian.PutUint64(mmio, c.LowMMIO.Base/4096)
	binary.LittleEndian.PutUint64(mmio[8:], c.LowMMIO.Size/4096)
	binary.LittleEndian.PutUint64(mmio[16:], c.HighMMIO.Base/4096)
	binary.LittleEndian.PutUint64(mmio[24:], c.HighMMIO.Size/4096)
	if err := add(0x14, mmio); err != nil {
		return nil, err
	}
	processor := make([]byte, 16)
	n := uint32(len(m.VCPUs))
	binary.LittleEndian.PutUint32(processor, n)
	binary.LittleEndian.PutUint32(processor[4:], n)
	binary.LittleEndian.PutUint32(processor[8:], n)
	binary.LittleEndian.PutUint32(processor[12:], 1)
	if err := add(0x13, processor); err != nil {
		return nil, err
	}
	flags := uint64(1 << 31) // PCI resources are preassigned by the VMM.
	if c.Serial {
		flags |= 1
	}
	if c.SerialConsole {
		flags |= 1 << 7 // Firmware ConsoleMode COM1.
	}
	if !c.VMBus {
		flags |= 1 << 30
	}
	bits := make([]byte, 8)
	binary.LittleEndian.PutUint64(bits, flags)
	if err := add(0x12, bits); err != nil {
		return nil, err
	}
	gic := make([]byte, 16)
	binary.LittleEndian.PutUint64(gic, m.distributor)
	binary.LittleEndian.PutUint64(gic[8:], m.redistributor)
	if err := add(0x23, gic); err != nil {
		return nil, err
	}
	for _, table := range c.ACPITables {
		if err := add(0x16, table); err != nil {
			return nil, err
		}
	}
	binary.LittleEndian.PutUint32(blob[8:], count)
	binary.LittleEndian.PutUint32(blob[12:], uint32(len(blob)))
	return blob, nil
}
