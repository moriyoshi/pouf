// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"fmt"
)

// MSVMX64PCConfig describes the PC layout used by the x64 MSVM bootstrap
// experiment. The current runner supports only one vCPU. Entropy must be
// generated securely for every boot; BIOSGUID is the firmware's 16-byte EFI
// GUID representation. The owner must
// ensure that the vCPU, memory map, MMIO aperture and MTRR state actually
// match these records before entering the firmware.
type MSVMX64PCConfig struct {
	FirmwareSize uint64
	MemoryMiB    uint32
	// Q35SplitRAM selects 2 GiB below 4 GiB and the remainder above 4 GiB.
	// It is limited to the experimental 3/4/6/8 GiB Q35 configurations.
	Q35SplitRAM bool
	// ProcessorCount is the number of single-threaded cores in one socket.
	// Zero selects one; the current VM runner still supports only one.
	ProcessorCount uint32
	// ACPITables are complete, checksum-valid replacement tables; the caller
	// must ensure they describe the actual machine.
	ACPITables [][]byte
	// PCIeApertures describe firmware-enumerable roots. Their bus ranges must
	// be covered by the supplied MCFG table, and their UID must match the SSDT.
	// The caller must arrange the actual ECAM and BAR mappings separately.
	PCIeApertures    []MSVMPCIeAperture
	BIOSGUID         [16]byte
	Entropy          [64]byte
	SystemSerial     string
	ChassisAssetTag  string
	SerialConsole    bool
	MTRRsInitialized bool
}

// MSVMPCIeAperture describes one firmware-visible PCIe root bridge.
// Record layout: Microsoft mu_msvm BiosInterface.h (BSD-2-Clause-Patent).
// https://github.com/microsoft/mu_msvm/blob/main/MsvmPkg/Include/BiosInterface.h
type MSVMPCIeAperture struct {
	Segment              uint16
	StartBus, EndBus     uint8
	UID                  uint32
	LowBase, LowLength   uint64
	HighBase, HighLength uint64
}

func msvmX64SMBIOSStringValid(s string) bool {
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

// BuildMSVMX64PCConfig serializes the platform records for the known
// known PC and Q35 bootstrap configurations. It does not
// initialize MTRRs, create devices or validate an image's firmware layout.
func BuildMSVMX64PCConfig(c MSVMX64PCConfig) ([]byte, error) {
	if c.ProcessorCount == 0 {
		c.ProcessorCount = 1
	}
	if c.ProcessorCount > 64 || (c.Q35SplitRAM && c.MemoryMiB != 3072 && c.MemoryMiB != 4096 && c.MemoryMiB != 6144 && c.MemoryMiB != 8192) || (!c.Q35SplitRAM && (c.MemoryMiB == 6144 || c.MemoryMiB == 8192)) || (c.FirmwareSize != 6<<20 && c.FirmwareSize != 8<<20) ||
		(c.MemoryMiB != 64 && c.MemoryMiB != 256 && c.MemoryMiB != 1024 && c.MemoryMiB != 2048 && c.MemoryMiB != 3072 && c.MemoryMiB != 4096 && c.MemoryMiB != 6144 && c.MemoryMiB != 8192) ||
		c.BIOSGUID == [16]byte{} || c.Entropy == [64]byte{} ||
		!msvmX64SMBIOSStringValid(c.SystemSerial) || !msvmX64SMBIOSStringValid(c.ChassisAssetTag) {
		return nil, fmt.Errorf("invalid x64 MSVM PC configuration: %w", ErrConfig)
	}
	var blob []byte
	var count uint32
	add := func(kind uint32, data []byte) {
		start := len(blob)
		blob = append(blob, make([]byte, 8+(len(data)+7)&^7)...)
		binary.LittleEndian.PutUint32(blob[start:], kind)
		binary.LittleEndian.PutUint32(blob[start+4:], uint32(len(blob)-start))
		copy(blob[start+8:], data)
		count++
	}
	add(0, make([]byte, 8))
	bios := make([]byte, 8)
	binary.LittleEndian.PutUint32(bios, uint32(c.FirmwareSize/4096))
	add(1, bios)
	memory := make([]byte, 48)
	lowRAM := uint64(c.MemoryMiB) << 20
	if c.Q35SplitRAM {
		lowRAM = 2 << 30
		memory = append(memory, make([]byte, 24)...)
		binary.LittleEndian.PutUint64(memory[48:], 4<<30)
		binary.LittleEndian.PutUint64(memory[56:], (uint64(c.MemoryMiB)<<20)-lowRAM)
	} else if c.MemoryMiB == 4096 {
		// Three GiB below the PCI hole and one GiB above 4 GiB.
		lowRAM = 3 << 30
		memory = append(memory, make([]byte, 24)...)
		binary.LittleEndian.PutUint64(memory[48:], 4<<30)
		binary.LittleEndian.PutUint64(memory[56:], 1<<30)
	}
	binary.LittleEndian.PutUint64(memory[8:], 0xa0000)
	binary.LittleEndian.PutUint64(memory[24:], 0x100000)
	binary.LittleEndian.PutUint64(memory[32:], lowRAM-0x100000)
	add(3, memory)
	add(4, c.Entropy[:])
	add(5, c.BIOSGUID[:])
	if c.SystemSerial != "" {
		add(6, append([]byte(c.SystemSerial), 0))
	}
	if c.ChassisAssetTag != "" {
		add(9, append([]byte(c.ChassisAssetTag), 0))
	}
	flags := uint64(1 << 31) // PCI resources are preassigned.
	if c.SerialConsole {
		flags |= 1 | 1<<7
	}
	if c.MTRRsInitialized {
		flags |= 1 << 28
	}
	flagRecord := make([]byte, 8)
	binary.LittleEndian.PutUint64(flagRecord, flags)
	add(0x12, flagRecord)
	cpu := make([]byte, 16)
	// Processor information layout: Microsoft OpenVMM UEFI interface (MIT).
	// https://github.com/microsoft/openvmm/blob/main/vm/loader/src/uefi/config.rs
	binary.LittleEndian.PutUint32(cpu, c.ProcessorCount)     // maximum
	binary.LittleEndian.PutUint32(cpu[4:], c.ProcessorCount) // present
	binary.LittleEndian.PutUint32(cpu[8:], c.ProcessorCount) // processors per socket
	binary.LittleEndian.PutUint32(cpu[12:], 1)               // one thread per core
	add(0x13, cpu)
	mmio := make([]byte, 32)
	binary.LittleEndian.PutUint64(mmio, 0xc0000000/4096)
	binary.LittleEndian.PutUint64(mmio[8:], 0x40000000/4096)
	add(0x14, mmio)
	for _, table := range c.ACPITables {
		if len(table) < 36 || len(table) > 4096 || uint64(binary.LittleEndian.Uint32(table[4:8])) != uint64(len(table)) {
			return nil, fmt.Errorf("invalid x64 MSVM ACPI table: %w", ErrConfig)
		}
		var sum byte
		for _, b := range table {
			sum += b
		}
		if sum != 0 || len(blob)+8+((len(table)+7)&^7) > 4096 {
			return nil, fmt.Errorf("invalid or oversized x64 MSVM ACPI configuration: %w", ErrConfig)
		}
		add(0x16, table)
	}
	if len(c.PCIeApertures) != 0 {
		if len(c.PCIeApertures) > (4096-len(blob)-8)/40 {
			return nil, fmt.Errorf("oversized x64 MSVM PCIe configuration: %w", ErrConfig)
		}
		var mcfg []byte
		for _, table := range c.ACPITables {
			if string(table[:4]) == "MCFG" {
				if mcfg != nil || len(table) < 60 || (len(table)-44)%16 != 0 {
					return nil, fmt.Errorf("invalid x64 MSVM MCFG: %w", ErrConfig)
				}
				mcfg = table
			}
		}
		entries := make([]byte, 40*len(c.PCIeApertures))
		for i, a := range c.PCIeApertures {
			if a.EndBus < a.StartBus || a.LowBase+a.LowLength < a.LowBase || a.HighBase+a.HighLength < a.HighBase ||
				(a.LowLength != 0 && a.LowBase+a.LowLength > 1<<32) || (a.HighLength != 0 && a.HighBase < 1<<32) {
				return nil, fmt.Errorf("invalid x64 MSVM PCIe aperture: %w", ErrConfig)
			}
			covered := false
			for p := 44; p+16 <= len(mcfg); p += 16 {
				if binary.LittleEndian.Uint16(mcfg[p+8:]) == a.Segment && mcfg[p+10] <= a.StartBus && mcfg[p+11] >= a.EndBus {
					covered = true
				}
			}
			if !covered {
				return nil, fmt.Errorf("x64 MSVM PCIe aperture lacks matching MCFG: %w", ErrConfig)
			}
			entry := entries[i*40:]
			binary.LittleEndian.PutUint16(entry, a.Segment)
			entry[2], entry[3] = a.StartBus, a.EndBus
			binary.LittleEndian.PutUint32(entry[4:], a.UID)
			binary.LittleEndian.PutUint64(entry[8:], a.LowBase)
			binary.LittleEndian.PutUint64(entry[16:], a.LowLength)
			binary.LittleEndian.PutUint64(entry[24:], a.HighBase)
			binary.LittleEndian.PutUint64(entry[32:], a.HighLength)
		}
		add(0x28, entries)
	}
	binary.LittleEndian.PutUint32(blob[8:], count)
	binary.LittleEndian.PutUint32(blob[12:], uint32(len(blob)))
	return blob, nil
}
