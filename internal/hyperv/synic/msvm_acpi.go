// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"fmt"
)

// MSVMARM64ACPITopology describes a GICv3 and its per-vCPU MPIDR values.
// Redistributors must be laid out in VP order at 128 KiB intervals. The
// caller must supply the actual vCPU MPIDRs and addresses used by the VM.
type MSVMARM64ACPITopology struct {
	Distributor, Redistributor uint64
	MPIDRs                     []uint64
}

// BuildMSVMARM64MADT builds an ACPI 6.x MADT for the specified GICv3 topology.
// The returned table can be supplied as a firmware replacement table. This
// does not create the other ACPI tables, an interrupt controller, or CPUs.
func BuildMSVMARM64MADT(t MSVMARM64ACPITopology) ([]byte, error) {
	const distSize = uint64(1 << 16)
	const redistStride = uint64(1 << 17)
	const affinityMask = uint64(0xff00ffffff)
	if len(t.MPIDRs) == 0 || len(t.MPIDRs) > 256 || t.Distributor%distSize != 0 || t.Redistributor%distSize != 0 || t.Distributor > ^uint64(0)-distSize || t.Redistributor > ^uint64(0)-uint64(len(t.MPIDRs))*redistStride {
		return nil, ErrConfig
	}
	if t.Distributor < t.Redistributor+uint64(len(t.MPIDRs))*redistStride && t.Redistributor < t.Distributor+distSize {
		return nil, fmt.Errorf("GIC distributor and redistributors overlap: %w", ErrConfig)
	}
	seen := make(map[uint64]bool, len(t.MPIDRs))
	for _, mpidr := range t.MPIDRs {
		aff := mpidr & affinityMask
		if seen[aff] {
			return nil, fmt.Errorf("duplicate MPIDR affinity: %w", ErrConfig)
		}
		seen[aff] = true
	}
	const header = 36
	const madtFixed = 8
	const gicdSize = 24
	const giccSize = 80
	out := make([]byte, header+madtFixed+gicdSize+giccSize*len(t.MPIDRs))
	le := binary.LittleEndian
	copy(out, "APIC")
	le.PutUint32(out[4:], uint32(len(out)))
	out[8] = 5
	copy(out[10:16], "POUF  ")
	copy(out[16:24], "POUFVM  ")
	le.PutUint32(out[24:], 1)
	copy(out[28:32], "PFY ")
	le.PutUint32(out[32:], 1)
	gicd := out[header+madtFixed:]
	gicd[0] = 0x0c
	gicd[1] = gicdSize
	le.PutUint64(gicd[8:], t.Distributor)
	gicd[20] = 3
	for i, mpidr := range t.MPIDRs {
		gicc := out[header+madtFixed+gicdSize+i*giccSize:]
		gicc[0] = 0x0b
		gicc[1] = giccSize
		le.PutUint32(gicc[8:], uint32(i+1))
		le.PutUint32(gicc[12:], 1)
		le.PutUint64(gicc[60:], t.Redistributor+uint64(i)*redistStride)
		le.PutUint64(gicc[68:], mpidr&affinityMask)
	}
	var sum byte
	for _, v := range out {
		sum += v
	}
	out[9] -= sum
	return out, nil
}

// BuildMSVMX64PCMADT describes the fixed xAPIC PC interrupt layout used by
// the experimental MSVM x64 runner. The caller must create matching CPUs,
// LAPICs, IOAPIC, PIT, and SCI routing before presenting this table.
// ACPI 6.6 sections 5.2.12.2-5.2.12.6:
// https://uefi.org/specs/ACPI/6.6/05_ACPI_Software_Programming_Model.html
func BuildMSVMX64PCMADT(processors uint32) ([]byte, error) {
	if processors == 0 || processors > 64 {
		return nil, ErrConfig
	}
	// MADT header, IOAPIC, SCI and PIT overrides, local APICs and NMI.
	const header = 44
	out := make([]byte, header+12+10+10+8*int(processors)+6)
	le := binary.LittleEndian
	copy(out, "APIC")
	le.PutUint32(out[4:], uint32(len(out)))
	out[8] = 5
	copy(out[10:16], "POUF  ")
	copy(out[16:24], "POUFVM  ")
	le.PutUint32(out[24:], 1)
	copy(out[28:32], "PFY ")
	le.PutUint32(out[32:], 1)
	le.PutUint32(out[36:], 0xfee00000)
	le.PutUint32(out[40:], 1) // dual 8259-compatible PC
	pos := header
	out[pos], out[pos+1], out[pos+2] = 1, 12, 0 // IOAPIC ID 0
	le.PutUint32(out[pos+4:], 0xfec00000)
	pos += 12
	out[pos], out[pos+1], out[pos+3] = 2, 10, 9 // SCI IRQ 9 -> GSI 9
	le.PutUint32(out[pos+4:], 9)
	le.PutUint16(out[pos+8:], 0x0d) // active high, level triggered
	pos += 10
	out[pos], out[pos+1] = 2, 10 // PIT IRQ 0 -> GSI 2
	le.PutUint32(out[pos+4:], 2)
	pos += 10
	for i := uint32(0); i < processors; i++ {
		out[pos], out[pos+1], out[pos+2], out[pos+3] = 0, 8, byte(i), byte(i)
		le.PutUint32(out[pos+4:], 1) // processor enabled
		pos += 8
	}
	out[pos], out[pos+1], out[pos+2], out[pos+5] = 4, 6, 0xff, 1 // NMI on LINT1
	var sum byte
	for _, b := range out {
		sum += b
	}
	out[9] -= sum
	return out, nil
}
