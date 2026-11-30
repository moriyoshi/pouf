// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestMSVMARM64MADT(t *testing.T) {
	table, err := BuildMSVMARM64MADT(MSVMARM64ACPITopology{Distributor: 0xffff0000, Redistributor: 0xefff0000, MPIDRs: []uint64{0x80000000, 0x80000001}})
	if err != nil {
		t.Fatal(err)
	}
	if string(table[:4]) != "APIC" || binary.LittleEndian.Uint32(table[4:]) != uint32(len(table)) || len(table) != 228 {
		t.Fatalf("header %x", table[:36])
	}
	var sum byte
	for _, b := range table {
		sum += b
	}
	if sum != 0 {
		t.Fatal("invalid checksum")
	}
	d := table[44:68]
	if d[0] != 12 || d[1] != 24 || binary.LittleEndian.Uint64(d[8:]) != 0xffff0000 || d[20] != 3 {
		t.Fatalf("GICD %x", d)
	}
	for i := 0; i < 2; i++ {
		c := table[68+i*80:]
		if c[0] != 11 || c[1] != 80 || binary.LittleEndian.Uint32(c[8:]) != uint32(i+1) || binary.LittleEndian.Uint32(c[12:]) != 1 || binary.LittleEndian.Uint64(c[60:]) != 0xefff0000+uint64(i)*0x20000 || binary.LittleEndian.Uint64(c[68:]) != uint64(i) {
			t.Fatalf("CPU %d: %x", i, c[:80])
		}
	}
}

func TestMSVMARM64MADTEightCPUs(t *testing.T) {
	mpidrs := make([]uint64, 8)
	for i := range mpidrs {
		mpidrs[i] = 0x80000000 | uint64(i)
	}
	table, err := BuildMSVMARM64MADT(MSVMARM64ACPITopology{Distributor: 0xffff0000, Redistributor: 0xefff0000, MPIDRs: mpidrs})
	if err != nil {
		t.Fatal(err)
	}
	if len(table) != 68+80*len(mpidrs) || binary.LittleEndian.Uint32(table[4:]) != uint32(len(table)) {
		t.Fatalf("incorrect eight-vCPU MADT length: %d", len(table))
	}
	var sum byte
	for _, b := range table {
		sum += b
	}
	if sum != 0 {
		t.Fatal("invalid MADT checksum")
	}
	for i := range mpidrs {
		c := table[68+i*80:]
		if c[0] != 11 || c[1] != 80 || binary.LittleEndian.Uint32(c[8:]) != uint32(i+1) ||
			binary.LittleEndian.Uint64(c[60:]) != 0xefff0000+uint64(i)*0x20000 || binary.LittleEndian.Uint64(c[68:]) != uint64(i) {
			t.Fatalf("invalid CPU %d GICC entry: %x", i, c[:80])
		}
	}
}
func TestMSVMARM64MADTRejectsInvalidTopology(t *testing.T) {
	base := MSVMARM64ACPITopology{Distributor: 0xffff0000, Redistributor: 0xefff0000, MPIDRs: []uint64{0, 1}}
	for _, change := range []func(*MSVMARM64ACPITopology){func(t *MSVMARM64ACPITopology) { t.MPIDRs = nil }, func(t *MSVMARM64ACPITopology) { t.MPIDRs = []uint64{0, 1 << 31} }, func(t *MSVMARM64ACPITopology) { t.Distributor++ }, func(t *MSVMARM64ACPITopology) { t.Redistributor = t.Distributor }, func(t *MSVMARM64ACPITopology) { t.Redistributor = ^uint64(0) - 0xffff }} {
		x := base
		change(&x)
		if _, err := BuildMSVMARM64MADT(x); !errors.Is(err, ErrConfig) {
			t.Fatalf("invalid topology %+v: %v", x, err)
		}
	}
}

func TestMSVMX64PCMADT(t *testing.T) {
	for _, count := range []uint32{1, 2, 64} {
		table, err := BuildMSVMX64PCMADT(count)
		if err != nil {
			t.Fatal(err)
		}
		if string(table[:4]) != "APIC" || binary.LittleEndian.Uint32(table[4:]) != uint32(len(table)) || binary.LittleEndian.Uint32(table[36:]) != 0xfee00000 || binary.LittleEndian.Uint32(table[40:]) != 1 {
			t.Fatalf("bad MADT header: %x", table[:44])
		}
		var checksum byte
		for _, b := range table {
			checksum += b
		}
		if checksum != 0 {
			t.Fatalf("invalid checksum: %x", checksum)
		}
		if !bytes.Equal(table[44:56], []byte{1, 12, 0, 0, 0, 0, 0xc0, 0xfe, 0, 0, 0, 0}) {
			t.Fatalf("bad IOAPIC: %x", table[44:56])
		}
		if !bytes.Equal(table[56:66], []byte{2, 10, 0, 9, 9, 0, 0, 0, 13, 0}) || !bytes.Equal(table[66:76], []byte{2, 10, 0, 0, 2, 0, 0, 0, 0, 0}) {
			t.Fatalf("bad interrupt overrides: %x", table[56:76])
		}
		for i := uint32(0); i < count; i++ {
			pos := 76 + int(i)*8
			if !bytes.Equal(table[pos:pos+8], []byte{0, 8, byte(i), byte(i), 1, 0, 0, 0}) {
				t.Fatalf("bad processor %d: %x", i, table[pos:pos+8])
			}
		}
		if !bytes.Equal(table[len(table)-6:], []byte{4, 6, 0xff, 0, 0, 1}) {
			t.Fatalf("bad NMI: %x", table[len(table)-6:])
		}
	}
	for _, count := range []uint32{0, 65} {
		if _, err := BuildMSVMX64PCMADT(count); !errors.Is(err, ErrConfig) {
			t.Fatalf("accepted count %d: %v", count, err)
		}
	}
}
