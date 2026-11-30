// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"encoding/binary"
	"errors"
	"testing"
)

// Inspect the independently built L1/L2/L3 descriptors at each side of the
// RAM/MMIO boundary, including a boundary requiring a 4 KiB page table.
func TestMSVMARM64BootstrapRAMAndMMIOBoundaries(t *testing.T) {
	const gib = uint64(1 << 30)
	const twoMiB = uint64(2 << 20)
	for _, end := range []uint64{128 << 20, 1 << 30, 1536 << 20, 1537 << 20, (2 << 30) + 4096, 3 << 30} {
		tables, err := msvmARM64BootstrapTables(end)
		if err != nil {
			t.Fatal(err)
		}
		for _, addr := range []uint64{0, end - 4096, end, (4 << 30) - 4096} {
			d := binary.LittleEndian.Uint64(tables[4096+(addr/gib)*8:])
			granularity := gib
			if d&3 == 3 {
				if d&^uint64(4095) != MSVMARM64PageTables+8192 {
					t.Fatalf("wrong L2 table: %#x", d)
				}
				d = binary.LittleEndian.Uint64(tables[8192+((addr%gib)/twoMiB)*8:])
				granularity = twoMiB
				if d&3 == 3 {
					if d&^uint64(4095) != MSVMARM64PageTables+12288 {
						t.Fatalf("wrong L3 table: %#x", d)
					}
					d = binary.LittleEndian.Uint64(tables[12288+((addr%twoMiB)/4096)*8:])
					granularity = 4096
				}
			}
			if d&1 == 0 || (d&4 == 0) != (addr < end) || d&0x0000fffffffff000 != addr & ^(granularity-1) {
				t.Fatalf("RAM end %#x address %#x descriptor %#x granularity %#x", end, addr, d, granularity)
			}
		}
	}
	for _, end := range []uint64{0, 4097, (3 << 30) + 4096} {
		if _, err := msvmARM64BootstrapTables(end); !errors.Is(err, ErrConfig) {
			t.Fatalf("bad end %#x: %v", end, err)
		}
	}
}

func TestMSVMARM64ConfigSupportsAdditionalRAMAndRejectsMMIOOverlap(t *testing.T) {
	m, c := msvmConfigFixture(t)
	data := testMappedRAM(t, 8192)
	memory, err := NewKVMGuestMemory([]KVMRAMRegion{{GPA: 0, Data: data[:4096]}, {GPA: 1 << 30, Data: data[4096:]}})
	if err != nil {
		t.Fatal(err)
	}
	m.Memory = memory
	if _, err := m.BuildMSVMARM64Config(c); err != nil {
		t.Fatalf("valid additional RAM: %v", err)
	}
	m.Memory, err = NewKVMGuestMemory([]KVMRAMRegion{{GPA: 0, Data: data[:4096]}, {GPA: 3 << 30, Data: data[4096:]}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.BuildMSVMARM64Config(c); !errors.Is(err, ErrConfig) {
		t.Fatalf("RAM inside fixed MMIO accepted: %v", err)
	}
	m.Memory = memory
	c.LowMMIO = MSVMARM64MMIORange{Base: 1 << 30, Size: 3 << 30}
	if _, err := m.BuildMSVMARM64Config(c); !errors.Is(err, ErrConfig) {
		t.Fatalf("MMIO overlap accepted: %v", err)
	}
}
