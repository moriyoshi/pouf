// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestARM64EL1InstructionTranslation(t *testing.T) {
	m := &testRAM{data: make([]byte, 128<<10)}
	put := func(addr uint64, v uint64) { binary.LittleEndian.PutUint64(m.data[addr:], v) }
	// TTBR0: four-level translation, mapping VA 0x1234 to GPA 0x9234.
	put(0x1000, 0x2003)
	put(0x2000, 0x3003)
	put(0x3000, 0x4003)
	put(0x4000+8, 0x9000|0x403)
	state := ARM64EL1Translation{SCTLR: 1, TCR: 16 | 16<<16 | 2<<30 | 2<<32, TTBR0: 0x1000, TTBR1: 0x5000}
	got, err := TranslateARM64EL1Instruction(m, 0x1234, state)
	if err != nil || got != 0x9234 {
		t.Fatalf("TTBR0 GPA=%#x %v", got, err)
	}
	// TTBR1: canonical high VA, separate root and leaf.
	high := uint64(0xffff800000001234)
	put(0x5000+256*8, 0x6003)
	put(0x6000, 0x7003)
	put(0x7000, 0x8003)
	put(0x8000+8, 0xa000|0x403)
	got, err = TranslateARM64EL1Instruction(m, high, state)
	if err != nil || got != 0xa234 {
		t.Fatalf("TTBR1 GPA=%#x %v", got, err)
	}
	for _, tc := range []struct {
		name   string
		change func()
	}{{"execute never", func() { put(0x8000+8, 0xa000|0x403|1<<53) }}, {"invalid page", func() { put(0x8000+8, 0) }}, {"missing access flag", func() { put(0x8000+8, 0xa003) }}} {
		t.Run(tc.name, func(t *testing.T) {
			put(0x8000+8, 0xa000|0x403)
			tc.change()
			if _, err := TranslateARM64EL1Instruction(m, high, state); !errors.Is(err, ErrHypercallInstruction) {
				t.Fatalf("accepted: %v", err)
			}
		})
	}
	if got, err := TranslateARM64EL1Instruction(m, 0x1000, ARM64EL1Translation{}); err != nil || got != 0x1000 {
		t.Fatalf("MMU off: %#x %v", got, err)
	}
	for _, va := range []uint64{0x1235, 0x1000000000000, 0xff00800000001234} {
		if _, err := TranslateARM64EL1Instruction(m, va, state); err == nil {
			t.Fatalf("invalid VA %#x accepted", va)
		}
	}
}
func TestARM64EL1InstructionBlockTranslation(t *testing.T) {
	m := &testRAM{data: make([]byte, 128<<10)}
	put := func(addr, v uint64) { binary.LittleEndian.PutUint64(m.data[addr:], v) }
	state := ARM64EL1Translation{SCTLR: 1, TCR: 16 | 16<<16 | 2<<30 | 2<<32, TTBR0: 0x1000}
	put(0x1000, 0x2003)
	put(0x2000, 0x00000401) // 1 GiB block at GPA 0
	if got, err := TranslateARM64EL1Instruction(m, 0x1234, state); err != nil || got != 0x1234 {
		t.Fatalf("1GiB block %#x %v", got, err)
	}
	put(0x2000, 0x3003)
	put(0x3000, 0x00000401) // 2 MiB block
	if got, err := TranslateARM64EL1Instruction(m, 0x1234, state); err != nil || got != 0x1234 {
		t.Fatalf("2MiB block %#x %v", got, err)
	}
	put(0x3000, 0x00001401)
	if _, err := TranslateARM64EL1Instruction(m, 0x1234, state); err == nil {
		t.Fatal("unaligned block accepted")
	}
}

func TestARM64EL1InstructionPartialRootTables(t *testing.T) {
	m := &testRAM{data: make([]byte, 128<<10)}
	put := func(addr uint64, v uint64) { binary.LittleEndian.PutUint64(m.data[addr:], v) }
	// 34-bit VA uses a 16-entry level-1 initial table, aligned to 128
	// bytes. The high-address table uses only the low four index bits.
	state := ARM64EL1Translation{SCTLR: 1, TCR: 30 | 30<<16 | 2<<30 | 2<<32, TTBR0: 0x1100 | 1, TTBR1: 0x1280 | 1}
	put(0x1100+1*8, 0x401) // 1 GiB block at GPA zero.
	put(0x1280+3*8, 0x401)
	low := uint64(1<<30 | 0x1234)
	high := ^uint64((1<<34)-1) | 3<<30 | 0x1234
	for _, va := range []uint64{low, high} {
		got, err := TranslateARM64EL1Instruction(m, va, state)
		if err != nil || got != 0x1234 {
			t.Fatalf("VA %#x: GPA %#x, %v", va, got, err)
		}
	}
	// Distinct translation roots in the same 4 KiB page must not alias.
	put(0x1100+1*8, 0)
	if _, err := TranslateARM64EL1Instruction(m, low, state); !errors.Is(err, ErrHypercallInstruction) {
		t.Fatalf("invalid root descriptor: %v", err)
	}
	if got, err := TranslateARM64EL1Instruction(m, high, state); err != nil || got != 0x1234 {
		t.Fatalf("TTBR1 root aliased: %#x %v", got, err)
	}
}

func TestARM64EL1InstructionTinyRootTable(t *testing.T) {
	m := &testRAM{data: make([]byte, 128<<10)}
	put := func(addr, value uint64) { binary.LittleEndian.PutUint64(m.data[addr:], value) }
	// A 40-bit VA has a two-entry level-0 root, aligned to 16 bytes.
	state := ARM64EL1Translation{SCTLR: 1, TCR: 24 | 16<<16 | 2<<30 | 2<<32, TTBR0: 0x1010 | 1}
	put(0x1010, 0x2003)
	put(0x2000, 0x401)
	if got, err := TranslateARM64EL1Instruction(m, 0x1234, state); err != nil || got != 0x1234 {
		t.Fatalf("tiny root: %#x %v", got, err)
	}
}
