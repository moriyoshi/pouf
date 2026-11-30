// SPDX-License-Identifier: MIT OR Apache-2.0

package lapic

import (
	"errors"
	"math"
	"testing"
)

func TestDecodeX86LoadAndAddress(t *testing.T) {
	var regs Registers
	regs[0], regs[1], regs[5], regs[12] = 0x123456789, 3, 0xfee00000, 0x1000
	for _, tc := range []struct {
		name     string
		code     []byte
		mode     int
		pc, addr uint64
		dst      uint8
	}{
		{"32-bit APIC read", []byte{0x8b, 0x85, 0, 3, 0, 0}, 32, 0x1000, 0xfee00300, 0},
		{"32-bit direct offset", []byte{0xa1, 0, 3, 0xe0, 0xfe}, 32, 0x1000, 0xfee00300, 0},
		{"64-bit direct offset zero extended", []byte{0xa1, 0, 3, 0xe0, 0xfe, 0, 0, 0, 0}, 64, 0x1000, 0xfee00300, 0},
		{"64-bit direct offset high half", []byte{0xa1, 0, 3, 0xe0, 0xfe, 0xff, 0xff, 0xff, 0xff}, 64, 0x1000, 0xfffffffffee00300, 0},
		{"32-bit direct offset override", []byte{0x67, 0xa1, 0, 3, 0xe0, 0xfe}, 64, 0x1000, 0xfee00300, 0},
		{"64-bit indexed extended register", []byte{0x45, 0x8b, 0x54, 0x8c, 0x10}, 64, 0x1000, 0x101c, 10},
		{"RIP relative negative displacement", []byte{0x8b, 0x05, 0xfa, 0xff, 0xff, 0xff}, 64, 0x1000, 0x1000, 0},
		{"64-bit negative displacement", []byte{0x8b, 0x85, 0xfa, 0xff, 0xff, 0xff}, 64, 0x1000, 0xfedffffa, 0},
		{"32-bit address override wraps", []byte{0x67, 0x8b, 0x58, 0xff}, 64, 0x1000, 0x23456788, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			load, err := DecodeX86Load(tc.code, tc.mode)
			if err != nil {
				t.Fatal(err)
			}
			addr, dst, err := load.Evaluate(regs, tc.pc, true)
			if err != nil || addr != tc.addr || dst != tc.dst {
				t.Fatalf("got address %#x, register %d, error %v; want %#x, %d", addr, dst, err, tc.addr, tc.dst)
			}
			if _, _, err := load.Evaluate(regs, tc.pc, false); !errors.Is(err, ErrUnsupportedLoad) {
				t.Fatal("accepted unknown segment bases")
			}
			if _, _, err := load.Evaluate(regs, math.MaxUint64, true); !errors.Is(err, ErrUnsupportedLoad) {
				t.Fatal("accepted overflowing PC")
			}
		})
	}
}

func TestDecodeX86LoadRejectsOtherEffects(t *testing.T) {
	for _, code := range [][]byte{
		{}, {0x89, 0x00}, {0x8b, 0xc0}, {0x03, 0x00}, {0x8a, 0x00},
		{0x48, 0x8b, 0x00}, {0x66, 0x8b, 0x00}, {0x64, 0x8b, 0x00},
		{0xf0, 0x8b, 0x00}, {0x8b, 0x00, 0x90}, {0x8b},
		{0x48, 0xa1, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0},
		{0x64, 0xa1, 0, 3, 0xe0, 0xfe, 0, 0, 0, 0},
		{0xa1, 0xff, 0xff, 0xff, 0xff},
	} {
		if _, err := DecodeX86Load(code, 64); !errors.Is(err, ErrUnsupportedLoad) {
			t.Errorf("accepted %x: %v", code, err)
		}
	}
	if _, err := DecodeX86Load([]byte{0x8b, 0x00}, 16); !errors.Is(err, ErrUnsupportedLoad) {
		t.Fatal("accepted 16-bit mode")
	}
	if _, _, err := (X86Load{}).Evaluate(Registers{}, 0, true); !errors.Is(err, ErrUnsupportedLoad) {
		t.Fatal("accepted zero-value decoder")
	}
}
