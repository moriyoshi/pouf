// SPDX-License-Identifier: MIT OR Apache-2.0

package lapic

import (
	"errors"
	"math"
	"testing"
)

func TestDecodeX86StoreAndAddress(t *testing.T) {
	var regs Registers
	regs[0], regs[1], regs[3], regs[5], regs[10], regs[12] = 0x123456789, 3, 0xabcdef01, 0xfee00000, 0x987654321, 0x1000
	for _, tc := range []struct {
		name     string
		code     []byte
		mode     int
		pc, addr uint64
		value    uint32
	}{
		{"32-bit APIC store", []byte{0x89, 0x85, 0x00, 0x03, 0x00, 0x00}, 32, 0x1000, 0xfee00300, 0x23456789},
		{"64-bit indexed register", []byte{0x45, 0x89, 0x54, 0x8c, 0x10}, 64, 0x1000, 0x101c, 0x87654321},
		{"RIP relative negative displacement", []byte{0x89, 0x05, 0xfa, 0xff, 0xff, 0xff}, 64, 0x1000, 0x1000, 0x23456789},
		{"64-bit negative displacement", []byte{0x89, 0x85, 0xfa, 0xff, 0xff, 0xff}, 64, 0x1000, 0xfedffffa, 0x23456789},
		{"64-bit absolute signed SIB", []byte{0x89, 0x04, 0x25, 0xfa, 0xff, 0xff, 0xff}, 64, 0x1000, 0xfffffffffffffffa, 0x23456789},
		{"immediate", []byte{0xc7, 0x00, 0xef, 0xbe, 0xad, 0xde}, 32, 0x1000, 0x23456789, 0xdeadbeef},
		{"32-bit direct offset", []byte{0xa3, 0, 3, 0xe0, 0xfe}, 32, 0x1000, 0xfee00300, 0x23456789},
		{"64-bit direct offset zero extended", []byte{0xa3, 0, 3, 0xe0, 0xfe, 0, 0, 0, 0}, 64, 0x1000, 0xfee00300, 0x23456789},
		{"64-bit direct offset high half", []byte{0xa3, 0, 3, 0xe0, 0xfe, 0xff, 0xff, 0xff, 0xff}, 64, 0x1000, 0xfffffffffee00300, 0x23456789},
		{"32-bit direct offset override", []byte{0x67, 0xa3, 0, 3, 0xe0, 0xfe}, 64, 0x1000, 0xfee00300, 0x23456789},
		{"32-bit address override wraps", []byte{0x67, 0x89, 0x58, 0xff}, 64, 0x1000, 0x23456788, 0xabcdef01},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, err := DecodeX86Store(tc.code, tc.mode)
			if err != nil {
				t.Fatal(err)
			}
			addr, value, err := store.Evaluate(regs, tc.pc, true)
			if err != nil || addr != tc.addr || value != tc.value {
				t.Fatalf("got %#x=%#x, %v; want %#x=%#x", addr, value, err, tc.addr, tc.value)
			}
			if _, _, err := store.Evaluate(regs, tc.pc, false); !errors.Is(err, ErrUnsupportedStore) {
				t.Fatal("accepted unknown segment bases")
			}
			if _, _, err := store.Evaluate(regs, math.MaxUint64, true); !errors.Is(err, ErrUnsupportedStore) {
				t.Fatal("accepted overflowing instruction pointer")
			}
		})
	}
}

func TestDecodeX86StoreRejectsOtherEffects(t *testing.T) {
	for _, code := range [][]byte{
		{}, {0x8b, 0x00}, {0x01, 0x00}, {0x87, 0x00}, {0x88, 0x00},
		{0x48, 0x89, 0x00}, {0x66, 0x89, 0x00}, {0x64, 0x89, 0x00},
		{0xf0, 0x89, 0x00}, {0x89, 0x00, 0x90}, {0x89},
		{0x48, 0xa3, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0},
		{0x64, 0xa3, 0, 3, 0xe0, 0xfe, 0, 0, 0, 0},
		{0xa3, 0xff, 0xff, 0xff, 0xff},
	} {
		if _, err := DecodeX86Store(code, 64); !errors.Is(err, ErrUnsupportedStore) {
			t.Errorf("accepted %x: %v", code, err)
		}
	}
	if _, err := DecodeX86Store([]byte{0x89, 0x00}, 16); !errors.Is(err, ErrUnsupportedStore) {
		t.Fatal("accepted 16-bit mode")
	}
	if _, _, err := (X86Store{}).Evaluate(Registers{}, 0, true); !errors.Is(err, ErrUnsupportedStore) {
		t.Fatal("accepted zero-value decoder")
	}
}

func TestDecodedStoreFeedsNitroPolicy(t *testing.T) {
	store, err := DecodeX86Store([]byte{0x89, 0x85, 0x00, 0x03, 0x00, 0x00}, 32)
	if err != nil {
		t.Fatal(err)
	}
	var regs Registers
	regs[0], regs[5] = 0x609, 0xfee00000
	addr, value, err := store.Evaluate(regs, 0x1000, true)
	if err != nil || addr != 0xfee00300 || Write(true, uint32(addr-0xfee00000), value, HandoffSVR).Action != SuppressICR {
		t.Fatalf("failed to apply disabled BSP policy: %#x %#x %v", addr, value, err)
	}
}
