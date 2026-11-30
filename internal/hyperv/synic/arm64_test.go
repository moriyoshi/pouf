// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"errors"
	"testing"
)

func TestDecodeARM64HVC(t *testing.T) {
	for _, tc := range []struct {
		name    string
		imm     uint16
		regs    [4]uint64
		control uint64
		input   uint64
		bad     bool
	}{
		{"smccc slow", 0, [4]uint64{ARM64SMCCCFunction, CallPostMessage, 0x2000, 0}, CallPostMessage, 0x2000, false},
		{"smccc fast", 0, [4]uint64{ARM64SMCCCFunction, CallFast | CallSignalEvent, 0x1001, 0}, CallFast | CallSignalEvent, 0x1001, false},
		{"legacy", 1, [4]uint64{CallPostMessage, 0x3000, 0, 0}, CallPostMessage, 0x3000, false},
		{"wrong function", 0, [4]uint64{ARM64SMCCCFunction + 1, CallPostMessage, 0x2000, 0}, 0, 0, true},
		{"wrong immediate", 2, [4]uint64{CallPostMessage, 0x2000}, 0, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			control, input, err := DecodeARM64HVC(tc.imm, tc.regs)
			if tc.bad {
				if !errors.Is(err, ErrHypercallInstruction) {
					t.Fatalf("expected instruction error, got %v", err)
				}
				return
			}
			if err != nil || control != tc.control || input != tc.input {
				t.Fatalf("got %#x %#x %v", control, input, err)
			}
		})
	}
}

func TestDecodeARM64HVCOutput(t *testing.T) {
	for _, tc := range []struct {
		imm  uint16
		regs [4]uint64
	}{
		{0, [4]uint64{ARM64SMCCCFunction, ARM64CallGetVPRegisters, 0x2000, 0x3000}},
		{1, [4]uint64{ARM64CallGetVPRegisters, 0x2000, 0x3000, 0}},
	} {
		control, input, output, err := DecodeARM64HVCRegisters(tc.imm, tc.regs)
		if err != nil || control != ARM64CallGetVPRegisters || input != 0x2000 || output != 0x3000 {
			t.Fatalf("HVC #%d: %#x %#x %#x %v", tc.imm, control, input, output, err)
		}
	}
}

func TestARM64SMCCCDiscovery(t *testing.T) {
	got, ok := ARM64SMCCCDiscovery(ARM64SMCCCVendorHypervisorUID)
	want := [4]uint64{0x4d32ba58, 0xcd244764, 0x8eef6c75, 0x16597024}
	if !ok || got != want {
		t.Fatalf("discovery: got %#x, handled=%v", got, ok)
	}
	if got, ok := ARM64SMCCCDiscovery(uint32(ARM64SMCCCFunction)); ok || got != [4]uint64{} {
		t.Fatalf("other function was handled: %#x", got)
	}
}
