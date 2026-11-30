// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"errors"
	"testing"

	"pouf/internal/hyperv/vmbus"
)

func TestARM64FastRegisterHVC(t *testing.T) {
	for _, imm := range []uint16{0, 1} {
		t.Run(map[uint16]string{0: "SMCCC", 1: "legacy"}[imm], func(t *testing.T) {
			p, _ := arm64Fixture(t)
			shift := 0
			var regs [18]uint64
			if imm == 0 {
				shift = 1
				regs[0] = ARM64SMCCCFunction
			}
			regs[shift] = ARM64CallSetVPRegisters | CallFast | 1<<32
			regs[1+shift] = ^uint64(0)
			regs[2+shift] = uint64(arm64SelfVP)
			regs[3+shift] = uint64(ARM64RegisterGuestOSID)
			regs[5+shift] = 0x1234
			out, err := p.ExecuteARM64FastRegisterHVC(1, 0, imm, regs)
			if err != nil || out[0] != 1<<32 {
				t.Fatalf("identity: %#x %v", out[0], err)
			}
			if imm == 0 {
				regs[0] = ARM64SMCCCFunction
			}
			regs[shift] = ARM64CallGetVPRegisters | CallFast | 1<<32
			regs[3+shift] = uint64(ARM64RegisterGuestOSID)
			out, err = p.ExecuteARM64FastRegisterHVC(1, 0, imm, regs)
			index := 15
			if imm == 0 {
				index = 6
			}
			if err != nil || out[0] != 1<<32 || out[index] != 0x1234 || out[index+1] != 0 {
				t.Fatalf("identity read: %#v %v", out, err)
			}
			if imm == 0 {
				regs[0] = ARM64SMCCCFunction
			}
			regs[shift] = ARM64CallSetVPRegisters | CallFast | 1<<32
			regs[3+shift] = uint64(ARM64RegisterControl)
			regs[5+shift] = 1
			regs[6+shift] = 1
			out, err = p.ExecuteARM64FastRegisterHVC(1, 0, imm, regs)
			if err != nil || out[0] != arm64StatusInvalidRegister {
				t.Fatalf("reserved high value: %#x %v", out[0], err)
			}
			if imm == 0 {
				regs[0] = ARM64SMCCCFunction
			}
			regs[6+shift] = 0
			regs[shift] |= 1 << 48
			out, err = p.ExecuteARM64FastRegisterHVC(1, 0, imm, regs)
			if err != nil || out[0] != uint64(vmbus.InvalidHypercallInput) {
				t.Fatalf("rep start: %#x %v", out[0], err)
			}
			if _, err = p.Reset(); err != nil {
				t.Fatal(err)
			}
			if _, err = p.ExecuteARM64FastRegisterHVC(1, 0, imm, regs); !errors.Is(err, vmbus.ErrStaleGeneration) {
				t.Fatalf("stale generation: %v", err)
			}
		})
	}
}
