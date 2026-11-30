// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import "pouf/internal/hyperv/vmbus"

// ExecuteARM64FastRegisterHVC implements a single-element fast Get/Set VP
// Registers call in either the SMCCC HVC #0 or legacy Hyper-V HVC #1 ABI.
// Registers contain X0 through X17. Legacy Get returns the 128-bit value in
// X15-X16; SMCCC Get returns it immediately after its two input pairs, X6-X7.
// The backend must validate the trap instruction, privilege, and conduit.
// Multi-element fast calls and other fast hypercalls are not implemented here.
func (p *Partition) ExecuteARM64FastRegisterHVC(generation uint64, caller uint32, immediate uint16, registers [18]uint64) ([18]uint64, error) {
	original := registers
	shift := 0
	switch immediate {
	case 0:
		if registers[0] != ARM64SMCCCFunction {
			return original, ErrHypercallInstruction
		}
		shift = 1
	case 1:
	default:
		return original, ErrHypercallInstruction
	}
	control := registers[shift]
	code := control & 0xffff
	if code != ARM64CallGetVPRegisters && code != ARM64CallSetVPRegisters {
		return original, ErrHypercallInstruction
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.check(generation); err != nil {
		return original, err
	}
	if caller >= p.vpCount || p.overlay != nil {
		return original, ErrConfig
	}
	invalid := func(status uint64) ([18]uint64, error) { registers[0] = status; return registers, nil }
	if control != code|CallFast|1<<32 {
		return invalid(uint64(vmbus.InvalidHypercallInput))
	}
	if registers[1+shift] != ^uint64(0) {
		return invalid(arm64StatusInvalidPartition)
	}
	targetWord := registers[2+shift]
	if targetWord>>32 != 0 {
		return invalid(uint64(vmbus.InvalidParameter))
	}
	target := uint32(targetWord)
	if target == arm64SelfVP {
		target = caller
	}
	if target >= p.vpCount {
		return invalid(arm64StatusInvalidVP)
	}
	name := uint32(registers[3+shift])
	if code == ARM64CallSetVPRegisters {
		if registers[3+shift]>>32 != 0 || registers[4+shift] != 0 || registers[6+shift] != 0 {
			return invalid(arm64StatusInvalidRegister)
		}
		status, err := p.arm64WriteRegisterLocked(generation, caller, target, name, registers[5+shift])
		if err != nil {
			return original, err
		}
		if status != 0 {
			return invalid(status)
		}
	} else {
		value, status, err := p.arm64ReadRegisterLocked(generation, target, name)
		if err != nil {
			return original, err
		}
		if status != 0 {
			return invalid(status)
		}
		output := 15
		if shift == 1 {
			output = 6
		}
		registers[output] = value
		registers[output+1] = 0
	}
	registers[0] = 1 << 32
	return registers, nil
}
