// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import "encoding/binary"

// Legacy controls observed in the released MSVM firmware. KVM's filter
// matches the lower 32 bits; the full control is validated by the dispatcher.
var legacySMCCCControls = [...]uint32{0x50, 0x51, 0x10050, 0x10051, 0x5c, 0x5d, 0x1005d}

func isLegacySMCCCControl(function uint64) bool {
	for _, id := range legacySMCCCControls {
		if function == uint64(id) {
			return true
		}
	}
	return false
}

// HandleKVMARM64LegacySMCCC handles the explicitly filtered legacy-control
// ABI after an HVC #0 exit. The caller must validate the translated instruction
// and authorize the stopped guest. The VM must stop on any error.
func HandleKVMARM64LegacySMCCC(fd int, run []byte, p *Partition, generation uint64, vp uint32, validate func(KVMARM64SMCCCTrap) error) error {
	if fd < 0 || len(run) < 104 || p == nil || validate == nil {
		return ErrConfig
	}
	function := binary.LittleEndian.Uint64(run[32:])
	if binary.LittleEndian.Uint32(run[8:]) != kvmHypercallExit || binary.LittleEndian.Uint64(run[96:]) != 0 || !isLegacySMCCCControl(function) {
		return ErrHypercallInstruction
	}
	var regs [18]uint64
	for i := range regs {
		if err := kvmARM64CoreReg(fd, uint64(i)*8, &regs[i], false); err != nil {
			return err
		}
	}
	if uint32(regs[0]) != uint32(function) {
		return ErrHypercallInstruction
	}
	trap := KVMARM64SMCCCTrap{Function: function, VP: vp}
	if err := kvmARM64CoreReg(fd, 256, &trap.PC, false); err != nil {
		return err
	}
	if err := kvmARM64CoreReg(fd, 264, &trap.PSTATE, false); err != nil {
		return err
	}
	if trap.PSTATE&15 != 4 && trap.PSTATE&15 != 5 {
		return ErrHypercallInstruction
	}
	if err := validate(trap); err != nil {
		return err
	}
	out := regs
	var err error
	if regs[0]&CallFast != 0 && (regs[0]&0xffff == ARM64CallGetVPRegisters || regs[0]&0xffff == ARM64CallSetVPRegisters) {
		out, err = p.ExecuteARM64FastRegisterHVC(generation, vp, 1, regs)
	} else {
		var args [4]uint64
		copy(args[:], regs[:4])
		var result [4]uint64
		result, err = p.ExecuteARM64HVC(generation, vp, 1, args)
		copy(out[:4], result[:])
	}
	if err != nil {
		return err
	}
	for i := range out {
		if out[i] != regs[i] {
			if err := kvmARM64CoreReg(fd, uint64(i)*8, &out[i], true); err != nil {
				return err
			}
		}
	}
	binary.LittleEndian.PutUint64(run[88:], out[0])
	return nil
}
