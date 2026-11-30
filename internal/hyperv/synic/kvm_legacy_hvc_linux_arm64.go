// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

// HandleKVMARM64LegacyHVC dispatches an intercepted legacy HVC #1 before it
// executes. validate must check the stopped vCPU's instruction and caller
// privileges. The caller owns the stopped vCPU, partition and translation
// state throughout, and must ensure every legacy HVC is intercepted. This
// function does not configure KVM debugging or intercept instructions itself.
// Any register-write error requires stopping the VM; state may be partial.
func HandleKVMARM64LegacyHVC(fd int, p *Partition, generation uint64, vp uint32, validate func(pc, pstate uint64) error) error {
	if fd < 0 || p == nil || validate == nil {
		return ErrConfig
	}
	var pc, pstate uint64
	if err := kvmARM64CoreReg(fd, 256, &pc, false); err != nil {
		return err
	}
	if err := kvmARM64CoreReg(fd, 264, &pstate, false); err != nil {
		return err
	}
	if pc&3 != 0 || pc > ^uint64(0)-4 || pstate&15 != 4 && pstate&15 != 5 {
		return ErrHypercallInstruction
	}
	if err := validate(pc, pstate); err != nil {
		return err
	}
	var regs [18]uint64
	for i := range regs {
		if err := kvmARM64CoreReg(fd, uint64(i)*8, &regs[i], false); err != nil {
			return err
		}
	}
	out := regs
	if regs[0]&CallFast != 0 && (regs[0]&0xffff == ARM64CallGetVPRegisters || regs[0]&0xffff == ARM64CallSetVPRegisters) {
		var err error
		out, err = p.ExecuteARM64FastRegisterHVC(generation, vp, 1, regs)
		if err != nil {
			return err
		}
	} else {
		var args [4]uint64
		copy(args[:], regs[:4])
		result, err := p.ExecuteARM64HVC(generation, vp, 1, args)
		if err != nil {
			return err
		}
		copy(out[:4], result[:])
	}
	for i := range out {
		if out[i] != regs[i] {
			if err := kvmARM64CoreReg(fd, uint64(i)*8, &out[i], true); err != nil {
				return err
			}
		}
	}
	pc += 4
	return kvmARM64CoreReg(fd, 256, &pc, true)
}
