// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"encoding/binary"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	kvmGetOneRegister    = 0x4010aeab
	kvmSetOneRegister    = 0x4010aeac
	kvmARM64CoreRegister = uint64(0x6030000000100000)
	kvmHypercallExit     = 3
)

type kvmOneRegister struct{ id, address uint64 }

func kvmARM64CoreReg(fd int, offset uint64, value *uint64, write bool) error {
	var pin runtime.Pinner
	pin.Pin(value)
	defer pin.Unpin()
	reg := kvmOneRegister{id: kvmARM64CoreRegister | offset/4, address: uint64(uintptr(unsafe.Pointer(value)))}
	request := uintptr(kvmGetOneRegister)
	if write {
		request = kvmSetOneRegister
	}
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), request, uintptr(unsafe.Pointer(&reg)))
	runtime.KeepAlive(&reg)
	runtime.KeepAlive(value)
	if errno != 0 {
		return fmt.Errorf("KVM ARM64 register %#x: %w", offset, errno)
	}
	return nil
}

// KVMARM64SMCCCTrap describes a KVM-forwarded HVC exit. PC points to the
// instruction after the trap, and VP identifies the caller. KVM does not expose the HVC immediate here, so
// the frontend validator must confirm that the trapped instruction was HVC #0
// and that the calling guest and partition have permission to issue the call.
type KVMARM64SMCCCTrap struct {
	PC, PSTATE, Function uint64
	VP                   uint32
}

// HandleKVMARM64SMCCC handles a KVM_EXIT_HYPERCALL for one of the supported
// 32-bit SMCCC function IDs, after KVM has exited and before the vCPU is run
// again. The caller must exclusively own the stopped vCPU and its kvm_run
// mapping. validate must verify HVC #0 and guest/partition privileges, using
// guest virtual memory translation as necessary; it must not reenter p. SMC,
// AArch32 and unsupported SMCCC services must be routed elsewhere.
//
// The function updates X0-X3 and kvm_run's hypercall return value on success.
// If any KVM register write fails, the VM must stop: some registers may already
// have changed. The frontend must still configure the SMCCC filter, initialize
// guest memory and devices, drive timers, and handle all other exits.
func HandleKVMARM64SMCCC(vcpuFD int, run []byte, p *Partition, generation uint64, vp uint32, validate func(KVMARM64SMCCCTrap) error) error {
	if vcpuFD < 0 || len(run) < 104 || p == nil || validate == nil {
		return ErrConfig
	}
	if binary.LittleEndian.Uint32(run[8:]) != kvmHypercallExit || binary.LittleEndian.Uint64(run[96:]) != 0 {
		return ErrHypercallInstruction
	}
	function := binary.LittleEndian.Uint64(run[32:])
	if function != ARM64SMCCCFunction && function != uint64(ARM64SMCCCVendorHypervisorUID) {
		return ErrHypercallInstruction
	}
	var regs [4]uint64
	for i := range regs {
		if err := kvmARM64CoreReg(vcpuFD, uint64(i)*8, &regs[i], false); err != nil {
			return err
		}
	}
	if uint32(regs[0]) != uint32(function) {
		return ErrHypercallInstruction
	}
	trap := KVMARM64SMCCCTrap{Function: function, VP: vp}
	if err := kvmARM64CoreReg(vcpuFD, 256, &trap.PC, false); err != nil {
		return err
	}
	if err := kvmARM64CoreReg(vcpuFD, 264, &trap.PSTATE, false); err != nil {
		return err
	}
	if trap.PSTATE&15 != 4 && trap.PSTATE&15 != 5 {
		return ErrHypercallInstruction
	}
	if err := validate(trap); err != nil {
		return err
	}
	// The firmware and newer guests may use register-based fast VP calls.
	// Fetch all architecturally relevant registers only for that bounded ABI.
	if regs[1]&CallFast != 0 && (regs[1]&0xffff == ARM64CallGetVPRegisters || regs[1]&0xffff == ARM64CallSetVPRegisters) {
		var fast [18]uint64
		copy(fast[:], regs[:])
		for i := 4; i < len(fast); i++ {
			if err := kvmARM64CoreReg(vcpuFD, uint64(i)*8, &fast[i], false); err != nil {
				return err
			}
		}
		result, err := p.ExecuteARM64FastRegisterHVC(generation, vp, 0, fast)
		if err != nil {
			return err
		}
		for i := range result {
			if i != 0 && result[i] == fast[i] {
				continue
			}
			if err := kvmARM64CoreReg(vcpuFD, uint64(i)*8, &result[i], true); err != nil {
				return err
			}
		}
		binary.LittleEndian.PutUint64(run[88:], result[0])
		return nil
	}
	result, err := p.ExecuteARM64HVC(generation, vp, 0, regs)
	if err != nil {
		return err
	}
	for i := range result {
		if err := kvmARM64CoreReg(vcpuFD, uint64(i)*8, &result[i], true); err != nil {
			return err
		}
	}
	binary.LittleEndian.PutUint64(run[88:], result[0])
	return nil
}
