// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"encoding/binary"
	"runtime"
	"unsafe"
)

const kvmARM64TTBR1EL1 = uint64(0x603000000013c101)

func kvmARM64ReadRegister(fd int, id uint64) (uint64, error) {
	var value uint64
	var pin runtime.Pinner
	pin.Pin(&value)
	defer pin.Unpin()
	r := kvmOneRegister{id: id, address: uint64(uintptr(unsafe.Pointer(&value)))}
	if err := machinePtr(fd, kvmGetOneRegister, unsafe.Pointer(&r)); err != nil {
		return 0, err
	}
	return value, nil
}

// NewKVMARM64HVCValidator builds a validator for the bounded 4 KiB EL1
// translation regime supported by TranslateARM64EL1Instruction. authorize is
// mandatory and must enforce the VM's caller and partition privilege policy.
// The owner must exclusively hold the stopped vCPU and stabilize all page-table
// memory and translation/TLB state as described by the translator throughout
// validation and hypercall dispatch. A failed check rejects the hypercall.
func NewKVMARM64HVCValidator(fd int, memory Memory, authorize func(KVMARM64SMCCCTrap) error) (func(KVMARM64SMCCCTrap) error, error) {
	if fd < 0 || memory == nil || authorize == nil {
		return nil, ErrConfig
	}
	return func(trap KVMARM64SMCCCTrap) error {
		if trap.PC < 4 || trap.PC&3 != 0 || trap.PSTATE&15 != 4 && trap.PSTATE&15 != 5 {
			return ErrHypercallInstruction
		}
		var values [4]uint64
		for i, id := range []uint64{kvmARM64SCTLREL1, kvmARM64TCREL1, kvmARM64TTBR0EL1, kvmARM64TTBR1EL1} {
			var err error
			values[i], err = kvmARM64ReadRegister(fd, id)
			if err != nil {
				return err
			}
		}
		gpa, err := TranslateARM64EL1Instruction(memory, trap.PC-4, ARM64EL1Translation{SCTLR: values[0], TCR: values[1], TTBR0: values[2], TTBR1: values[3]})
		if err != nil {
			return err
		}
		var instruction [4]byte
		if err := memory.Read(gpa, instruction[:]); err != nil {
			return err
		}
		if binary.LittleEndian.Uint32(instruction[:]) != 0xd4000002 {
			return ErrHypercallInstruction
		}
		return authorize(trap)
	}, nil
}

// NewKVMARM64LegacyHVCValidator validates an HVC #1 at the stopped vCPU's
// current PC. It does not arrange interception; the caller must use a method
// that stops before every such instruction and enforce its privilege policy.
// The same page-table, TLB and concurrency restrictions as the HVC #0
// validator apply throughout validation and dispatch.
func NewKVMARM64LegacyHVCValidator(fd int, memory Memory, authorize func(pc, pstate uint64) error) (func(pc, pstate uint64) error, error) {
	if fd < 0 || memory == nil || authorize == nil {
		return nil, ErrConfig
	}
	return func(pc, pstate uint64) error {
		if pc&3 != 0 || pc > ^uint64(0)-4 || pstate&15 != 4 && pstate&15 != 5 {
			return ErrHypercallInstruction
		}
		var values [4]uint64
		for i, id := range []uint64{kvmARM64SCTLREL1, kvmARM64TCREL1, kvmARM64TTBR0EL1, kvmARM64TTBR1EL1} {
			var err error
			values[i], err = kvmARM64ReadRegister(fd, id)
			if err != nil {
				return err
			}
		}
		gpa, err := TranslateARM64EL1Instruction(memory, pc, ARM64EL1Translation{SCTLR: values[0], TCR: values[1], TTBR0: values[2], TTBR1: values[3]})
		if err != nil {
			return err
		}
		var instruction [4]byte
		if err := memory.Read(gpa, instruction[:]); err != nil {
			return err
		}
		if binary.LittleEndian.Uint32(instruction[:]) != 0xd4000022 {
			return ErrHypercallInstruction
		}
		return authorize(pc, pstate)
	}, nil
}
