// SPDX-License-Identifier: MIT OR Apache-2.0

package lapic

import (
	"errors"
	"math"

	"golang.org/x/arch/x86/x86asm"
)

// ErrUnsupportedLoad means the instruction cannot safely be intercepted by
// this decoder. It does not establish whether the instruction accesses MMIO.
var ErrUnsupportedLoad = errors.New("unsupported x86 memory load")

// X86Load describes a plain 32-bit MOV from memory to a general register.
// The caller owns address translation, fault handling and register updates.
type X86Load struct {
	mem         x86asm.Mem
	destination uint8
	length      uint8
	addrSize    uint8
}

// DecodeX86Load accepts a 32- or 64-bit-mode MOV r32, r/m32 or MOV EAX, moffs32.
// A caller must independently validate execution mode, flat segment bases,
// the translated address, and whether the memory access is permitted.
func DecodeX86Load(code []byte, mode int) (X86Load, error) {
	if (mode != 32 && mode != 64) || len(code) == 0 || len(code) > 15 {
		return X86Load{}, ErrUnsupportedLoad
	}
	ins, err := x86asm.Decode(code, mode)
	if err != nil || ins.Len != len(code) || ins.Op != x86asm.MOV || ins.MemBytes != 4 || ins.DataSize != 32 ||
		(ins.AddrSize != 32 && ins.AddrSize != 64) || (ins.Opcode>>24 != 0x8b && ins.Opcode>>24 != 0xa1) {
		return X86Load{}, ErrUnsupportedLoad
	}
	for _, prefix := range ins.Prefix {
		switch byte(prefix) {
		case 0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0xf0, 0xf2, 0xf3:
			return X86Load{}, ErrUnsupportedLoad
		}
	}
	dst, ok := ins.Args[0].(x86asm.Reg)
	if !ok || dst < x86asm.EAX || dst > x86asm.R15L || ins.Args[2] != nil {
		return X86Load{}, ErrUnsupportedLoad
	}
	mem, ok := ins.Args[1].(x86asm.Mem)
	if !ok || mem.Segment != 0 || (mem.Scale != 0 && mem.Scale != 1 && mem.Scale != 2 && mem.Scale != 4 && mem.Scale != 8) ||
		!addressRegister(mem.Base) || !addressRegister(mem.Index) || (mem.Index != 0 && mem.Scale == 0) {
		return X86Load{}, ErrUnsupportedLoad
	}
	if ins.Opcode>>24 != 0xa1 && ins.AddrSize == 64 && mem.Disp > math.MaxInt32 && mem.Disp <= math.MaxUint32 {
		mem.Disp = int64(int32(uint32(mem.Disp)))
	}
	return X86Load{mem: mem, destination: uint8(dst - x86asm.EAX), length: uint8(ins.Len), addrSize: uint8(ins.AddrSize)}, nil
}

// Evaluate returns the linear address and architectural register index without
// reading memory or updating registers. A 32-bit destination write clears the
// high half of its corresponding register in 64-bit mode.
func (l X86Load) Evaluate(regs Registers, pc uint64, flatSegments bool) (uint64, uint8, error) {
	if !flatSegments || l.length == 0 || pc > math.MaxUint64-uint64(l.length) {
		return 0, 0, ErrUnsupportedLoad
	}
	next := pc + uint64(l.length)
	address := regValue(l.mem.Base, regs, next) + uint64(l.mem.Scale)*regValue(l.mem.Index, regs, next) + uint64(l.mem.Disp)
	if l.addrSize == 32 {
		address = uint64(uint32(address))
	}
	return address, l.destination, nil
}
