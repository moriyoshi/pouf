// SPDX-License-Identifier: MIT OR Apache-2.0

package lapic

import (
	"errors"
	"math"

	"golang.org/x/arch/x86/x86asm"
)

// ErrUnsupportedStore means this instruction cannot safely be intercepted by
// this decoder. Callers must not infer that an unsupported instruction does
// or does not access the APIC.
var ErrUnsupportedStore = errors.New("unsupported x86 memory store")

// Registers uses architectural register order: AX, CX, DX, BX, SP, BP, SI,
// DI, followed by R8 through R15. Values are the full 64-bit register contents.
type Registers [16]uint64

// X86Store is a decoded plain 32-bit MOV to memory. It does not model other
// instructions, MMIO routing, segment bases, or instruction execution.
type X86Store struct {
	mem      x86asm.Mem
	source   x86asm.Arg
	length   uint8
	addrSize uint8
}

// DecodeX86Store decodes exactly one instruction in 32- or 64-bit mode.
// Callers must separately establish that the relevant segments are flat and
// that the effective address translates to the intended APIC register.
func DecodeX86Store(code []byte, mode int) (X86Store, error) {
	if (mode != 32 && mode != 64) || len(code) == 0 || len(code) > 15 {
		return X86Store{}, ErrUnsupportedStore
	}
	ins, err := x86asm.Decode(code, mode)
	if err != nil || ins.Len != len(code) || ins.Op != x86asm.MOV || ins.MemBytes != 4 || ins.DataSize != 32 || (ins.AddrSize != 32 && ins.AddrSize != 64) {
		return X86Store{}, ErrUnsupportedStore
	}
	for _, prefix := range ins.Prefix {
		switch byte(prefix) {
		case 0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65, 0xf0, 0xf2, 0xf3:
			return X86Store{}, ErrUnsupportedStore
		}
	}
	mem, ok := ins.Args[0].(x86asm.Mem)
	if !ok || mem.Segment != 0 || (mem.Scale != 0 && mem.Scale != 1 && mem.Scale != 2 && mem.Scale != 4 && mem.Scale != 8) {
		return X86Store{}, ErrUnsupportedStore
	}
	if !addressRegister(mem.Base) || !addressRegister(mem.Index) || (mem.Index != 0 && mem.Scale == 0) {
		return X86Store{}, ErrUnsupportedStore
	}
	// ModRM disp32 is sign-extended in 64-bit addressing. A direct MOV
	// offset is an absolute address and must not be sign-extended.
	if ins.Opcode>>24 != 0xa3 && ins.AddrSize == 64 && mem.Disp > math.MaxInt32 && mem.Disp <= math.MaxUint32 {
		mem.Disp = int64(int32(uint32(mem.Disp)))
	}
	switch src := ins.Args[1].(type) {
	case x86asm.Reg:
		if src < x86asm.EAX || src > x86asm.R15L {
			return X86Store{}, ErrUnsupportedStore
		}
	case x86asm.Imm:
	default:
		return X86Store{}, ErrUnsupportedStore
	}
	if ins.Args[2] != nil {
		return X86Store{}, ErrUnsupportedStore
	}
	return X86Store{mem: mem, source: ins.Args[1], length: uint8(ins.Len), addrSize: uint8(ins.AddrSize)}, nil
}

func addressRegister(r x86asm.Reg) bool {
	return r == 0 || r == x86asm.RIP || r == x86asm.EIP || (r >= x86asm.EAX && r <= x86asm.R15L) || (r >= x86asm.RAX && r <= x86asm.R15)
}

func regValue(r x86asm.Reg, regs Registers, next uint64) uint64 {
	switch {
	case r == 0:
		return 0
	case r == x86asm.RIP || r == x86asm.EIP:
		return next
	case r >= x86asm.EAX && r <= x86asm.R15L:
		return uint64(uint32(regs[int(r-x86asm.EAX)]))
	default:
		return regs[int(r-x86asm.RAX)]
	}
}

// Evaluate returns the linear address and 32-bit value without reading memory
// or changing guest state. flatSegments must be established by the caller.
func (s X86Store) Evaluate(regs Registers, pc uint64, flatSegments bool) (uint64, uint32, error) {
	if !flatSegments || s.length == 0 || pc > math.MaxUint64-uint64(s.length) {
		return 0, 0, ErrUnsupportedStore
	}
	next := pc + uint64(s.length)
	address := regValue(s.mem.Base, regs, next) + uint64(s.mem.Scale)*regValue(s.mem.Index, regs, next) + uint64(s.mem.Disp)
	if s.addrSize == 32 {
		address = uint64(uint32(address))
	}
	var value uint32
	switch src := s.source.(type) {
	case x86asm.Reg:
		value = uint32(regs[int(src-x86asm.EAX)])
	case x86asm.Imm:
		value = uint32(src)
	default:
		return 0, 0, ErrUnsupportedStore
	}
	return address, value, nil
}
