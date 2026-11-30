// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"fmt"

	"pouf/internal/hyperv/vmbus"
)

// ARM64EL1Translation captures the translation registers of a stopped AArch64
// EL1 vCPU. Only the 4 KiB granule, canonical 25–48 bit VAs and up to 48 bit
// output addresses are supported; unsupported regimes fail closed.
type ARM64EL1Translation struct{ SCTLR, TCR, TTBR0, TTBR1 uint64 }

// TranslateARM64EL1Instruction resolves one aligned EL1 instruction address
// through ordinary stage-1 translation tables in guest RAM. The caller must
// stop all vCPUs, quiesce DMA and serialize table changes and TLB invalidation
// against this walk. It must not use this as an authorization decision if the
// CPU could have executed from a stale translation or a different address space.
// This function rejects tagged addresses, big-endian tables, disabled walks,
// execute-never descriptors and unsupported translation regimes.
func TranslateARM64EL1Instruction(memory vmbus.Memory, va uint64, state ARM64EL1Translation) (uint64, error) {
	fail := func(reason string) (uint64, error) {
		return 0, fmt.Errorf("ARM64 instruction translation %s: %w", reason, ErrHypercallInstruction)
	}
	if memory == nil || va&3 != 0 {
		return fail("invalid input")
	}
	if state.SCTLR&1 == 0 {
		if err := memory.Validate(va, 4); err != nil {
			return fail("outside guest RAM")
		}
		return va, nil
	}
	if state.SCTLR&(1<<25) != 0 || state.TCR&(uint64(1)<<59) != 0 {
		return fail("unsupported table format")
	}
	ips := (state.TCR >> 32) & 7
	bits := []uint{32, 36, 40, 42, 44, 48}
	if ips >= uint64(len(bits)) {
		return fail("unsupported physical address size")
	}
	physicalMask := (uint64(1) << bits[ips]) - 1
	t0 := uint(state.TCR & 63)
	t1 := uint((state.TCR >> 16) & 63)
	var vaBits uint
	var table uint64
	switch {
	case t0 >= 16 && t0 <= 39 && va>>(64-t0) == 0:
		if (state.TCR>>14)&3 != 0 || state.TCR&(1<<7) != 0 {
			return fail("TTBR0 walk disabled or granule unsupported")
		}
		vaBits = 64 - t0
		table = state.TTBR0
	case t1 >= 16 && t1 <= 39 && va>>(64-t1) == (uint64(1)<<t1)-1:
		if (state.TCR>>30)&3 != 2 || state.TCR&(1<<23) != 0 {
			return fail("TTBR1 walk disabled or granule unsupported")
		}
		vaBits = 64 - t1
		table = state.TTBR1
	default:
		return fail("noncanonical or unsupported virtual address")
	}
	levels := (vaBits - 12 + 8) / 9
	start := 4 - int(levels)
	// An initial table can have fewer than 512 entries. Its index contains
	// only the implemented VA bits and its base is aligned to its size.
	rootShift := uint(12 + 9*(3-start))
	rootIndexBits := vaBits - rootShift
	alignmentBits := rootIndexBits + 3
	// Mask the ASID, CnP and bits below the initial table's alignment.
	table &= 0x0000ffffffffffff & ^((uint64(1) << alignmentBits) - 1)
	if table&^physicalMask != 0 {
		return fail("table outside physical address size")
	}
	for level := start; level < 4; level++ {
		shift := uint(12 + 9*(3-level))
		indexMask := uint64(0x1ff)
		if level == start {
			indexMask = (uint64(1) << rootIndexBits) - 1
		}
		index := (va >> shift) & indexMask
		addr := table + index*8
		if addr < table {
			return fail("table address overflow")
		}
		var raw [8]byte
		if err := memory.Read(addr, raw[:]); err != nil {
			return fail("unreadable translation table")
		}
		desc := binary.LittleEndian.Uint64(raw[:])
		kind := desc & 3
		if kind == 0 || kind == 2 {
			return fail("invalid descriptor")
		}
		if level < 3 && kind == 3 {
			if desc&(uint64(1)<<59) != 0 {
				return fail("execute-never table")
			}
			table = desc & 0x0000fffffffff000
			if table&^physicalMask != 0 {
				return fail("table outside physical address size")
			}
			continue
		}
		if (level == 0) || (level == 3 && kind != 3) || (level < 3 && kind != 1) {
			return fail("invalid block descriptor")
		}
		if desc&(1<<10) == 0 || desc&(uint64(1)<<53) != 0 {
			return fail("inaccessible or execute-never page")
		}
		base := desc & 0x0000fffffffff000
		offsetMask := (uint64(1) << shift) - 1
		if base&offsetMask != 0 || base&^physicalMask != 0 {
			return fail("invalid output address")
		}
		gpa := base | (va & offsetMask)
		if err := memory.Validate(gpa, 4); err != nil {
			return fail("instruction outside guest RAM")
		}
		return gpa, nil
	}
	return fail("incomplete translation")
}
