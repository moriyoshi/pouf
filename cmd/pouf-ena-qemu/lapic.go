// SPDX-License-Identifier: MIT OR Apache-2.0

package main

/*
#include "pouf_ena.h"
*/
import "C"

import (
	"pouf/internal/nitro/lapic"
	"unsafe"
)

func lapicDecision(out *C.PoufLAPICDecision, d lapic.Decision) C.int {
	if out == nil {
		return -1
	}
	out.action = C.uint32_t(d.Action)
	out.value = C.uint32_t(d.Value)
	out.flags = 0
	if d.MaskImplementedLVT {
		out.flags = C.POUF_LAPIC_MASK_LVT
	}
	return 0
}

//export PoufNitroLAPICHandoff
func PoufNitroLAPICHandoff(out *C.PoufLAPICDecision) C.int {
	return lapicDecision(out, lapic.Handoff())
}

//export PoufNitroLAPICWrite
func PoufNitroLAPICWrite(bsp C.uint32_t, offset C.uint32_t, value C.uint32_t, currentSVR C.uint32_t, out *C.PoufLAPICDecision) C.int {
	if bsp > 1 {
		return -1
	}
	return lapicDecision(out, lapic.Write(bsp != 0, uint32(offset), uint32(value), uint32(currentSVR)))
}

//export PoufNitroLAPICAcceptFixed
func PoufNitroLAPICAcceptFixed(bsp C.uint32_t, currentSVR C.uint32_t) C.int {
	if bsp > 1 {
		return -1
	}
	if lapic.AcceptFixed(bsp != 0, uint32(currentSVR)) {
		return 1
	}
	return 0
}

//export PoufNitroLAPICStore
func PoufNitroLAPICStore(code *C.uint8_t, length C.size_t, mode C.uint32_t, registers *C.uint64_t, pc C.uint64_t, address *C.uint64_t, value *C.uint32_t) C.int {
	if code == nil || length == 0 || length > 15 || registers == nil || address == nil || value == nil {
		return -1
	}
	store, err := lapic.DecodeX86Store(unsafe.Slice((*byte)(unsafe.Pointer(code)), int(length)), int(mode))
	if err != nil {
		return -1
	}
	var regs lapic.Registers
	for i, r := range unsafe.Slice(registers, len(regs)) {
		regs[i] = uint64(r)
	}
	addr, val, err := store.Evaluate(regs, uint64(pc), true)
	if err != nil {
		return -1
	}
	*address, *value = C.uint64_t(addr), C.uint32_t(val)
	return 0
}

//export PoufNitroLAPICLoad
func PoufNitroLAPICLoad(code *C.uint8_t, length C.size_t, mode C.uint32_t, registers *C.uint64_t, pc C.uint64_t, address *C.uint64_t, destination *C.uint32_t) C.int {
	if code == nil || length == 0 || length > 15 || registers == nil || address == nil || destination == nil {
		return -1
	}
	load, err := lapic.DecodeX86Load(unsafe.Slice((*byte)(unsafe.Pointer(code)), int(length)), int(mode))
	if err != nil {
		return -1
	}
	var regs lapic.Registers
	for i, r := range unsafe.Slice(registers, len(regs)) {
		regs[i] = uint64(r)
	}
	addr, dst, err := load.Evaluate(regs, uint64(pc), true)
	if err != nil {
		return -1
	}
	*address, *destination = C.uint64_t(addr), C.uint32_t(dst)
	return 0
}
