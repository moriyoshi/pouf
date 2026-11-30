// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"errors"

	"pouf/internal/hyperv/vmbus"
)

// Hypercall encodings and common status values are defined in Microsoft's
// Hypervisor Top Level Functional Specification, Hypercall Interface and
// HvCallPostMessage/HvCallSignalEvent.
const (
	CallPostMessage uint64 = 0x005c
	CallSignalEvent uint64 = 0x005d
	CallFast        uint64 = 1 << 16

	StatusInvalidHypercallCode vmbus.Status = 2
	StatusInvalidAlignment     vmbus.Status = 4
)

// ErrHypercallMemory indicates that a slow-call input could not be read. The
// VM backend must handle the failed guest-memory access; it must not return a
// successful hypercall result. The underlying memory error is also retained.
var ErrHypercallMemory = errors.New("cannot read hypercall input")

// Hypercall dispatches the VMBus PostMessage and SignalEvent calls. control is
// the hypercall input value, and input is the input GPA for a slow call or the
// register argument for a fast call. These calls have no output parameter.
//
// The VM frontend remains responsible for validating the caller's privilege,
// the enabled hypercall interface, and any architecture-specific instruction
// or page-overlay rules. It must serialize guest mapping changes with this
// method. Guest inputs are copied before the adapter sees them. Errors denote
// backend or lifecycle failures rather than guest-visible Hyper-V status codes.
func (p *Partition) Hypercall(generation uint64, vp uint32, control, input uint64) (vmbus.Status, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.hypercallLocked(generation, vp, control, input)
}

func (p *Partition) hypercallLocked(generation uint64, vp uint32, control, input uint64) (vmbus.Status, error) {
	if err := p.check(generation); err != nil {
		return 0, err
	}
	if vp >= p.vpCount {
		return 0, ErrConfig
	}
	if control & ^(uint64(0xffff)|CallFast) != 0 {
		return vmbus.InvalidHypercallInput, nil
	}
	code, fast := control&0xffff, control&CallFast != 0
	if code != CallPostMessage && code != CallSignalEvent {
		return StatusInvalidHypercallCode, nil
	}
	if code == CallPostMessage && fast {
		return vmbus.InvalidHypercallInput, nil
	}
	if code == CallSignalEvent && fast {
		return p.adapter.SignalEvent(generation, input)
	}

	size, ok := slowHypercallInput(control, input)
	if !ok {
		return StatusInvalidAlignment, nil
	}
	var raw [256]byte
	if err := p.sink.memory.Read(input, raw[:size]); err != nil {
		return 0, errors.Join(ErrHypercallMemory, err)
	}
	if code == CallPostMessage {
		return p.adapter.PostMessage(generation, raw[:])
	}
	return p.adapter.SignalEvent(generation, binary.LittleEndian.Uint64(raw[:8]))
}

// slowHypercallInput returns the input block size of a well-formed slow
// PostMessage or SignalEvent call and whether its GPA is acceptably aligned.
// A parameter list must be eight-byte aligned, lie in GPA space, and fit in a
// single page. Subtraction avoids address overflow. It reports false for any
// other call, including fast and malformed controls.
func slowHypercallInput(control, input uint64) (uint64, bool) {
	if control & ^uint64(0xffff) != 0 {
		return 0, false
	}
	var size uint64
	switch control {
	case CallPostMessage:
		size = 256
	case CallSignalEvent:
		size = 8
	default:
		return 0, false
	}
	if input%8 != 0 || input > ^uint64(0)-(size-1) || input%pageSize > pageSize-size {
		return 0, false
	}
	return size, true
}
