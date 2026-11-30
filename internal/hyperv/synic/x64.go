// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"errors"

	"pouf/internal/hyperv/vmbus"
)

// Register and overlay semantics: Microsoft Hypervisor Top Level Functional
// Specification, Hypercall Interface, Establishing the Hypercall Interface.
const (
	MSRGuestOSID    uint32 = 0x40000000
	MSRHypercall    uint32 = 0x40000001
	MSRVPIndex      uint32 = 0x40000002
	MSRTimeRefCount uint32 = 0x40000020
	MSRVPAssistPage uint32 = 0x40000073
	hypercallLock   uint64 = 1 << 1
)

// HypercallOverlay atomically replaces the x64 hypercall page mapping. For an
// enabled mapping the backend must validate the GPA is in its physical address
// space, expose its own readable and executable hypercall code, intercept its
// execution, and fault guest writes. It must preserve underlying memory, reject
// collisions with other hypervisor-owned mappings, and leave the old mapping
// unchanged on error. On disable it restores the underlying mapping. Calls are
// serialized with Partition methods; the implementation must not call back.
type HypercallOverlay interface {
	// ValidateHypercallGPA checks the complete 4 KiB page against the VM's
	// physical address width even when the page is not enabled.
	ValidateHypercallGPA(gpa uint64) error
	SetHypercallOverlay(oldEnabled bool, oldGPA uint64, newEnabled bool, newGPA uint64) error
}

// ErrHypercallInstruction means the frontend must inject an invalid-opcode
// exception rather than produce a hypercall status.
var ErrHypercallInstruction = errors.New("hypercall instruction is not permitted")

func (p *Partition) overlapsHypercall(gpa uint64) bool {
	return gpa != 0 && p.hypercall&1 != 0 && gpa == p.hypercall&^uint64(pageSize-1)
}

func (p *Partition) writeGuestOSID(value uint64) error {
	if value == 0 && p.hypercall&1 != 0 {
		if err := p.overlay.SetHypercallOverlay(true, p.hypercall&^uint64(pageSize-1), false, 0); err != nil {
			return err
		}
		p.hypercall &^= 1
	}
	p.guestOSID = value
	return nil
}

func (p *Partition) writeHypercall(value uint64) error {
	// Reserved-preserve bits retain their previous values.
	value = value&^uint64(pageSize-4) | p.hypercall&uint64(pageSize-4)
	if p.hypercall&hypercallLock != 0 && value != p.hypercall {
		return ErrConfig
	}
	if p.guestOSID == 0 {
		value &^= 1
	}
	newActive, oldActive := value&1 != 0, p.hypercall&1 != 0
	newPage, oldPage := value&^uint64(pageSize-1), p.hypercall&^uint64(pageSize-1)
	if err := p.overlay.ValidateHypercallGPA(newPage); err != nil {
		return err
	}
	if newActive {
		if p.overlapsAssist(newPage) || p.vmbusPageConflict(newPage) {
			return ErrConfig
		}
		for i := range p.registers {
			r := &p.registers[i]
			if (r.message&1 != 0 && activePage(r.message) == newPage) || (r.event&1 != 0 && activePage(r.event) == newPage) {
				return ErrConfig
			}
		}
	}
	if newActive != oldActive || (newActive && newPage != oldPage) {
		if err := p.overlay.SetHypercallOverlay(oldActive, oldPage, newActive, newPage); err != nil {
			return err
		}
	}
	p.hypercall = value
	return nil
}

// ExecuteX64Hypercall handles a trapped hypercall instruction. The backend
// supplies the actual execution mode and is responsible for ensuring the trap
// came from its installed overlay. Real mode and nonzero CPL are illegal. The
// backend translates ErrHypercallInstruction to #UD and other errors according
// to the Hypercall contract. It must serialize mapping changes and VM reset.
func (p *Partition) ExecuteX64Hypercall(generation uint64, vp uint32, protectedMode bool, cpl uint8, control, input uint64) (vmbus.Status, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.check(generation); err != nil {
		return 0, err
	}
	if vp >= p.vpCount {
		return 0, ErrConfig
	}
	if p.overlay == nil || p.hypercall&1 == 0 || !protectedMode || cpl != 0 {
		return 0, ErrHypercallInstruction
	}
	return p.hypercallLocked(generation, vp, control, input)
}

// X86HypercallRegisters holds RAX, RBX, RCX and RDX in that order. The
// frontend supplies the real caller mode (EFER.LMA && CS.L), validates that the
// trap came from the hypercall overlay, and installs the returned registers.
// On failure no register is changed. Supported calls do not produce output
// parameter blocks or rep progress.
type X86HypercallRegisters [4]uint64

func (p *Partition) ExecuteX86HypercallRegisters(generation uint64, vp uint32, protectedMode bool, cpl uint8, longMode bool, regs *X86HypercallRegisters) error {
	if regs == nil {
		return ErrConfig
	}
	var control, input uint64
	if longMode {
		control, input = regs[2], regs[3]
	} else {
		control = uint64(uint32(regs[3]))<<32 | uint64(uint32(regs[0]))
		input = uint64(uint32(regs[1]))<<32 | uint64(uint32(regs[2]))
	}
	status, err := p.ExecuteX64Hypercall(generation, vp, protectedMode, cpl, control, input)
	if err != nil {
		return err
	}
	regs[0] = uint64(status)
	if !longMode {
		regs[3] = 0
	}
	return nil
}
