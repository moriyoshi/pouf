// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

// VP assist page semantics: https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/vp-properties
// and https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/virtual-interrupts

// VPAssistOverlay manages per-VP writable, hypervisor-owned overlay pages.
// The backend must make pages readable and writable by the guest, preserve
// underlying GPA mappings, validate addresses, initialize newly installed
// pages, and reject collisions with other hypervisor-owned mappings. It must
// expose only supported assist features. In particular, an implementation that
// does not implement EOI assist must not request its use through CPUID.
// SetVPAssistOverlay must change the mapping atomically, leaving the old one
// untouched on error. Neither method may call back into Partition.
type VPAssistOverlay interface {
	ValidateVPAssistGPA(gpa uint64) error
	SetVPAssistOverlay(vp uint32, oldEnabled bool, oldGPA uint64, newEnabled bool, newGPA uint64) error
}

func pageAddress(raw uint64) uint64 { return raw &^ uint64(pageSize-1) }

func (p *Partition) overlapsAssist(gpa uint64) bool {
	for i := range p.registers {
		if r := &p.registers[i]; r.assist&1 != 0 && pageAddress(r.assist) == gpa {
			return true
		}
	}
	return false
}

// writeVPAssist models a per-VP register; the caller holds p.mu and has
// validated vp. The mapping backend supplies the actual overlay page.
func (p *Partition) writeVPAssist(vp uint32, value uint64) error {
	r := &p.registers[vp]
	// Bits 11:1 are reserved-preserve.
	value = value&^uint64(pageSize-2) | r.assist&uint64(pageSize-2)
	oldActive, newActive := r.assist&1 != 0, value&1 != 0
	oldPage, newPage := pageAddress(r.assist), pageAddress(value)
	if err := p.assist.ValidateVPAssistGPA(newPage); err != nil {
		return err
	}
	if newActive {
		if p.hypercall&1 != 0 && pageAddress(p.hypercall) == newPage || p.vmbusPageConflict(newPage) {
			return ErrConfig
		}
		for i := range p.registers {
			other := &p.registers[i]
			if (uint32(i) != vp && other.assist&1 != 0 && pageAddress(other.assist) == newPage) ||
				(other.message&1 != 0 && pageAddress(other.message) == newPage) ||
				(other.event&1 != 0 && pageAddress(other.event) == newPage) {
				return ErrConfig
			}
		}
	}
	if oldActive != newActive || (newActive && oldPage != newPage) {
		if err := p.assist.SetVPAssistOverlay(vp, oldActive, oldPage, newActive, newPage); err != nil {
			return err
		}
	}
	r.assist = value
	return nil
}
