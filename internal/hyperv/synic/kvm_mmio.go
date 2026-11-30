// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"fmt"
)

// KVMARM64MMIORegion maps a nonempty physical address range to a device.
// Access is called only while the owning vCPU is stopped. On a successful
// read it must fill data; on a write data contains the bytes from the guest.
type KVMARM64MMIORegion struct {
	Base, Size uint64
	Access     func(addr uint64, data []byte, write bool) error
}

// KVMARM64MMIOBus routes KVM MMIO exits. The owner must serialize Dispatch
// with vCPU execution and device access; handlers may have side effects even
// when they return an error, in which case the VM must not be resumed.
type KVMARM64MMIOBus struct{ regions []KVMARM64MMIORegion }

func NewKVMARM64MMIOBus(regions []KVMARM64MMIORegion) (*KVMARM64MMIOBus, error) {
	b := &KVMARM64MMIOBus{regions: append([]KVMARM64MMIORegion(nil), regions...)}
	for i, r := range b.regions {
		if r.Size == 0 || r.Base > ^uint64(0)-(r.Size-1) || r.Access == nil {
			return nil, fmt.Errorf("invalid MMIO region %d: %w", i, ErrConfig)
		}
		for _, other := range b.regions[:i] {
			if r.Base <= other.Base+other.Size-1 && other.Base <= r.Base+r.Size-1 {
				return nil, fmt.Errorf("overlapping MMIO regions: %w", ErrConfig)
			}
		}
	}
	return b, nil
}

// Dispatch handles a KVM_EXIT_MMIO in the borrowed kvm_run mapping. It returns
// false for an unmapped address. An access straddling a region is an error.
// Read data is committed to the mapping only after the handler succeeds.
func (b *KVMARM64MMIOBus) Dispatch(run []byte) (bool, error) {
	if b == nil || len(run) < 53 || binary.LittleEndian.Uint32(run[8:12]) != 6 {
		return false, fmt.Errorf("invalid KVM MMIO exit: %w", ErrConfig)
	}
	addr := binary.LittleEndian.Uint64(run[32:40])
	size := binary.LittleEndian.Uint32(run[48:52])
	if size == 0 || size > 8 || run[52] > 1 || addr > ^uint64(0)-uint64(size-1) {
		return false, fmt.Errorf("invalid KVM MMIO access at %#x: %w", addr, ErrConfig)
	}
	for _, r := range b.regions {
		if addr+uint64(size)-1 < r.Base || addr > r.Base+r.Size-1 {
			continue
		}
		if addr < r.Base || uint64(size) > r.Size-(addr-r.Base) {
			return false, fmt.Errorf("MMIO access crosses region at %#x: %w", addr, ErrConfig)
		}
		var data [8]byte
		write := run[52] == 1
		if write {
			copy(data[:size], run[40:40+size])
		}
		if err := r.Access(addr, data[:size], write); err != nil {
			return true, fmt.Errorf("MMIO access at %#x: %w", addr, err)
		}
		if !write {
			copy(run[40:40+size], data[:size])
		}
		return true, nil
	}
	return false, nil
}
