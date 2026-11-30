// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"unsafe"
)

const kvmRAMPageSize = uint64(4096)

// KVMRAMRegion describes borrowed, writable normal guest RAM. The frontend
// must register the same pages with KVM and exclude MMIO, ROM and hypervisor
// overlay pages. Data must be a page-aligned writable mapping whose lifetime
// extends until all users of KVMGuestMemory and the vCPUs have stopped. The
// frontend must not map the same backing pages at different host addresses.
type KVMRAMRegion struct {
	GPA  uint64
	Data []byte
}

// KVMGuestMemory implements the VMBus/SynIC RAM contract for fixed mappings.
// Its mapping descriptors are immutable. Go-side operations are serialized
// against each other; the guest does not take this lock. The VM and guest must
// obey the VMBus ownership and atomic-publication protocol for shared buffers.
// The VM owner must quiesce vCPUs and devices before changing or unmapping RAM.
type KVMGuestMemory struct {
	mu      sync.RWMutex
	regions []KVMRAMRegion
	faulted atomic.Bool
}

// NewKVMGuestMemory checks alignment, overflow and overlap and copies the
// descriptors, not the underlying guest memory. Adjacent regions may be
// accessed as one contiguous range. Holes are never interpreted as RAM.
func NewKVMGuestMemory(regions []KVMRAMRegion) (*KVMGuestMemory, error) {
	if len(regions) == 0 {
		return nil, ErrConfig
	}
	copied := append([]KVMRAMRegion(nil), regions...)
	for _, r := range copied {
		if len(r.Data) == 0 || r.GPA%kvmRAMPageSize != 0 || uint64(len(r.Data))%kvmRAMPageSize != 0 || uintptr(unsafe.Pointer(&r.Data[0]))%uintptr(kvmRAMPageSize) != 0 || r.GPA > ^uint64(0)-uint64(len(r.Data)) {
			return nil, ErrConfig
		}
	}
	sort.Slice(copied, func(i, j int) bool { return copied[i].GPA < copied[j].GPA })
	for i := 1; i < len(copied); i++ {
		prev := copied[i-1]
		if prev.GPA+uint64(len(prev.Data)) > copied[i].GPA {
			return nil, ErrConfig
		}
	}
	// Guest GPA aliases can otherwise bypass page-overlap checks in SynIC.
	// This catches overlapping host virtual ranges; the owner must also prevent
	// distinct virtual mappings of the same backing pages.
	hostOrder := append([]KVMRAMRegion(nil), copied...)
	sort.Slice(hostOrder, func(i, j int) bool {
		return uintptr(unsafe.Pointer(&hostOrder[i].Data[0])) < uintptr(unsafe.Pointer(&hostOrder[j].Data[0]))
	})
	for i, r := range hostOrder {
		start := uintptr(unsafe.Pointer(&r.Data[0]))
		if uintptr(len(r.Data)) > ^uintptr(0)-start {
			return nil, ErrConfig
		}
		if i > 0 {
			prev := hostOrder[i-1]
			if uintptr(unsafe.Pointer(&prev.Data[0]))+uintptr(len(prev.Data)) > start {
				return nil, ErrConfig
			}
		}
	}
	return &KVMGuestMemory{regions: copied}, nil
}

// walk calls visit for each contiguous segment. A nil visit validates only.
func (m *KVMGuestMemory) walk(gpa, size uint64, visit func([]byte)) error {
	if m.faulted.Load() {
		return ErrKVMRemapUnrecoverable
	}
	if size > ^uint64(0)-gpa {
		return fmt.Errorf("guest RAM range overflow: %w", ErrConfig)
	}
	if size == 0 {
		for _, r := range m.regions {
			if gpa >= r.GPA && gpa <= r.GPA+uint64(len(r.Data)) {
				return nil
			}
		}
		return fmt.Errorf("guest address is not RAM: %w", ErrConfig)
	}
	remaining, current := size, gpa
	for _, r := range m.regions {
		end := r.GPA + uint64(len(r.Data))
		if current >= end {
			continue
		}
		if current < r.GPA {
			break
		}
		n := min(remaining, end-current)
		if visit != nil {
			visit(r.Data[int(current-r.GPA):int(current-r.GPA+n)])
		}
		current += n
		remaining -= n
		if remaining == 0 {
			return nil
		}
	}
	return fmt.Errorf("guest range is not writable RAM: %w", ErrConfig)
}

func (m *KVMGuestMemory) Validate(gpa, size uint64) error { return m.walk(gpa, size, nil) }

func (m *KVMGuestMemory) Read(gpa uint64, dst []byte) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if err := m.Validate(gpa, uint64(len(dst))); err != nil {
		return err
	}
	pos := 0
	return m.walk(gpa, uint64(len(dst)), func(segment []byte) { pos += copy(dst[pos:], segment) })
}

func (m *KVMGuestMemory) Write(gpa uint64, src []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.Validate(gpa, uint64(len(src))); err != nil {
		return err
	}
	pos := 0
	return m.walk(gpa, uint64(len(src)), func(segment []byte) { pos += copy(segment, src[pos:]) })
}

func (m *KVMGuestMemory) word(gpa uint64) (*uint32, error) {
	if gpa%4 != 0 {
		return nil, ErrConfig
	}
	var p *uint32
	err := m.walk(gpa, 4, func(segment []byte) {
		if len(segment) == 4 {
			p = (*uint32)(unsafe.Pointer(&segment[0]))
		}
	})
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, ErrConfig
	}
	return p, nil
}

func (m *KVMGuestMemory) Load32(gpa uint64) (uint32, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, err := m.word(gpa)
	if err != nil {
		return 0, err
	}
	return atomic.LoadUint32(p), nil
}
func (m *KVMGuestMemory) Store32(gpa uint64, value uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.word(gpa)
	if err != nil {
		return err
	}
	atomic.StoreUint32(p, value)
	return nil
}
func (m *KVMGuestMemory) Or32(gpa uint64, mask uint32) (uint32, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, err := m.word(gpa)
	if err != nil {
		return 0, err
	}
	return atomic.OrUint32(p, mask), nil
}
