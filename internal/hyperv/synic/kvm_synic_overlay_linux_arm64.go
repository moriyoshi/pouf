// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// KVMSynICOverlay provides zeroed SynIC pages by hiding and restoring bytes in
// the machine's fixed RAM. It must share the machine's VPQuiescer and memory.
// The owner must serialize all devices and any other GPA overlays against each
// transition, and prevent distinct host aliases of RAM. Guest execution must
// enter via that quiescer. This is not a general-purpose memory-slot manager.
type KVMSynICOverlay struct {
	mu         sync.Mutex
	ctx        context.Context
	memory     *KVMGuestMemory
	quiescer   *VPQuiescer
	remappable *KVMRemappableRAM
	pages      map[uint64][pageSize]byte
	vps        map[uint32][2]uint64
}

func NewKVMSynICOverlay(ctx context.Context, memory *KVMGuestMemory, quiescer *VPQuiescer) (*KVMSynICOverlay, error) {
	return newKVMSynICOverlay(ctx, memory, quiescer, nil)
}

func newKVMSynICOverlay(ctx context.Context, memory *KVMGuestMemory, quiescer *VPQuiescer, remappable *KVMRemappableRAM) (*KVMSynICOverlay, error) {
	if ctx == nil || memory == nil || quiescer == nil {
		return nil, ErrConfig
	}
	if remappable != nil {
		owned := remappable.Bytes()
		if len(memory.regions) != 1 || memory.regions[0].GPA != 0 || len(owned) == 0 || len(owned) != len(memory.regions[0].Data) || &owned[0] != &memory.regions[0].Data[0] {
			return nil, ErrConfig
		}
	}
	return &KVMSynICOverlay{ctx: ctx, memory: memory, quiescer: quiescer, remappable: remappable, pages: make(map[uint64][pageSize]byte), vps: make(map[uint32][2]uint64)}, nil
}

// SetSynICPages stops vCPUs, hides removed pages' overlays, then installs
// zeroed overlays while retaining the underlying page contents for restoration.
// The operation is atomic relative to coordinated guest execution and Go RAM
// accesses. If validation fails, no guest RAM or overlay state is changed.
func (o *KVMSynICOverlay) SetSynICPages(vp uint32, oldMessage, oldEvent, newMessage, newEvent uint64) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	old, newPages := [2]uint64{oldMessage, oldEvent}, [2]uint64{newMessage, newEvent}
	if vp >= uint32(len(o.quiescer.running)) || o.vps[vp] != old || (newMessage != 0 && newMessage == newEvent) {
		return ErrConfig
	}
	for _, gpa := range newPages {
		if gpa != 0 && (gpa%pageSize != 0 || o.memory.Validate(gpa, pageSize) != nil) {
			return ErrConfig
		}
	}
	for _, gpa := range old {
		if gpa != 0 {
			if _, ok := o.pages[gpa]; !ok {
				return fmt.Errorf("missing SynIC overlay: %w", ErrConfig)
			}
		}
	}
	for _, gpa := range newPages {
		if gpa == 0 {
			continue
		}
		if _, exists := o.pages[gpa]; exists && gpa != oldMessage && gpa != oldEvent {
			return fmt.Errorf("SynIC page already overlaid: %w", ErrConfig)
		}
	}
	return o.quiescer.Exclusive(o.ctx, func() error {
		o.memory.mu.Lock()
		defer o.memory.mu.Unlock()
		if o.remappable != nil {
			changes := make(map[uint64]bool)
			for i, gpa := range old {
				if gpa != 0 && gpa != newPages[i] {
					changes[gpa] = false
				}
			}
			for i, gpa := range newPages {
				if gpa != 0 && gpa != old[i] {
					changes[gpa] = true
				}
			}
			if err := o.remappable.replacePages(changes); err != nil {
				if errors.Is(err, ErrKVMRemapUnrecoverable) {
					o.memory.faulted.Store(true)
					o.quiescer.poison(err)
				}
				return err
			}
			for i, gpa := range old {
				if gpa != 0 && gpa != newPages[i] {
					delete(o.pages, gpa)
				}
			}
			for i, gpa := range newPages {
				if gpa != 0 && gpa != old[i] {
					o.pages[gpa] = [pageSize]byte{}
				}
			}
			if newPages == [2]uint64{} {
				delete(o.vps, vp)
			} else {
				o.vps[vp] = newPages
			}
			return nil
		}
		for i, gpa := range old {
			if gpa == 0 || gpa == newPages[i] {
				continue
			}
			saved, ok := o.pages[gpa]
			if !ok {
				return fmt.Errorf("missing SynIC overlay: %w", ErrConfig)
			}
			offset := 0
			_ = o.memory.walk(gpa, pageSize, func(part []byte) { offset += copy(part, saved[offset:]) })
			delete(o.pages, gpa)
		}
		for i, gpa := range newPages {
			if gpa == 0 || gpa == old[i] {
				continue
			}
			var saved [pageSize]byte
			offset := 0
			_ = o.memory.walk(gpa, pageSize, func(part []byte) { offset += copy(saved[offset:], part); clear(part) })
			o.pages[gpa] = saved
		}
		if newPages == [2]uint64{} {
			delete(o.vps, vp)
		} else {
			o.vps[vp] = newPages
		}
		return nil
	})
}
