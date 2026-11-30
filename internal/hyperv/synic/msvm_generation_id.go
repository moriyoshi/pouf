// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"errors"
	"sync"

	"pouf/internal/hyperv/vmbus"
)

// MSVMGenerationID publishes the VM Generation ID at the address supplied by
// the firmware. The caller owns the ID's lifecycle and must change it when a
// VM is cloned or restored to an earlier state. notify must pulse the platform's
// ACPI generation-ID interrupt; it must not call back into this service.
type MSVMGenerationID struct {
	mu                sync.Mutex
	memory            vmbus.Memory
	notify            func() error
	id                [16]byte
	low, high         uint32
	haveLow, haveHigh bool
}

func NewMSVMGenerationID(memory vmbus.Memory, id [16]byte, notify func() error) (*MSVMGenerationID, error) {
	if memory == nil || notify == nil {
		return nil, errors.New("generation ID requires guest memory and notification")
	}
	return &MSVMGenerationID{memory: memory, id: id, notify: notify}, nil
}

// WritePointerLow and WritePointerHigh publish the ID after both halves have
// been supplied, and republish it if either half subsequently changes.
func (g *MSVMGenerationID) WritePointerLow(value uint32) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.low = value
	g.haveLow = true
	return g.publish()
}
func (g *MSVMGenerationID) WritePointerHigh(value uint32) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.high = value
	g.haveHigh = true
	return g.publish()
}
func (g *MSVMGenerationID) publish() error {
	if !g.haveLow || !g.haveHigh {
		return nil
	}
	return g.memory.Write(uint64(g.high)<<32|uint64(g.low), g.id[:])
}

// Update changes the ID and, once firmware has registered its address, writes
// the new value before notifying the guest. If publication fails no interrupt
// is sent; the caller must treat any error as a failed platform operation.
func (g *MSVMGenerationID) Update(id [16]byte) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.id = id
	if !g.haveLow || !g.haveHigh {
		return nil
	}
	if err := g.publish(); err != nil {
		return err
	}
	return g.notify()
}

// Reset forgets the firmware address while preserving the current ID. A reset
// by itself is not a clone or restoration event.
func (g *MSVMGenerationID) Reset() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.haveLow = false
	g.haveHigh = false
}
