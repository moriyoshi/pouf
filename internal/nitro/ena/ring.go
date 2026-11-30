// SPDX-License-Identifier: MIT OR Apache-2.0

// Package ena implements components of an experimental ENA device.
// It does not yet provide a PCI device or networking.
package ena

import (
	"errors"
	"fmt"
)

var ErrRingSize = errors.New("ENA ring depth must be a power of two between 2 and 4096")
var ErrDoorbell = errors.New("ENA doorbell advances beyond available ring capacity")

// Ring tracks a guest producer's 16-bit doorbell and the device consumer.
// The caller serializes access and must consume each entry before advancing it.
type Ring struct {
	depth uint16
	head  uint16
	tail  uint16
}

// NewRing creates a bounded ring with the ENA initial ownership phase of one.
func NewRing(depth uint16) (*Ring, error) {
	if depth < 2 || depth > 4096 || depth&(depth-1) != 0 {
		return nil, ErrRingSize
	}
	return &Ring{depth: depth}, nil
}

// Submit validates a cumulative producer doorbell without changing state on error.
func (r *Ring) Submit(tail uint16) error {
	added := uint16(tail - r.tail)
	pending := uint16(r.tail - r.head)
	if added > r.depth-pending {
		return fmt.Errorf("%w: pending=%d added=%d depth=%d", ErrDoorbell, pending, added, r.depth)
	}
	r.tail = tail
	return nil
}

// Peek identifies the next descriptor and the expected ownership bit.
func (r *Ring) Peek() (index uint16, phase bool, ok bool) {
	if r.head == r.tail {
		return 0, false, false
	}
	return r.head & (r.depth - 1), (r.head & r.depth) == 0, true
}

// Consume acknowledges one descriptor. It returns false for an empty ring.
func (r *Ring) Consume() bool {
	if r.head == r.tail {
		return false
	}
	r.head++
	return true
}

// Reset invalidates all pending entries and restores the initial phase.
func (r *Ring) Reset() {
	r.head, r.tail = 0, 0
}
