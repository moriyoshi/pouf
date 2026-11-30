// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package vfiouser

import (
	"encoding/binary"
	"errors"
	"sync"

	"golang.org/x/sys/unix"
)

// IRQRelay retains interrupts while a vector is explicitly masked or a
// vfio-user client has not assigned its eventfd. Events coalesce while
// retained. MSI-X table writes handled entirely by the client are not visible
// unless it also sends mask actions. The caller must check Err and stop the
// device on an error other than temporary eventfd unavailability.
type IRQRelay struct {
	mu      sync.Mutex
	irq     *IRQSet
	index   uint32
	pending []bool
	masked  []bool
	failure error
	closed  bool
}

func NewIRQRelay(index, count uint32) (*IRQRelay, error) {
	irq, err := NewIRQSet(index, count)
	if err != nil {
		return nil, err
	}
	return &IRQRelay{irq: irq, index: index, pending: make([]bool, count), masked: make([]bool, count)}, nil
}

// Configure processes SET_IRQS and delivers retained interrupts on vectors
// that have just been assigned a descriptor. The request keeps its own FDs.
func (r *IRQRelay) Configure(message Message) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return ErrClosed
	}
	if r.failure != nil {
		return r.failure
	}
	if len(message.Data) >= 8 {
		flags := binary.LittleEndian.Uint32(message.Data[4:])
		if flags == 0x09 || flags == 0x0a || flags == 0x11 || flags == 0x12 ||
			((flags == 0x21 || flags == 0x22) && len(message.Data) >= 20 && binary.LittleEndian.Uint32(message.Data[16:]) != 0) {
			return r.configureAction(message, flags)
		}
	}
	if err := r.irq.Configure(message); err != nil {
		return err
	}
	for v := range r.pending {
		if r.pending[v] {
			if err := r.signal(uint32(v)); err != nil {
				return err
			}
		}
	}
	return nil
}

// The caller holds mu. Mask, unmask and software trigger requests support
// DATA_NONE and DATA_BOOL; eventfd mask notifications are a separate facility.
func (r *IRQRelay) configureAction(message Message, flags uint32) error {
	b := message.Data
	if len(b) < 20 || len(message.FDs) != 0 {
		return unix.EINVAL
	}
	argsz, index := binary.LittleEndian.Uint32(b), binary.LittleEndian.Uint32(b[8:])
	start, count := binary.LittleEndian.Uint32(b[12:]), binary.LittleEndian.Uint32(b[16:])
	if argsz != uint32(len(b)) || index != r.index || count == 0 || uint64(start)+uint64(count) > uint64(len(r.pending)) {
		return unix.EINVAL
	}
	boolean := flags&2 != 0
	if (!boolean && len(b) != 20) || (boolean && uint64(len(b)) != 20+uint64(count)) {
		return unix.EINVAL
	}
	mask := flags&8 != 0
	for i := uint32(0); i < count; i++ {
		if boolean && b[20+i] == 0 {
			continue
		}
		vector := start + i
		if flags&0x20 != 0 {
			r.pending[vector] = true
			if err := r.signal(vector); err != nil {
				return err
			}
			continue
		}
		r.masked[vector] = mask
		if !mask && r.pending[vector] {
			if err := r.signal(vector); err != nil {
				return err
			}
		}
	}
	return nil
}

// Signal raises or retains a vector. ENXIO means no eventfd is currently
// assigned and is treated as an unavailable vector, not as a failure.
func (r *IRQRelay) Signal(vector uint32) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return ErrClosed
	}
	if r.failure != nil {
		return r.failure
	}
	if vector >= uint32(len(r.pending)) {
		return unix.EINVAL
	}
	r.pending[vector] = true
	return r.signal(vector)
}
func (r *IRQRelay) signal(vector uint32) error {
	if r.masked[vector] {
		return nil
	}
	err := r.irq.Signal(vector)
	if errors.Is(err, unix.ENXIO) {
		return nil
	}
	if err != nil {
		r.failure = err
		return err
	}
	r.pending[vector] = false
	return nil
}

// Notify implements ENA's interrupt sink. Err must be checked after each
// device operation, because the sink interface has no error return.
func (r *IRQRelay) Notify(vector uint16) {
	if err := r.Signal(uint32(vector)); err != nil {
		r.mu.Lock()
		if r.failure == nil {
			r.failure = err
		}
		r.mu.Unlock()
	}
}
func (r *IRQRelay) Err() error { r.mu.Lock(); defer r.mu.Unlock(); return r.failure }

// OverlayPending replaces the part of a BAR read covering the MSI-X pending
// bit array with relay-retained interrupts. Events already handed to the
// client are not represented. Reads do not acknowledge interrupts.
func (r *IRQRelay) OverlayPending(dst []byte, barOffset, pbaOffset uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	pbaBytes := uint64((len(r.pending) + 63) / 64 * 8)
	for i := range dst {
		pos := barOffset + uint64(i)
		if pos < barOffset || pos < pbaOffset || pos-pbaOffset >= pbaBytes {
			continue
		}
		base := (pos - pbaOffset) * 8
		var value byte
		for bit := uint64(0); bit < 8 && base+bit < uint64(len(r.pending)); bit++ {
			if r.pending[base+bit] {
				value |= 1 << bit
			}
		}
		dst[i] = value
	}
}

// ResetPending discards device-generated pending interrupts while retaining
// the client's current eventfd assignments. The device must be quiesced first.
func (r *IRQRelay) ResetPending() {
	r.mu.Lock()
	defer r.mu.Unlock()
	clear(r.pending)
}

// Close releases descriptors and discards pending interrupts.
func (r *IRQRelay) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.closed {
		r.closed = true
		r.irq.Close()
	}
}
