// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package vfiouser

// MSI-X mask and pending behavior follows the device documentation at:
// https://docs.amd.com/r/3.3-English/pg346-cpm-pcie/MSI-X-Interrupt-Interface
import (
	"encoding/binary"
	"sync"

	"golang.org/x/sys/unix"
)

// MSIX tracks the guest-visible vector table, function mask, and pending bits.
// Delivery is delegated to signal, normally an IRQSet's Signal method. The
// owner must mirror the PCI capability enable/function-mask bits and route the
// table and pending-bit-array BAR accesses to this object. QEMU may virtualize
// portions of the MSI-X table; the owner must establish which side owns each
// state before exposing it to a guest. signal must not call back into MSIX.
type MSIX struct {
	mu                      sync.Mutex
	table                   [][16]byte
	pending                 []bool
	enabled, functionMasked bool
	signal                  func(uint32) error
}

func NewMSIX(vectors uint32, signal func(uint32) error) (*MSIX, error) {
	if vectors == 0 || vectors > 2048 || signal == nil {
		return nil, unix.EINVAL
	}
	m := &MSIX{table: make([][16]byte, vectors), pending: make([]bool, vectors), signal: signal}
	for i := range m.table {
		m.table[i][12] = 1
	}
	return m, nil
}

// SetControl changes MSI-X enable and function mask, then attempts any newly
// deliverable pending interrupts. A failed delivery remains pending.
func (m *MSIX) SetControl(enabled, masked bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.enabled, m.functionMasked = enabled, masked
	return m.flush()
}

// Raise records an interrupt until it can be delivered. Multiple raises while
// masked or delivery is unavailable coalesce into one pending bit.
func (m *MSIX) Raise(vector uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if vector >= uint32(len(m.table)) {
		return unix.EINVAL
	}
	m.pending[vector] = true
	return m.flushOne(vector)
}

// Retry attempts pending interrupts after the owner configures new eventfds.
func (m *MSIX) Retry() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.flush()
}

func (m *MSIX) flush() error {
	var first error
	for i := range m.table {
		if err := m.flushOne(uint32(i)); err != nil && first == nil {
			first = err
		}
	}
	return first
}
func (m *MSIX) flushOne(vector uint32) error {
	if !m.pending[vector] || !m.enabled || m.functionMasked || m.table[vector][12]&1 != 0 {
		return nil
	}
	if err := m.signal(vector); err != nil {
		return err
	}
	m.pending[vector] = false
	return nil
}

// ReadTable and WriteTable access a single entry using aligned 1, 2, 4 or
// 8-byte operations. Reserved vector-control bits read as zero and ignore
// writes. Clearing a vector mask may deliver its pending interrupt.
func (m *MSIX) ReadTable(offset uint64, dst []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	vector, start, err := m.tableAccess(offset, len(dst))
	if err != nil {
		return err
	}
	copy(dst, m.table[vector][start:start+len(dst)])
	return nil
}
func (m *MSIX) WriteTable(offset uint64, src []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	vector, start, err := m.tableAccess(offset, len(src))
	if err != nil {
		return err
	}
	for i, value := range src {
		p := start + i
		if p < 12 {
			m.table[vector][p] = value
		} else if p == 12 {
			m.table[vector][12] = value & 1
		}
	}
	return m.flushOne(vector)
}
func (m *MSIX) tableAccess(offset uint64, size int) (uint32, int, error) {
	if (size != 1 && size != 2 && size != 4 && size != 8) || offset%uint64(size) != 0 || offset >= uint64(len(m.table))*16 || uint64(size) > uint64(len(m.table))*16-offset || offset%16+uint64(size) > 16 {
		return 0, 0, unix.EINVAL
	}
	return uint32(offset / 16), int(offset % 16), nil
}

// ReadPBA returns aligned portions of the read-only pending-bit array. Its
// size is rounded up to a multiple of 64 vectors as required by MSI-X.
func (m *MSIX) ReadPBA(offset uint64, dst []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	size := uint64((len(m.pending) + 63) / 64 * 8)
	if (len(dst) != 4 && len(dst) != 8) || offset%uint64(len(dst)) != 0 || offset >= size || uint64(len(dst)) > size-offset {
		return unix.EINVAL
	}
	word := offset / 8
	var bits uint64
	for i := uint64(0); i < 64 && word*64+i < uint64(len(m.pending)); i++ {
		if m.pending[word*64+i] {
			bits |= 1 << i
		}
	}
	var data [8]byte
	binary.LittleEndian.PutUint64(data[:], bits)
	copy(dst, data[offset%8:offset%8+uint64(len(dst))])
	return nil
}

// Reset restores disabled, masked vectors and discards pending interrupts.
// The owner must quiesce the device before reset and reset the PCI capability.
func (m *MSIX) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.enabled, m.functionMasked = false, false
	for i := range m.table {
		m.table[i] = [16]byte{}
		m.table[i][12] = 1
		m.pending[i] = false
	}
}
