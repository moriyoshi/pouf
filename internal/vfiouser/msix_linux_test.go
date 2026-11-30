// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package vfiouser

import (
	"encoding/binary"
	"errors"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

func TestMSIXMaskPendingAndRetry(t *testing.T) {
	irq, err := NewIRQSet(2, 66)
	if err != nil {
		t.Fatal(err)
	}
	defer irq.Close()
	m, err := NewMSIX(66, irq.Signal)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetControl(true, false); err != nil {
		t.Fatal(err)
	}
	if err := m.Raise(2); err != nil {
		t.Fatal(err)
	}
	if err := m.Raise(2); err != nil {
		t.Fatal(err)
	}
	var pba [8]byte
	if err := m.ReadPBA(0, pba[:]); err != nil || binary.LittleEndian.Uint64(pba[:]) != 4 {
		t.Fatalf("pending bits %x: %v", pba, err)
	}
	if err := m.WriteTable(2*16+12, []byte{0, 0xff, 0xff, 0xff}); !errors.Is(err, unix.ENXIO) {
		t.Fatalf("unconfigured vector: %v", err)
	}
	var control [4]byte
	if err := m.ReadTable(2*16+12, control[:]); err != nil || control != [4]byte{} {
		t.Fatalf("reserved bits: %x %v", control, err)
	}
	fd := newEvent(t)
	if err := irq.Configure(irqRequest(0x24, 2, 2, 1, fd)); err != nil {
		t.Fatal(err)
	}
	if err := m.Retry(); err != nil {
		t.Fatal(err)
	}
	readEvent(t, fd, 1)
	if err := m.ReadPBA(0, pba[:]); err != nil || binary.LittleEndian.Uint64(pba[:]) != 0 {
		t.Fatalf("delivered still pending: %x %v", pba, err)
	}
	if err := m.SetControl(true, true); err != nil {
		t.Fatal(err)
	}
	if err := m.Raise(2); err != nil {
		t.Fatal(err)
	}
	if err := m.Raise(65); err != nil {
		t.Fatal(err)
	}
	if err := m.ReadPBA(8, pba[:]); err != nil || binary.LittleEndian.Uint64(pba[:]) != 2 {
		t.Fatalf("second PBA word: %x %v", pba, err)
	}
	if err := m.SetControl(true, false); err != nil {
		t.Fatal(err)
	}
	readEvent(t, fd, 1)
	m.Reset()
	if err := m.ReadPBA(8, pba[:]); err != nil || binary.LittleEndian.Uint64(pba[:]) != 0 {
		t.Fatalf("reset PBA: %x %v", pba, err)
	}
	if err := m.ReadTable(2*16+12, control[:]); err != nil || control[0] != 1 {
		t.Fatalf("reset mask: %x %v", control, err)
	}
}

func TestMSIXTableValidationAndConcurrency(t *testing.T) {
	var mu sync.Mutex
	deliveries := 0
	m, err := NewMSIX(2, func(uint32) error { mu.Lock(); deliveries++; mu.Unlock(); return nil })
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		offset uint64
		length int
	}{{1, 4}, {16, 16}, {31, 2}, {32, 1}, {0, 0}, {0, 3}} {
		if err := m.WriteTable(tc.offset, make([]byte, tc.length)); !errors.Is(err, unix.EINVAL) {
			t.Fatalf("invalid write %+v: %v", tc, err)
		}
	}
	if err := m.ReadPBA(4, make([]byte, 8)); !errors.Is(err, unix.EINVAL) {
		t.Fatal(err)
	}
	if err := m.SetControl(true, false); err != nil {
		t.Fatal(err)
	}
	if err := m.WriteTable(12, []byte{0}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				if err := m.Raise(0); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	mu.Lock()
	got := deliveries
	mu.Unlock()
	if got != 400 {
		t.Fatalf("deliveries: %d", got)
	}
}
