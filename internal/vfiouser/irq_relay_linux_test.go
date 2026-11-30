// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package vfiouser

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

func TestIRQRelayExplicitMaskActions(t *testing.T) {
	r, err := NewIRQRelay(2, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	a, b := newEvent(t), newEvent(t)
	if err := r.Configure(irqRequest(0x24, 2, 0, 2, a, b)); err != nil {
		t.Fatal(err)
	}
	selective := irqRequest(0x0a, 2, 0, 2)
	selective.Data = append(selective.Data, 1, 0)
	binary.LittleEndian.PutUint32(selective.Data, uint32(len(selective.Data)))
	if err := r.Configure(selective); err != nil {
		t.Fatal(err)
	}
	trigger := irqRequest(0x22, 2, 0, 2)
	trigger.Data = append(trigger.Data, 1, 0)
	binary.LittleEndian.PutUint32(trigger.Data, uint32(len(trigger.Data)))
	if err := r.Configure(trigger); err != nil {
		t.Fatal(err)
	}
	for _, v := range []uint32{0, 0, 1} {
		if err := r.Signal(v); err != nil {
			t.Fatal(err)
		}
	}
	readEvent(t, b, 1)
	var event [8]byte
	if _, err := unix.Read(a, event[:]); !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("masked event delivered: %v", err)
	}
	var pba [8]byte
	r.OverlayPending(pba[:], 0x800, 0x800)
	if pba[0] != 1 {
		t.Fatalf("pending bits: %x", pba)
	}
	if err := r.Configure(irqRequest(0x11, 2, 0, 1)); err != nil {
		t.Fatal(err)
	}
	readEvent(t, a, 1)
	r.OverlayPending(pba[:], 0x800, 0x800)
	if pba[0] != 0 {
		t.Fatalf("pending bits after unmask: %x", pba)
	}
	for _, bad := range []Message{irqRequest(0x09, 3, 0, 1), irqRequest(0x09, 2, 2, 1), irqRequest(0x09, 2, 0, 0), irqRequest(0x0a, 2, 0, 1), irqRequest(0x09, 2, 0, 1, a)} {
		if err := r.Configure(bad); !errors.Is(err, unix.EINVAL) {
			t.Fatalf("bad mask request accepted: %v", err)
		}
	}
	if err := r.Signal(0); err != nil {
		t.Fatal(err)
	}
	readEvent(t, a, 1)
	if err := r.Configure(irqRequest(0x09, 2, 0, 2)); err != nil {
		t.Fatal(err)
	}
	for _, v := range []uint32{0, 1} {
		if err := r.Signal(v); err != nil {
			t.Fatal(err)
		}
	}
	unmask := irqRequest(0x12, 2, 0, 2)
	unmask.Data = append(unmask.Data, 0, 1)
	binary.LittleEndian.PutUint32(unmask.Data, uint32(len(unmask.Data)))
	if err := r.Configure(unmask); err != nil {
		t.Fatal(err)
	}
	readEvent(t, b, 1)
	if _, err := unix.Read(a, event[:]); !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("unselected vector unmasked: %v", err)
	}
	if err := r.Configure(irqRequest(0x11, 2, 0, 1)); err != nil {
		t.Fatal(err)
	}
	readEvent(t, a, 1)
}

func TestIRQRelayPendingBARReads(t *testing.T) {
	r, err := NewIRQRelay(2, 66)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, v := range []uint32{0, 7, 8, 65} {
		if err := r.Signal(v); err != nil {
			t.Fatal(err)
		}
	}
	buf := bytes.Repeat([]byte{0xcc}, 20)
	r.OverlayPending(buf, 0x7fe, 0x800)
	want := []byte{0xcc, 0xcc, 0x81, 0x01, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0xcc, 0xcc}
	if !bytes.Equal(buf, want) {
		t.Fatalf("pending BAR read: %x", buf)
	}
	fd := newEvent(t)
	if err := r.Configure(irqRequest(0x24, 2, 8, 1, fd)); err != nil {
		t.Fatal(err)
	}
	readEvent(t, fd, 1)
	buf = []byte{0xff, 0xff}
	r.OverlayPending(buf, 0x800, 0x800)
	if !bytes.Equal(buf, []byte{0x81, 0}) {
		t.Fatalf("assigned vector remains pending: %x", buf)
	}
	r.ResetPending()
	r.OverlayPending(buf, 0x800, 0x800)
	if !bytes.Equal(buf, []byte{0, 0}) {
		t.Fatalf("reset pending bits: %x", buf)
	}
}

func TestIRQRelayRetainsAndCoalescesUntilAssignment(t *testing.T) {
	r, err := NewIRQRelay(2, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := r.Signal(0); err != nil {
		t.Fatal(err)
	}
	if err := r.Signal(0); err != nil {
		t.Fatal(err)
	}
	fd := newEvent(t)
	if err := r.Configure(irqRequest(0x24, 2, 0, 1, fd)); err != nil {
		t.Fatal(err)
	}
	readEvent(t, fd, 1)
	if err := r.Configure(irqRequest(0x24, 2, 0, 1)); err != nil {
		t.Fatal(err)
	}
	r.Notify(0)
	if err := r.Err(); err != nil {
		t.Fatal(err)
	}
	if err := r.Configure(irqRequest(0x24, 2, 0, 1, fd)); err != nil {
		t.Fatal(err)
	}
	readEvent(t, fd, 1)
	r.Notify(3)
	if !errors.Is(r.Err(), unix.EINVAL) {
		t.Fatalf("invalid notification not surfaced: %v", r.Err())
	}
	if err := r.Signal(0); !errors.Is(err, unix.EINVAL) {
		t.Fatalf("latched error: %v", err)
	}
}

func TestIRQRelayConcurrentClose(t *testing.T) {
	r, err := NewIRQRelay(2, 1)
	if err != nil {
		t.Fatal(err)
	}
	fd := newEvent(t)
	if err := r.Configure(irqRequest(0x24, 2, 0, 1, fd)); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				if err := r.Signal(0); err != nil && !errors.Is(err, ErrClosed) {
					t.Error(err)
					return
				}
			}
		}()
	}
	r.Close()
	wg.Wait()
}

func TestIRQRelayResetDiscardsPending(t *testing.T) {
	r, err := NewIRQRelay(2, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := r.Signal(0); err != nil {
		t.Fatal(err)
	}
	r.ResetPending()
	fd := newEvent(t)
	if err := r.Configure(irqRequest(0x24, 2, 0, 1, fd)); err != nil {
		t.Fatal(err)
	}
	var data [8]byte
	if _, err := unix.Read(fd, data[:]); !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("reset replayed pending interrupt: %v", err)
	}
}
