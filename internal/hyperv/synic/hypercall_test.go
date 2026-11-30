// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"pouf/internal/hyperv/vmbus"
)

func TestHypercallGuestInputAndDelivery(t *testing.T) {
	m := &testRAM{data: make([]byte, 128*1024)}
	inj := &testInjector{}
	instance, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	p, err := NewPartition(PartitionConfig{Memory: m, Injector: inj, VPCount: 1, HeartbeatInstance: instance})
	if err != nil {
		t.Fatal(err)
	}
	for _, write := range []struct {
		msr   uint32
		value uint64
	}{
		{MSRMessagePage, 0x1001}, {MSREventPage, 0x2001}, {MSRSINT0 + 2, 0x51}, {MSRControl, 1},
	} {
		if err := p.WriteMSR(1, 0, write.msr, write.value); err != nil {
			t.Fatal(err)
		}
	}
	contact := hypercall(msg(vmbus.InitiateContact, 3<<16, 0, 0x3000, 0, 0x4000, 0, 0x5000, 0))
	if err := m.Write(0x6000, contact); err != nil {
		t.Fatal(err)
	}
	status, err := p.Hypercall(1, 0, CallPostMessage, 0x6000)
	if err != nil || status != vmbus.Success {
		t.Fatalf("contact: %v %v", status, err)
	}
	if err := p.Tick(1, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := read32(t, m, 0x1000+2*slotSize+16); got != vmbus.VersionResponse || len(inj.events) != 1 {
		t.Fatalf("message or interrupt: %d %+v", got, inj.events)
	}
	var signal [8]byte
	binary.LittleEndian.PutUint64(signal[:], 0x1001)
	if err := m.Write(0x7000, signal[:]); err != nil {
		t.Fatal(err)
	}
	fast, fastErr := p.Hypercall(1, 0, CallSignalEvent|CallFast, 0x1001)
	slow, slowErr := p.Hypercall(1, 0, CallSignalEvent, 0x7000)
	if fastErr != nil || slowErr != nil || fast != slow || fast != vmbus.InvalidConnectionID {
		t.Fatalf("signal fast=%v/%v slow=%v/%v", fast, fastErr, slow, slowErr)
	}
}

func TestHypercallRejectsInvalidInputs(t *testing.T) {
	m := &testRAM{data: make([]byte, 64*1024)}
	instance, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	p, err := NewPartition(PartitionConfig{Memory: m, Injector: &testInjector{}, VPCount: 1, HeartbeatInstance: instance})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		control, input uint64
		want           vmbus.Status
	}{
		{0x9999, 0, StatusInvalidHypercallCode},
		{CallPostMessage | CallFast, 0, vmbus.InvalidHypercallInput},
		{CallSignalEvent | 1<<32, 0, vmbus.InvalidHypercallInput},
		{CallSignalEvent | 1<<17, 0, vmbus.InvalidHypercallInput},
		{CallPostMessage, 0x1001, StatusInvalidAlignment},
		{CallPostMessage, 0x1f08, StatusInvalidAlignment},
		{CallPostMessage, ^uint64(0) - 7, StatusInvalidAlignment},
		{CallSignalEvent, 0x1001, StatusInvalidAlignment},
	} {
		got, err := p.Hypercall(1, 0, tc.control, tc.input)
		if err != nil || got != tc.want {
			t.Errorf("control=%#x input=%#x: got %v/%v want %v", tc.control, tc.input, got, err, tc.want)
		}
	}
	if _, err := p.Hypercall(1, 0, CallPostMessage, 0x10000); !errors.Is(err, ErrHypercallMemory) {
		t.Fatalf("unmapped input: %v", err)
	}
	if _, err := p.Hypercall(1, 1, CallSignalEvent|CallFast, 0); !errors.Is(err, ErrConfig) {
		t.Fatalf("invalid VP: %v", err)
	}
	if _, err := p.Reset(); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Hypercall(1, 0, CallSignalEvent|CallFast, 0); !errors.Is(err, vmbus.ErrStaleGeneration) {
		t.Fatalf("stale generation: %v", err)
	}
}

func TestModernExtendedContactFallbackThroughSynIC(t *testing.T) {
	m := &testRAM{data: make([]byte, 128*1024)}
	inj := &testInjector{}
	instance, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	p, err := NewPartition(PartitionConfig{Memory: m, Injector: inj, VPCount: 1, HeartbeatInstance: instance})
	if err != nil {
		t.Fatal(err)
	}
	for _, write := range []struct {
		msr   uint32
		value uint64
	}{{MSRMessagePage, 0x1001}, {MSREventPage, 0x2001}, {MSRSINT0 + 2, 0x51}, {MSRControl, 1}} {
		if err := p.WriteMSR(1, 0, write.msr, write.value); err != nil {
			t.Fatal(err)
		}
	}
	modern := append(msg(vmbus.InitiateContact, 6<<16, 0, 2, 0, 0x4000, 0, 0x5000, 0), make([]byte, 16)...)
	modern[40] = 0x42 // opaque client ID
	input := hypercall(modern)
	binary.LittleEndian.PutUint32(input, 4)
	if err := m.Write(0x6000, input); err != nil {
		t.Fatal(err)
	}
	if status, err := p.Hypercall(1, 0, CallPostMessage, 0x6000); err != nil || status != vmbus.Success {
		t.Fatalf("extended contact: %v %v", status, err)
	}
	if err := p.Tick(1, time.Now()); err != nil {
		t.Fatal(err)
	}
	slot := uint64(0x1000 + 2*slotSize)
	if read32(t, m, slot+16) != vmbus.VersionResponse || read32(t, m, slot+24) != 0 || p.Snapshot().Bus.Connected {
		t.Fatal("missing unsupported version response")
	}
	if err := m.Store32(slot, 0); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 0, MSREOM, 0); err != nil {
		t.Fatal(err)
	}
	legacy := hypercall(msg(vmbus.InitiateContact, 3<<16, 0, 0x3000, 0, 0x4000, 0, 0x5000, 0))
	if err := m.Write(0x6000, legacy); err != nil {
		t.Fatal(err)
	}
	if status, err := p.Hypercall(1, 0, CallPostMessage, 0x6000); err != nil || status != vmbus.Success {
		t.Fatalf("fallback contact: %v %v", status, err)
	}
	if err := p.Tick(1, time.Now().Add(time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if read32(t, m, slot+16) != vmbus.VersionResponse || read32(t, m, slot+24) != 1 || !p.Snapshot().Bus.Connected || len(inj.events) != 2 {
		t.Fatal("fallback response, connection, or interrupt missing")
	}
}
