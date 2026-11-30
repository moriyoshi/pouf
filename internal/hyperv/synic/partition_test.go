// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"errors"
	"testing"
	"time"

	"pouf/internal/hyperv/vmbus"
)

func TestPartitionMSRAndHypercallDelivery(t *testing.T) {
	m := &testRAM{data: make([]byte, 128*1024)}
	inj := &testInjector{}
	instance, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	p, err := NewPartition(PartitionConfig{Memory: m, Injector: inj, VPCount: 1, HeartbeatInstance: instance})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := p.ReadMSR(1, 0, MSRSINT0+2); err != nil || got != sintMask {
		t.Fatalf("SINT reset: %#x %v", got, err)
	}
	if err = p.WriteMSR(1, 0, MSRMessagePage, 0x1000); err != nil {
		t.Fatal(err)
	}
	if got, err := p.ReadMSR(1, 0, MSRMessagePage); err != nil || got != 0x1000 {
		t.Fatalf("disabled page readback %#x %v", got, err)
	}
	for _, x := range []struct {
		reg   uint32
		value uint64
	}{{MSRMessagePage, 0x1001}, {MSREventPage, 0x2001}, {MSRSINT0 + 2, 0x51}, {MSRControl, 1}} {
		if err = p.WriteMSR(1, 0, x.reg, x.value); err != nil {
			t.Fatalf("write %#x: %v", x.reg, err)
		}
		if got, err := p.ReadMSR(1, 0, x.reg); err != nil || got != x.value {
			t.Fatalf("read %#x: %#x %v", x.reg, got, err)
		}
	}
	if got, err := p.ReadMSR(1, 0, MSRVersion); err != nil || got != 1 {
		t.Fatal("version")
	}
	contact := msg(vmbus.InitiateContact, 3<<16, 0, 0x3000, 0, 0x4000, 0, 0x5000, 0)
	if status, err := p.PostMessage(1, hypercall(contact)); status != vmbus.Success || err != nil {
		t.Fatal(status, err)
	}
	if status, err := p.PostMessage(1, hypercall(msg(vmbus.RequestOffers))); status != vmbus.Success || err != nil {
		t.Fatal(status, err)
	}
	if err = p.Tick(1, time.Now()); err != nil {
		t.Fatal(err)
	}
	slot := uint64(0x1000 + 2*slotSize)
	if read32(t, m, slot+16) != vmbus.VersionResponse || read32(t, m, slot+4)&pendingBit == 0 {
		t.Fatal("contact/pending delivery")
	}
	m.Store32(slot, 0)
	if err = p.WriteMSR(1, 0, MSREOM, 0); err != nil {
		t.Fatal(err)
	}
	if read32(t, m, slot+16) != vmbus.OfferChannel {
		t.Fatal("EOM did not deliver offer")
	}
	m.Store32(slot, 0)
	if err = p.EOM(1, 0); err != nil {
		t.Fatal(err)
	}
	if read32(t, m, slot+16) != vmbus.AllOffersDelivered {
		t.Fatal("EOM did not deliver final message")
	}
	if len(inj.events) != 3 || p.Snapshot().PendingMessages != 0 {
		t.Fatal("interrupt or queue state")
	}
	generation, err := p.Reset()
	if err != nil || generation != 2 {
		t.Fatalf("reset: %d %v", generation, err)
	}
	if _, err = p.ReadMSR(1, 0, MSRControl); !errors.Is(err, vmbus.ErrStaleGeneration) {
		t.Fatalf("stale read: %v", err)
	}
	if err = p.WriteMSR(1, 0, MSRControl, 1); !errors.Is(err, vmbus.ErrStaleGeneration) {
		t.Fatalf("stale write: %v", err)
	}
	if got, err := p.ReadMSR(2, 0, MSRMessagePage); err != nil || got != 0 {
		t.Fatalf("page after reset %#x %v", got, err)
	}
	if got, err := p.ReadMSR(2, 0, MSRSINT0+2); err != nil || got != sintMask {
		t.Fatalf("SINT after reset %#x %v", got, err)
	}
}
func TestPartitionRejectsUnsupportedMSRWrites(t *testing.T) {
	m := &testRAM{data: make([]byte, 64*1024)}
	instance, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	p, err := NewPartition(PartitionConfig{Memory: m, Injector: &testInjector{}, VPCount: 1, HeartbeatInstance: instance})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		vp    uint32
		reg   uint32
		value uint64
	}{{0, MSRControl, 2}, {0, MSRVersion, 1}, {0, MSREventPage, 1}, {0, MSRMessagePage, 0x1003}, {0, MSRSINT0 + 2, 1 << 17}, {0, MSRSINT0 + 2, 7}, {1, MSRControl, 1}, {0, 0xdeadbeef, 0}} {
		if err := p.WriteMSR(1, x.vp, x.reg, x.value); !errors.Is(err, ErrConfig) {
			t.Fatalf("accepted %#x=%#x: %v", x.reg, x.value, err)
		}
	}
	if err := p.WriteMSR(1, 0, MSRMessagePage, 0x1001); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 0, MSREventPage, 0x1001); !errors.Is(err, ErrConfig) {
		t.Fatalf("overlap: %v", err)
	}
	if got, _ := p.ReadMSR(1, 0, MSREventPage); got != 0 {
		t.Fatal("invalid write changed register")
	}
}

func TestPartitionSynICInitiallyEnabled(t *testing.T) {
	memory := &testRAM{data: make([]byte, 128*1024)}
	injector := &testInjector{}
	id, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	p, err := NewPartition(PartitionConfig{Memory: memory, Injector: injector, VPCount: 1, HeartbeatInstance: id, SynICInitiallyEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := p.ReadMSR(1, 0, MSRControl); err != nil || got != 1 {
		t.Fatalf("initial control: %#x %v", got, err)
	}
	if err := p.ConfigurePages(1, 0, 0x1000, 0x2000); err != nil {
		t.Fatal(err)
	}
	if err := p.ConfigureSINT(1, 0, 2, 0x51, false); err != nil {
		t.Fatal(err)
	}
	request := hypercall(msg(vmbus.InitiateContact, 3<<16, 0, 0x3000, 0, 0x4000, 0, 0x5000, 0))
	if status, err := p.PostMessage(1, request); err != nil || status != vmbus.Success {
		t.Fatalf("contact: %d %v", status, err)
	}
	if err := p.Tick(1, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := read32(t, memory, 0x1000+2*slotSize+16); got != vmbus.VersionResponse {
		t.Fatalf("missing response: %#x", got)
	}
	if _, err := p.Reset(); err != nil {
		t.Fatal(err)
	}
	if got, err := p.ReadMSR(2, 0, MSRControl); err != nil || got != 1 {
		t.Fatalf("reset control: %#x %v", got, err)
	}
}
