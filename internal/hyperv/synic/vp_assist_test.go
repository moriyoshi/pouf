// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"errors"
	"testing"

	"pouf/internal/hyperv/vmbus"
)

type assistFixture struct {
	pages  map[uint32]uint64
	calls  int
	failVP int
}

func (a *assistFixture) ValidateVPAssistGPA(gpa uint64) error {
	if gpa >= 1<<32 {
		return ErrConfig
	}
	return nil
}
func (a *assistFixture) SetVPAssistOverlay(vp uint32, oldEnabled bool, oldGPA uint64, newEnabled bool, newGPA uint64) error {
	page, exists := a.pages[vp]
	if oldEnabled != exists || (exists && oldGPA != page) {
		return errors.New("old overlay does not match")
	}
	if int(vp) == a.failVP {
		return errors.New("overlay failure")
	}
	a.calls++
	if newEnabled {
		a.pages[vp] = newGPA
	} else {
		delete(a.pages, vp)
	}
	return nil
}

func TestVPAssistRegisterMappingAndIsolation(t *testing.T) {
	a := &assistFixture{pages: map[uint32]uint64{}, failVP: -1}
	h := &overlayFixture{}
	instance, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	p, err := NewPartition(PartitionConfig{Memory: &testRAM{data: make([]byte, 0x10000)}, Injector: &testInjector{}, VPCount: 2, HeartbeatInstance: instance, HypercallOverlay: h, VPAssistOverlay: a})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 0, MSRVPAssistPage, 0x8003); err != nil {
		t.Fatal(err)
	}
	if got, _ := p.ReadMSR(1, 0, MSRVPAssistPage); got != 0x8001 || a.pages[0] != 0x8000 {
		t.Fatalf("mapping/readback: %#x %+v", got, a)
	}
	if got, _ := p.ReadMSR(1, 1, MSRVPAssistPage); got != 0 {
		t.Fatalf("VP register leaked: %#x", got)
	}
	if err := p.WriteMSR(1, 0, MSRVPAssistPage, 0x8001); err != nil || a.calls != 1 {
		t.Fatalf("unchanged mapping: %v calls %d", err, a.calls)
	}
	if err := p.WriteMSR(1, 1, MSRVPAssistPage, 0x8001); !errors.Is(err, ErrConfig) {
		t.Fatalf("VP collision: %v", err)
	}
	if err := p.WriteMSR(1, 0, MSRMessagePage, 0x8001); !errors.Is(err, ErrConfig) {
		t.Fatalf("SynIC collision: %v", err)
	}
	if err := p.ConfigurePages(1, 0, 0x8000, 0); !errors.Is(err, ErrConfig) {
		t.Fatalf("page configuration collision: %v", err)
	}
	if err := p.WriteMSR(1, 0, MSRGuestOSID, 1); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 0, MSRHypercall, 0x8001); !errors.Is(err, ErrConfig) {
		t.Fatalf("hypercall collision: %v", err)
	}
	if err := p.WriteMSR(1, 0, MSRMessagePage, 0x9001); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 0, MSRVPAssistPage, 0x9001); !errors.Is(err, ErrConfig) {
		t.Fatalf("assist collision with SynIC: %v", err)
	}
	if err := p.WriteMSR(1, 0, MSRVPAssistPage, 1<<32); !errors.Is(err, ErrConfig) {
		t.Fatalf("out of range GPA: %v", err)
	}
	a.failVP = 0
	if err := p.WriteMSR(1, 0, MSRVPAssistPage, 0xa001); err == nil {
		t.Fatal("expected relocation failure")
	}
	if got, _ := p.ReadMSR(1, 0, MSRVPAssistPage); got != 0x8001 || a.pages[0] != 0x8000 {
		t.Fatal("failed relocation changed state")
	}
	a.failVP = -1
	if err := p.WriteMSR(1, 0, MSRVPAssistPage, 1); err != nil || a.pages[0] != 0 {
		t.Fatalf("page zero mapping: %v %+v", err, a)
	}
	if err := p.WriteMSR(1, 0, MSRHypercall, 1); !errors.Is(err, ErrConfig) {
		t.Fatalf("page zero collision: %v", err)
	}
	if err := p.WriteMSR(1, 0, MSRVPAssistPage, 0); err != nil || len(a.pages) != 0 {
		t.Fatalf("disable: %v %+v", err, a)
	}
}

func TestVPAssistResetRetry(t *testing.T) {
	a := &assistFixture{pages: map[uint32]uint64{}, failVP: -1}
	instance, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	p, err := NewPartition(PartitionConfig{Memory: &testRAM{data: make([]byte, 0x10000)}, Injector: &testInjector{}, VPCount: 2, HeartbeatInstance: instance, VPAssistOverlay: a})
	if err != nil {
		t.Fatal(err)
	}
	for vp, value := range []uint64{0x8001, 0xa001} {
		if err := p.WriteMSR(1, uint32(vp), MSRVPAssistPage, value); err != nil {
			t.Fatal(err)
		}
	}
	a.failVP = 1
	if gen, err := p.Reset(); err == nil || gen != 1 {
		t.Fatalf("failed removal: %d %v", gen, err)
	}
	if _, ok := a.pages[0]; ok || a.pages[1] != 0xa000 {
		t.Fatal("partially removed overlays not tracked")
	}
	if _, err := p.ReadMSR(1, 1, MSRVPAssistPage); !errors.Is(err, ErrResetPending) {
		t.Fatalf("partition resumed after partial reset: %v", err)
	}
	a.failVP = -1
	if gen, err := p.Reset(); err != nil || gen != 2 || len(a.pages) != 0 {
		t.Fatalf("retry: %d %v %+v", gen, err, a)
	}
	if got, err := p.ReadMSR(2, 1, MSRVPAssistPage); err != nil || got != 0 {
		t.Fatalf("reset register: %#x %v", got, err)
	}
	if _, err := p.ReadMSR(1, 0, MSRVPAssistPage); !errors.Is(err, vmbus.ErrStaleGeneration) {
		t.Fatalf("stale read: %v", err)
	}
}
