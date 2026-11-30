// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"errors"
	"testing"

	"pouf/internal/hyperv/vmbus"
)

type overlayFixture struct {
	enabled bool
	page    uint64
	fail    bool
}

func (o *overlayFixture) ValidateHypercallGPA(gpa uint64) error {
	if gpa >= 1<<32 {
		return ErrConfig
	}
	return nil
}
func (o *overlayFixture) SetHypercallOverlay(oldEnabled bool, oldGPA uint64, newEnabled bool, newGPA uint64) error {
	if o.enabled != oldEnabled || (oldEnabled && o.page != oldGPA) {
		return errors.New("overlay state mismatch")
	}
	if o.fail {
		return errors.New("overlay failure")
	}
	o.enabled, o.page = newEnabled, newGPA
	return nil
}

func TestX64HypercallOverlayAndExecution(t *testing.T) {
	m := &testRAM{data: make([]byte, 128*1024)}
	o := &overlayFixture{}
	instance, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	p, err := NewPartition(PartitionConfig{Memory: m, Injector: &testInjector{}, VPCount: 2, HeartbeatInstance: instance, HypercallOverlay: o})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 0, MSRHypercall, 0x8001); err != nil {
		t.Fatal(err)
	}
	if v, _ := p.ReadMSR(1, 1, MSRHypercall); v != 0x8000 || o.enabled {
		t.Fatalf("enabled without OS ID: %#x %+v", v, o)
	}
	if err := p.WriteMSR(1, 0, MSRGuestOSID, 0x123); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 0, MSRHypercall, 0x8001); err != nil {
		t.Fatal(err)
	}
	if v, _ := p.ReadMSR(1, 1, MSRHypercall); v != 0x8001 || !o.enabled || o.page != 0x8000 {
		t.Fatalf("shared overlay: %#x %+v", v, o)
	}
	if v, _ := p.ReadMSR(1, 1, MSRVPIndex); v != 1 {
		t.Fatalf("VP index %d", v)
	}
	if err := p.WriteMSR(1, 0, MSRMessagePage, 0x8001); !errors.Is(err, ErrConfig) {
		t.Fatalf("SynIC overlap: %v", err)
	}
	if err := p.ConfigurePages(1, 0, 0x8000, 0); !errors.Is(err, ErrConfig) {
		t.Fatalf("convenience overlap: %v", err)
	}
	if err := p.WriteMSR(1, 0, MSREventPage, 0x9001); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 0, MSRHypercall, 0x9001); !errors.Is(err, ErrConfig) {
		t.Fatalf("overlay overlap: %v", err)
	}
	if err := p.WriteMSR(1, 0, MSRHypercall, 1<<32); !errors.Is(err, ErrConfig) {
		t.Fatalf("out of range GPA: %v", err)
	}
	for _, mode := range []struct {
		protected bool
		cpl       uint8
	}{{false, 0}, {true, 3}} {
		if _, err := p.ExecuteX64Hypercall(1, 0, mode.protected, mode.cpl, CallSignalEvent|CallFast, 0); !errors.Is(err, ErrHypercallInstruction) {
			t.Fatalf("illegal mode: %v", err)
		}
	}
	status, err := p.ExecuteX64Hypercall(1, 0, true, 0, CallSignalEvent|CallFast, 0x1001)
	if err != nil || status != vmbus.InvalidConnectionID {
		t.Fatalf("execute: %v %v", status, err)
	}
	for _, write := range []struct {
		msr   uint32
		value uint64
	}{{MSRMessagePage, 0x1001}, {MSRSINT0 + 2, 0x51}, {MSRControl, 1}} {
		if err := p.WriteMSR(1, 0, write.msr, write.value); err != nil {
			t.Fatal(err)
		}
	}
	contact := hypercall(msg(vmbus.InitiateContact, 3<<16, 0, 0x3000, 0, 0x4000, 0, 0x5000, 0))
	if err := m.Write(0x6000, contact); err != nil {
		t.Fatal(err)
	}
	if status, err := p.ExecuteX64Hypercall(1, 0, true, 0, CallPostMessage, 0x6000); status != vmbus.Success || err != nil {
		t.Fatalf("contact hypercall: %v %v", status, err)
	}
	if err := p.WriteMSR(1, 0, MSREOM, 0); err != nil {
		t.Fatal(err)
	}
	if got := read32(t, m, 0x1000+2*slotSize+16); got != vmbus.VersionResponse {
		t.Fatalf("contact response: %d", got)
	}
	o.fail = true
	if err := p.WriteMSR(1, 0, MSRGuestOSID, 0); err == nil {
		t.Fatal("expected remove failure")
	}
	if v, _ := p.ReadMSR(1, 0, MSRGuestOSID); v != 0x123 || !o.enabled {
		t.Fatal("failed removal changed state")
	}
	if gen, err := p.Reset(); err == nil || gen != 1 {
		t.Fatal("reset must not lose failed overlay")
	}
	o.fail = false
	if err := p.WriteMSR(1, 0, MSRGuestOSID, 0); !errors.Is(err, ErrResetPending) {
		t.Fatalf("reset-pending write: %v", err)
	}
	if gen, err := p.Reset(); err != nil || gen != 2 || o.enabled {
		t.Fatalf("reset: %d %v", gen, err)
	}
	if err := p.WriteMSR(2, 0, MSRGuestOSID, 1); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(2, 0, MSRHypercall, 0x8001); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(2, 0, MSRGuestOSID, 0); err != nil || o.enabled {
		t.Fatalf("disable on OS ID clear: %v", err)
	}
	if _, err := p.ExecuteX64Hypercall(2, 0, true, 0, CallSignalEvent|CallFast, 0); !errors.Is(err, ErrHypercallInstruction) {
		t.Fatal("disabled call")
	}
}

func TestX64PartitionRegistersWrittenFromSecondaryVP(t *testing.T) {
	o := &overlayFixture{}
	instance, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	p, err := NewPartition(PartitionConfig{Memory: &testRAM{data: make([]byte, 128*1024)}, Injector: &testInjector{}, VPCount: 2, HeartbeatInstance: instance, HypercallOverlay: o})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 1, MSRGuestOSID, 0x123); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 1, MSRHypercall, 0x8001); err != nil {
		t.Fatal(err)
	}
	for _, vp := range []uint32{0, 1} {
		if id, err := p.ReadMSR(1, vp, MSRGuestOSID); err != nil || id != 0x123 {
			t.Fatalf("VP %d OS ID: %#x, %v", vp, id, err)
		}
		if page, err := p.ReadMSR(1, vp, MSRHypercall); err != nil || page != 0x8001 {
			t.Fatalf("VP %d hypercall page: %#x, %v", vp, page, err)
		}
	}
	if !o.enabled || o.page != 0x8000 {
		t.Fatalf("secondary VP did not enable the shared overlay: %+v", o)
	}
	o.fail = true
	if err := p.WriteMSR(1, 1, MSRGuestOSID, 0); err == nil {
		t.Fatal("failed overlay removal succeeded")
	}
	if id, err := p.ReadMSR(1, 0, MSRGuestOSID); err != nil || id != 0x123 || !o.enabled {
		t.Fatalf("failed secondary write changed shared state: %#x, %v", id, err)
	}
	o.fail = false
	if err := p.WriteMSR(1, 1, MSRGuestOSID, 0); err != nil {
		t.Fatal(err)
	}
	if page, err := p.ReadMSR(1, 0, MSRHypercall); err != nil || page&1 != 0 || o.enabled {
		t.Fatalf("secondary VP did not disable shared overlay: %#x, %v", page, err)
	}
}

func TestX64HypercallLockAndReset(t *testing.T) {
	o := &overlayFixture{}
	instance, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	p, err := NewPartition(PartitionConfig{Memory: &testRAM{data: make([]byte, 0x10000)}, Injector: &testInjector{}, VPCount: 1, HeartbeatInstance: instance, HypercallOverlay: o})
	if err != nil {
		t.Fatal(err)
	}
	if err = p.WriteMSR(1, 0, MSRGuestOSID, 1); err != nil {
		t.Fatal(err)
	}
	if err = p.WriteMSR(1, 0, MSRHypercall, 0x8003); err != nil {
		t.Fatal(err)
	}
	if err = p.WriteMSR(1, 0, MSRHypercall, 0x9001); !errors.Is(err, ErrConfig) {
		t.Fatalf("locked write: %v", err)
	}
	if gen, err := p.Reset(); err != nil || gen != 2 || o.enabled {
		t.Fatalf("reset: %d %v %+v", gen, err, o)
	}
	if got, err := p.ReadMSR(2, 0, MSRHypercall); err != nil || got != 0 {
		t.Fatalf("reset MSR: %#x %v", got, err)
	}
	if _, err = p.ExecuteX64Hypercall(1, 0, true, 0, 0, 0); !errors.Is(err, vmbus.ErrStaleGeneration) {
		t.Fatalf("stale call: %v", err)
	}
}

func TestX64ReferenceCounter(t *testing.T) {
	m := &testRAM{data: make([]byte, 128*1024)}
	id, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	ticks := uint64(42)
	p, err := NewPartition(PartitionConfig{Memory: m, Injector: &testInjector{}, VPCount: 2, HeartbeatInstance: id, HypercallOverlay: &overlayFixture{}, ReferenceCounter: func() (uint64, error) { return ticks, nil }})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := p.ReadMSR(1, 0, MSRTimeRefCount); err != nil || got != 42 {
		t.Fatalf("VP0 counter: %d %v", got, err)
	}
	ticks++
	if got, err := p.ReadMSR(1, 1, MSRTimeRefCount); err != nil || got != 43 {
		t.Fatalf("VP1 counter: %d %v", got, err)
	}
	if _, err := p.ReadMSR(1, 0, MSRTimeRefCount); err == nil {
		t.Fatal("non-advancing clock accepted")
	}
	if err := p.WriteMSR(1, 0, MSRTimeRefCount, 5); !errors.Is(err, ErrConfig) {
		t.Fatalf("writable counter: %v", err)
	}
	if _, err := p.Reset(); err != nil {
		t.Fatal(err)
	}
	ticks++
	if got, err := p.ReadMSR(2, 0, MSRTimeRefCount); err != nil || got != 44 {
		t.Fatalf("counter after reset: %d %v", got, err)
	}
	unconfigured, err := NewPartition(PartitionConfig{Memory: m, Injector: &testInjector{}, VPCount: 1, HeartbeatInstance: id, HypercallOverlay: &overlayFixture{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := unconfigured.ReadMSR(1, 0, MSRTimeRefCount); !errors.Is(err, ErrConfig) {
		t.Fatalf("unconfigured counter: %v", err)
	}
}

func TestX86HypercallRegisterConventions(t *testing.T) {
	m := &testRAM{data: make([]byte, 128*1024)}
	id, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	p, err := NewPartition(PartitionConfig{Memory: m, Injector: &testInjector{}, VPCount: 1, HeartbeatInstance: id, HypercallOverlay: &overlayFixture{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []struct {
		reg   uint32
		value uint64
	}{{MSRGuestOSID, 1}, {MSRHypercall, 0x8001}} {
		if err := p.WriteMSR(1, 0, w.reg, w.value); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name     string
		long     bool
		in, want X86HypercallRegisters
	}{
		{"x86", false, X86HypercallRegisters{0x1005d, 0, 0x1001, 0}, X86HypercallRegisters{uint64(vmbus.InvalidConnectionID), 0, 0x1001, 0}},
		{"x64", true, X86HypercallRegisters{0xaaaa, 0xbbbb, 0x1005d, 0x1001}, X86HypercallRegisters{uint64(vmbus.InvalidConnectionID), 0xbbbb, 0x1005d, 0x1001}},
		{"x86 upper control", false, X86HypercallRegisters{0x5c, 0, 0x6000, 1}, X86HypercallRegisters{uint64(vmbus.InvalidHypercallInput), 0, 0x6000, 0}},
		{"x86 upper input", false, X86HypercallRegisters{0x1005d, 0x10000, 0, 0}, X86HypercallRegisters{uint64(vmbus.InvalidHypercallInput), 0x10000, 0, 0}},
		{"x64 upper control", true, X86HypercallRegisters{0, 0, 1<<32 | 0x5c, 0x6000}, X86HypercallRegisters{uint64(vmbus.InvalidHypercallInput), 0, 1<<32 | 0x5c, 0x6000}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.in
			if err := p.ExecuteX86HypercallRegisters(1, 0, true, 0, tc.long, &got); err != nil || got != tc.want {
				t.Fatalf("registers=%#v want=%#v err=%v", got, tc.want, err)
			}
			got = tc.in
			if err := p.ExecuteX86HypercallRegisters(1, 0, true, 3, tc.long, &got); !errors.Is(err, ErrHypercallInstruction) || got != tc.in {
				t.Fatalf("rejected registers=%#v err=%v", got, err)
			}
		})
	}
}
