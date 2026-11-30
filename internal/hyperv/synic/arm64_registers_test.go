// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"errors"
	"testing"

	"pouf/internal/hyperv/vmbus"
)

type arm64RegValue struct {
	name  uint32
	value uint64
}

func arm64Fixture(t *testing.T) (*Partition, *testRAM) {
	t.Helper()
	m := &testRAM{data: make([]byte, 128*1024)}
	id, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	p, err := NewPartition(PartitionConfig{Memory: m, Injector: &testInjector{}, VPCount: 2, HeartbeatInstance: id})
	if err != nil {
		t.Fatal(err)
	}
	return p, m
}

func arm64SetRequest(values ...arm64RegValue) []byte {
	data := make([]byte, 16+32*len(values))
	binary.LittleEndian.PutUint64(data, ^uint64(0))
	binary.LittleEndian.PutUint32(data[8:], arm64SelfVP)
	for i, reg := range values {
		off := 16 + 32*i
		binary.LittleEndian.PutUint32(data[off:], reg.name)
		binary.LittleEndian.PutUint64(data[off+16:], reg.value)
	}
	return data
}

func arm64GetRequest(names ...uint32) []byte {
	data := make([]byte, 16+4*len(names))
	binary.LittleEndian.PutUint64(data, ^uint64(0))
	binary.LittleEndian.PutUint32(data[8:], arm64SelfVP)
	for i, name := range names {
		binary.LittleEndian.PutUint32(data[16+i*4:], name)
	}
	return data
}

func TestARM64RegisterCallsAndIdentity(t *testing.T) {
	p, m := arm64Fixture(t)
	result, err := p.ARM64Hypercall(1, 0, CallPostMessage, 0x6000, 0)
	if err != nil || result != arm64StatusAccessDenied {
		t.Fatalf("post without identity: %#x %v", result, err)
	}
	get := arm64GetRequest(ARM64RegisterGuestOSID)
	if err := m.Write(0x6000, get); err != nil {
		t.Fatal(err)
	}
	result, err = p.ARM64Hypercall(1, 0, ARM64CallGetVPRegisters|1<<32, 0x6000, 0x7000)
	if err != nil || result != 1<<32 || read32(t, m, 0x7000) != 0 {
		t.Fatalf("early identity read: %#x %v", result, err)
	}
	set := arm64SetRequest(
		arm64RegValue{ARM64RegisterGuestOSID, 0x1234},
		arm64RegValue{ARM64RegisterMessagePage, 0x1001},
		arm64RegValue{ARM64RegisterEventPage, 0x2001},
		arm64RegValue{ARM64RegisterSINT0 + 2, 0x51},
		arm64RegValue{ARM64RegisterControl, 1},
	)
	if err := m.Write(0x6000, set); err != nil {
		t.Fatal(err)
	}
	result, err = p.ARM64Hypercall(1, 0, ARM64CallSetVPRegisters|5<<32, 0x6000, 0)
	if err != nil || result != 5<<32 {
		t.Fatalf("register setup: %#x %v", result, err)
	}
	get = arm64GetRequest(ARM64RegisterGuestOSID, ARM64RegisterVPIndex, ARM64RegisterMessagePage, ARM64RegisterEventPage, ARM64RegisterSINT0+2, ARM64RegisterControl, ARM64RegisterVersion)
	if err := m.Write(0x6000, get); err != nil {
		t.Fatal(err)
	}
	result, err = p.ARM64Hypercall(1, 0, ARM64CallGetVPRegisters|7<<32, 0x6000, 0x7000)
	if err != nil || result != 7<<32 {
		t.Fatalf("register read: %#x %v", result, err)
	}
	for i, want := range []uint64{0x1234, 0, 0x1001, 0x2001, 0x51, 1, 1} {
		var raw [16]byte
		if err := m.Read(0x7000+uint64(i*16), raw[:]); err != nil || binary.LittleEndian.Uint64(raw[:]) != want || binary.LittleEndian.Uint64(raw[8:]) != 0 {
			t.Fatalf("read register %d: %x %v", i, raw, err)
		}
	}
	if _, err := p.Reset(); err != nil {
		t.Fatal(err)
	}
	if result, err := p.ARM64Hypercall(2, 0, CallPostMessage, 0x6000, 0); err != nil || result != arm64StatusAccessDenied {
		t.Fatalf("reset retained identity: %#x %v", result, err)
	}
}

func TestARM64RegisterRepProgressAndValidation(t *testing.T) {
	p, m := arm64Fixture(t)
	set := arm64SetRequest(arm64RegValue{ARM64RegisterGuestOSID, 1}, arm64RegValue{ARM64RegisterMessagePage, 0x1001}, arm64RegValue{ARM64RegisterControl, 2})
	if err := m.Write(0x6000, set); err != nil {
		t.Fatal(err)
	}
	result, err := p.ARM64Hypercall(1, 0, ARM64CallSetVPRegisters|3<<32, 0x6000, 0)
	if err != nil || result != arm64StatusInvalidRegister|2<<32 {
		t.Fatalf("partial result: %#x %v", result, err)
	}
	if got, err := p.ReadMSR(1, 0, MSRMessagePage); err != nil || got != 0x1001 {
		t.Fatalf("completed write lost: %#x %v", got, err)
	}
	binary.LittleEndian.PutUint64(set[16+2*32+16:], 1)
	if err := m.Write(0x6000, set); err != nil {
		t.Fatal(err)
	}
	result, err = p.ARM64Hypercall(1, 0, ARM64CallSetVPRegisters|3<<32|2<<48, 0x6000, 0)
	if err != nil || result != 3<<32 {
		t.Fatalf("rep retry: %#x %v", result, err)
	}
	for _, tc := range []struct{ control, input, output, want uint64 }{
		{ARM64CallSetVPRegisters, 0x6000, 0, uint64(vmbus.InvalidHypercallInput)},
		{ARM64CallSetVPRegisters | 1<<32 | 1<<48, 0x6000, 0, uint64(vmbus.InvalidHypercallInput)},
		{ARM64CallSetVPRegisters | 1<<32 | CallFast, 0x6000, 0, uint64(vmbus.InvalidHypercallInput)},
		{ARM64CallSetVPRegisters | 1<<32, 0x6001, 0, uint64(StatusInvalidAlignment)},
		{ARM64CallGetVPRegisters | 1<<32, 0x6000, 0x7001, uint64(StatusInvalidAlignment)},
		{ARM64CallSetVPRegisters | 1<<32, 0x6ff0, 0, uint64(StatusInvalidAlignment)},
		{ARM64CallSetVPRegisters | 128<<32, 0x6000, 0, uint64(StatusInvalidAlignment)},
	} {
		got, err := p.ARM64Hypercall(1, 0, tc.control, tc.input, tc.output)
		if err != nil || got != tc.want {
			t.Errorf("control %#x input %#x: got %#x %v want %#x", tc.control, tc.input, got, err, tc.want)
		}
	}
	set = arm64SetRequest(arm64RegValue{ARM64RegisterControl, 1})
	binary.LittleEndian.PutUint64(set, 7)
	m.Write(0x6000, set)
	if got, err := p.ARM64Hypercall(1, 0, ARM64CallSetVPRegisters|1<<32, 0x6000, 0); err != nil || got != arm64StatusInvalidPartition {
		t.Fatalf("foreign partition: %#x %v", got, err)
	}
	if _, err := p.Reset(); err != nil {
		t.Fatal(err)
	}
	if _, err := p.ARM64Hypercall(1, 0, ARM64CallSetVPRegisters|1<<32, 0x6000, 0); !errors.Is(err, vmbus.ErrStaleGeneration) {
		t.Fatalf("stale generation: %v", err)
	}
}

func TestARM64RegisterPartialReadAndInvalidWrites(t *testing.T) {
	p, m := arm64Fixture(t)
	identity := arm64SetRequest(arm64RegValue{ARM64RegisterGuestOSID, 7})
	if err := m.Write(0x6000, identity); err != nil {
		t.Fatal(err)
	}
	if got, err := p.ARM64Hypercall(1, 0, ARM64CallSetVPRegisters|1<<32, 0x6000, 0); err != nil || got != 1<<32 {
		t.Fatalf("identify: %#x %v", got, err)
	}
	get := arm64GetRequest(ARM64RegisterGuestOSID, 0xdeadbeef)
	if err := m.Write(0x6000, get); err != nil {
		t.Fatal(err)
	}
	if err := m.Write(0x7000, bytesOf(0xff, 32)); err != nil {
		t.Fatal(err)
	}
	if got, err := p.ARM64Hypercall(1, 0, ARM64CallGetVPRegisters|2<<32, 0x6000, 0x7000); err != nil || got != arm64StatusInvalidRegister|1<<32 {
		t.Fatalf("partial read: %#x %v", got, err)
	}
	var output [32]byte
	if err := m.Read(0x7000, output[:]); err != nil || binary.LittleEndian.Uint64(output[:]) != 7 || binary.LittleEndian.Uint64(output[8:]) != 0 || binary.LittleEndian.Uint64(output[16:]) != ^uint64(0) {
		t.Fatalf("partial output: %x %v", output, err)
	}
	for _, tc := range []struct {
		name string
		edit func([]byte)
	}{
		{"reserved bits", func(p []byte) { p[20] = 1 }},
		{"high value", func(p []byte) { p[40] = 1 }},
		{"read-only", func(p []byte) { binary.LittleEndian.PutUint32(p[16:], ARM64RegisterVersion) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set := arm64SetRequest(arm64RegValue{ARM64RegisterControl, 1})
			tc.edit(set)
			if err := m.Write(0x6000, set); err != nil {
				t.Fatal(err)
			}
			if got, err := p.ARM64Hypercall(1, 0, ARM64CallSetVPRegisters|1<<32, 0x6000, 0); err != nil || got != arm64StatusInvalidRegister {
				t.Fatalf("invalid register accepted: %#x %v", got, err)
			}
			if got, err := p.ReadMSR(1, 0, MSRControl); err != nil || got != 0 {
				t.Fatalf("invalid write changed control: %#x %v", got, err)
			}
		})
	}
}

func bytesOf(v byte, n int) []byte {
	p := make([]byte, n)
	for i := range p {
		p[i] = v
	}
	return p
}

func TestARM64EarlyFeatureDiscovery(t *testing.T) {
	p, m := arm64Fixture(t)
	names := []uint32{ARM64RegisterHypervisorVersion, ARM64RegisterPrivilegesInfo, ARM64RegisterFeaturesInfo, ARM64RegisterLimitsInfo, ARM64RegisterHardwareInfo}
	if err := m.Write(0x6000, arm64GetRequest(names...)); err != nil {
		t.Fatal(err)
	}
	result, err := p.ARM64Hypercall(1, 0, ARM64CallGetVPRegisters|uint64(len(names))<<32, 0x6000, 0x7000)
	if err != nil || result != uint64(len(names))<<32 {
		t.Fatalf("early discovery: %#x %v", result, err)
	}
	want := []uint64{uint64(10<<16)<<32 | 17763, 1<<2 | 1<<6 | 1<<36 | 1<<37 | 1<<49, uint64(0xffffffff) << 32, 2, 0}
	for i, expected := range want {
		var data [16]byte
		if err := m.Read(0x7000+uint64(i)*16, data[:]); err != nil {
			t.Fatal(err)
		}
		if low, high := binary.LittleEndian.Uint64(data[:]), binary.LittleEndian.Uint64(data[8:]); low != expected || high != 0 {
			t.Fatalf("feature %#x: got %016x:%016x, want %016x", names[i], high, low, expected)
		}
	}
	if err := m.Write(0x6000, arm64GetRequest(ARM64RegisterFeaturesInfo, ARM64RegisterVPIndex)); err != nil {
		t.Fatal(err)
	}
	if result, err := p.ARM64Hypercall(1, 0, ARM64CallGetVPRegisters|2<<32, 0x6000, 0x7000); err != nil || result != arm64StatusAccessDenied|1<<32 {
		t.Fatalf("early protected read: %#x %v", result, err)
	}
	if err := m.Write(0x6000, arm64SetRequest(arm64RegValue{ARM64RegisterFeaturesInfo, 0})); err != nil {
		t.Fatal(err)
	}
	if result, err := p.ARM64Hypercall(1, 0, ARM64CallSetVPRegisters|1<<32, 0x6000, 0); err != nil || result != arm64StatusAccessDenied {
		t.Fatalf("early feature write: %#x %v", result, err)
	}
}

func TestARM64ReferenceCounter(t *testing.T) {
	m := &testRAM{data: make([]byte, 128*1024)}
	id, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	ticks := uint64(100)
	p, err := NewPartition(PartitionConfig{Memory: m, Injector: &testInjector{}, VPCount: 2, HeartbeatInstance: id, ReferenceCounter: func() (uint64, error) { return ticks, nil }})
	if err != nil {
		t.Fatal(err)
	}
	get := arm64GetRequest(ARM64RegisterPrivilegesInfo, ARM64RegisterTimeRefCount)
	if err := m.Write(0x6000, get); err != nil {
		t.Fatal(err)
	}
	call := ARM64CallGetVPRegisters | 2<<32
	if result, err := p.ARM64Hypercall(1, 0, call, 0x6000, 0x7000); err != nil || result != 2<<32 {
		t.Fatalf("early clock read: %#x %v", result, err)
	}
	var data [32]byte
	if err := m.Read(0x7000, data[:]); err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint64(data[:])&(1<<1) == 0 || binary.LittleEndian.Uint64(data[16:]) != 100 {
		t.Fatalf("clock privileges or value: %x", data)
	}
	ticks++
	if result, err := p.ARM64Hypercall(1, 1, call, 0x6000, 0x7000); err != nil || result != 2<<32 {
		t.Fatalf("second VP read: %#x %v", result, err)
	}
	if _, err := p.ARM64Hypercall(1, 0, call, 0x6000, 0x7000); err == nil {
		t.Fatal("non-advancing clock accepted")
	}
	if _, err := p.Reset(); err != nil {
		t.Fatal(err)
	}
	ticks++
	if result, err := p.ARM64Hypercall(2, 0, call, 0x6000, 0x7000); err != nil || result != 2<<32 {
		t.Fatalf("read after reset: %#x %v", result, err)
	}
	if err := m.Write(0x6000, arm64SetRequest(arm64RegValue{ARM64RegisterGuestOSID, 1}, arm64RegValue{ARM64RegisterTimeRefCount, 42})); err != nil {
		t.Fatal(err)
	}
	if result, err := p.ARM64Hypercall(2, 0, ARM64CallSetVPRegisters|2<<32, 0x6000, 0); err != nil || result != uint64(vmbus.InvalidParameter)|1<<32 {
		t.Fatalf("clock write: %#x %v", result, err)
	}
	noClock, noClockRAM := arm64Fixture(t)
	if err := noClockRAM.Write(0x6000, arm64GetRequest(ARM64RegisterTimeRefCount)); err != nil {
		t.Fatal(err)
	}
	if result, err := noClock.ARM64Hypercall(1, 0, ARM64CallGetVPRegisters|1<<32, 0x6000, 0x7000); err != nil || result != arm64StatusInvalidRegister {
		t.Fatalf("unavailable clock: %#x %v", result, err)
	}
}
