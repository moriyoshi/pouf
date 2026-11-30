// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"testing"
	"time"

	"pouf/internal/hyperv/vmbus"
)

func TestARM64SyntheticTimerRegisters(t *testing.T) {
	m := &testRAM{data: make([]byte, 128*1024)}
	inj := &testInjector{}
	id, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	ticks := uint64(100)
	p, err := NewPartition(PartitionConfig{Memory: m, Injector: inj, VPCount: 1, HeartbeatInstance: id, ReferenceCounter: func() (uint64, error) { return ticks, nil }, SyntheticTimers: true})
	if err != nil {
		t.Fatal(err)
	}
	set := func(values ...arm64RegValue) uint64 {
		t.Helper()
		if err := m.Write(0x6000, arm64SetRequest(values...)); err != nil {
			t.Fatal(err)
		}
		result, err := p.ARM64Hypercall(1, 0, ARM64CallSetVPRegisters|uint64(len(values))<<32, 0x6000, 0)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	if got := set(arm64RegValue{ARM64RegisterGuestOSID, 1}, arm64RegValue{ARM64RegisterMessagePage, 0x1001}, arm64RegValue{ARM64RegisterSINT0 + 2, 0x51}, arm64RegValue{ARM64RegisterControl, 1}, arm64RegValue{ARM64RegisterStimer0Config, 2<<16 | timerAutoEnable}, arm64RegValue{ARM64RegisterStimer0Config + 1, 103}); got != 6<<32 {
		t.Fatalf("setup: %#x", got)
	}
	if err := m.Write(0x6000, arm64GetRequest(ARM64RegisterStimer0Config, ARM64RegisterStimer0Config+1, ARM64RegisterPrivilegesInfo)); err != nil {
		t.Fatal(err)
	}
	if got, err := p.ARM64Hypercall(1, 0, ARM64CallGetVPRegisters|3<<32, 0x6000, 0x7000); err != nil || got != 3<<32 {
		t.Fatalf("read: %#x %v", got, err)
	}
	var out [48]byte
	if err := m.Read(0x7000, out[:]); err != nil {
		t.Fatal(err)
	}
	if cfg, count, privileges := binary.LittleEndian.Uint64(out[:]), binary.LittleEndian.Uint64(out[16:]), binary.LittleEndian.Uint64(out[32:]); cfg != 2<<16|timerAutoEnable|timerEnable || count != 103 || privileges&(1<<3) != 0 {
		t.Fatalf("config=%#x count=%d privileges=%#x", cfg, count, privileges)
	}
	ticks = 103
	if err := p.Tick(1, time.Unix(0, 1)); err != nil {
		t.Fatal(err)
	}
	slot := uint64(0x1000 + 2*slotSize)
	var payload [24]byte
	if err := m.Read(slot+16, payload[:]); err != nil {
		t.Fatal(err)
	}
	if read32(t, m, slot) != timerExpiredMessage || binary.LittleEndian.Uint64(payload[8:]) != 103 || binary.LittleEndian.Uint64(payload[16:]) != 103 || len(inj.events) != 1 {
		t.Fatalf("message=%x interrupts=%v", payload, inj.events)
	}
	for _, value := range []uint64{timerDirect, 0x51 << 4, timerLazy} {
		if got := set(arm64RegValue{ARM64RegisterStimer0Config, value}); got != arm64StatusInvalidRegister {
			t.Errorf("unsupported config %#x: %#x", value, got)
		}
	}
	// Fast HVC and memory hypercalls must reach the same register state.
	var regs [18]uint64
	regs[0] = ARM64CallSetVPRegisters | CallFast | 1<<32
	regs[1] = ^uint64(0)
	regs[2] = uint64(arm64SelfVP)
	regs[3] = uint64(ARM64RegisterStimer0Config + 6)
	regs[5] = 2<<16 | timerAutoEnable
	result, err := p.ExecuteARM64FastRegisterHVC(1, 0, 1, regs)
	if err != nil || result[0] != 1<<32 {
		t.Fatalf("fast write: %#x %v", result[0], err)
	}
	regs[0] = ARM64CallGetVPRegisters | CallFast | 1<<32
	result, err = p.ExecuteARM64FastRegisterHVC(1, 0, 1, regs)
	if err != nil || result[0] != 1<<32 || result[15] != 2<<16|timerAutoEnable {
		t.Fatalf("fast read: %#v %v", result, err)
	}
}

func TestARM64SyntheticTimerDisabled(t *testing.T) {
	p, m := arm64Fixture(t)
	if err := m.Write(0x6000, arm64SetRequest(arm64RegValue{ARM64RegisterGuestOSID, 1})); err != nil {
		t.Fatal(err)
	}
	if got, err := p.ARM64Hypercall(1, 0, ARM64CallSetVPRegisters|1<<32, 0x6000, 0); err != nil || got != 1<<32 {
		t.Fatalf("identity: %#x %v", got, err)
	}
	if err := m.Write(0x6000, arm64GetRequest(ARM64RegisterStimer0Config)); err != nil {
		t.Fatal(err)
	}
	if got, err := p.ARM64Hypercall(1, 0, ARM64CallGetVPRegisters|1<<32, 0x6000, 0x7000); err != nil || got != arm64StatusInvalidRegister {
		t.Fatalf("disabled read: %#x %v", got, err)
	}
	if err := m.Write(0x6000, arm64SetRequest(arm64RegValue{ARM64RegisterStimer0Config, 1})); err != nil {
		t.Fatal(err)
	}
	if got, err := p.ARM64Hypercall(1, 0, ARM64CallSetVPRegisters|1<<32, 0x6000, 0); err != nil || got != arm64StatusInvalidRegister {
		t.Fatalf("disabled write: %#x %v", got, err)
	}
}
