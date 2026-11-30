// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"pouf/internal/hyperv/vmbus"
)

type countingTimerInjector struct {
	backend Injector
	calls   int
}

func (i *countingTimerInjector) Inject(vp uint32, vector uint8) (bool, error) {
	accepted, err := i.backend.Inject(vp, vector)
	if accepted && err == nil {
		i.calls++
	}
	return accepted, err
}

// This uses a real WFI-blocked KVM vCPU and a GIC pending latch. Timer
// programming is host-side, so it does not claim ARM guest timer MSR support.
func TestKVMARM64SyntheticTimerPumpIdle(t *testing.T) {
	if os.Getenv("POUF_TEST_KVM_ARM64") != "1" {
		t.Skip("set POUF_TEST_KVM_ARM64=1 on a Linux/ARM64 KVM host")
	}
	if os.Getenv("POUF_TEST_KVM_TIMER_PUMP_CHILD") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKVMARM64SyntheticTimerPumpIdle$", "-test.v")
		cmd.Env = append(os.Environ(), "POUF_TEST_KVM_TIMER_PUMP_CHILD=1")
		out, err := cmd.CombinedOutput()
		if err != nil || ctx.Err() != nil {
			t.Fatalf("KVM timer pump child: %v %v\n%s", err, ctx.Err(), out)
		}
		t.Logf("%s", out)
		return
	}
	ram := testMappedRAM(t, 128<<10)
	var runningKicks atomic.Uint64
	m, err := NewKVMARM64Machine(context.Background(), KVMARM64MachineConfig{RAM: []KVMRAMRegion{{GPA: 0, Data: ram}}, VPs: 1, Distributor: 0x8000000, Redistributor: 0x80a0000, SynICVector: 0x51, SynICPPI: 18, Interrupt: func(tid int) error { runningKicks.Add(1); return syscall.Tgkill(syscall.Getpid(), tid, syscall.SIGURG) }})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	binary.LittleEndian.PutUint32(ram[0x10000:], 0xd503207f) // WFI
	binary.LittleEndian.PutUint32(ram[0x10004:], 0x17ffffff) // branch to WFI
	if err := m.SetBootState(0, KVMARM64BootState{PC: 0x10000, PSTATE: 5}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	reference := func() (uint64, error) { return 100 + uint64(time.Since(start).Nanoseconds()/100), nil }
	injector := &countingTimerInjector{backend: m.Injector}
	id, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	partition, err := NewPartition(PartitionConfig{Memory: &testRAM{data: make([]byte, 128<<10)}, Injector: injector, VPCount: 1, HeartbeatInstance: id, HypercallOverlay: &overlayFixture{}, ReferenceCounter: reference, SyntheticTimers: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := partition.WriteMSR(1, 0, MSRSTimer0Config, timerDirect|timerAutoEnable|0x51<<4); err != nil {
		t.Fatal(err)
	}
	now, _ := reference()
	if err := partition.WriteMSR(1, 0, MSRSTimer0Config+1, now+500000); err != nil {
		t.Fatal(err)
	}
	pump, err := NewKVMARM64SyntheticTimerPump(m.VCPUs[0], m.Quiescer, partition, 1, 1000000, 10000, reference, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pump.RunOnce(context.Background()); !errors.Is(err, ErrConfig) {
		t.Fatalf("run while paused: %v", err)
	}
	if err := pump.Resume(); err != nil {
		t.Fatal(err)
	}
	if err := pump.Resume(); !errors.Is(err, ErrConfig) {
		t.Fatalf("double resume: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for injector.calls == 0 {
		exited, err := pump.RunOnce(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if exited {
			t.Fatalf("unexpected KVM exit: %d", binary.LittleEndian.Uint32(m.runMappings[0][8:]))
		}
	}
	if injector.calls != 1 {
		t.Fatalf("interrupt count %d", injector.calls)
	}
	if runningKicks.Load() == 0 {
		t.Fatal("timer never interrupted a running KVM_RUN")
	}
	var pending uint32
	if err := testGICPending(m.gicFD, &pending, false); err != nil || pending&(1<<18) == 0 {
		t.Fatalf("timer interrupt not pending in GIC: %#x %v", pending, err)
	}
	if err := pump.Pause(); err != nil {
		t.Fatal(err)
	}
	if err := pump.Refresh(); !errors.Is(err, ErrConfig) {
		t.Fatalf("refresh while paused: %v", err)
	}
	generation, err := partition.Reset()
	if err != nil {
		t.Fatal(err)
	}
	if err := pump.SetGeneration(generation); err != nil {
		t.Fatal(err)
	}
	if err := pump.Resume(); err != nil {
		t.Fatal(err)
	}
	if err := pump.Pause(); err != nil {
		t.Fatal(err)
	}
	if err := pump.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := pump.RunOnce(context.Background()); !errors.Is(err, ErrConfig) {
		t.Fatalf("run after close: %v", err)
	}
}

// A guest HVC programs the message timer, then the guest halts in WFI. The
// owner dispatches the KVM exit and refreshes the pump as a frontend must.
func TestKVMARM64GuestSyntheticTimer(t *testing.T) {
	if os.Getenv("POUF_TEST_KVM_ARM64") != "1" {
		t.Skip("set POUF_TEST_KVM_ARM64=1 on a Linux/ARM64 KVM host")
	}
	if os.Getenv("POUF_TEST_KVM_GUEST_TIMER_CHILD") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKVMARM64GuestSyntheticTimer$", "-test.v")
		cmd.Env = append(os.Environ(), "POUF_TEST_KVM_GUEST_TIMER_CHILD=1")
		out, err := cmd.CombinedOutput()
		if err != nil || ctx.Err() != nil {
			t.Fatalf("KVM guest timer child: %v %v\n%s", err, ctx.Err(), out)
		}
		t.Logf("%s", out)
		return
	}
	ram := testMappedRAM(t, 128<<10)
	var runningKicks atomic.Uint64
	m, err := NewKVMARM64Machine(context.Background(), KVMARM64MachineConfig{RAM: []KVMRAMRegion{{GPA: 0, Data: ram}}, VPs: 1, Distributor: 0x8000000, Redistributor: 0x80a0000, SynICVector: 0x51, SynICPPI: 18, Interrupt: func(tid int) error { runningKicks.Add(1); return syscall.Tgkill(syscall.Getpid(), tid, syscall.SIGURG) }})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	binary.LittleEndian.PutUint32(ram[0x10000:], 0xd4000002) // HVC #0
	binary.LittleEndian.PutUint32(ram[0x10004:], 0xd503207f) // WFI
	binary.LittleEndian.PutUint32(ram[0x10008:], 0x17ffffff) // branch to WFI
	state := KVMARM64BootState{PC: 0x10000, PSTATE: 5}
	state.X[0] = ARM64SMCCCFunction
	state.X[1] = ARM64CallSetVPRegisters | 6<<32
	state.X[2] = 0x6000
	if err := m.SetBootState(0, state); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	reference := func() (uint64, error) { return 100 + uint64(time.Since(start).Nanoseconds()/100), nil }
	now, _ := reference()
	due := now + 5_000_000 // half a second, leaving time to enter WFI
	request := arm64SetRequest(
		arm64RegValue{ARM64RegisterGuestOSID, 1},
		arm64RegValue{ARM64RegisterMessagePage, 0x1001},
		arm64RegValue{ARM64RegisterSINT0 + 2, 0x51},
		arm64RegValue{ARM64RegisterControl, 1},
		arm64RegValue{ARM64RegisterStimer0Config, 2<<16 | timerAutoEnable},
		arm64RegValue{ARM64RegisterStimer0Config + 1, due},
	)
	if err := m.Memory.Write(0x6000, request); err != nil {
		t.Fatal(err)
	}
	injector := &countingTimerInjector{backend: m.Injector}
	id, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	partition, err := NewPartition(PartitionConfig{Memory: m.Memory, Injector: injector, VPCount: 1, HeartbeatInstance: id, ReferenceCounter: reference, SyntheticTimers: true})
	if err != nil {
		t.Fatal(err)
	}
	pump, err := NewKVMARM64SyntheticTimerPump(m.VCPUs[0], m.Quiescer, partition, 1, 10_000_000, 10_000, reference, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer pump.Close()
	if err := pump.Resume(); err != nil {
		t.Fatal(err)
	}
	fd, run, err := m.VCPUAccess(0)
	if err != nil {
		t.Fatal(err)
	}
	validate, err := NewKVMARM64HVCValidator(fd, m.Memory, func(trap KVMARM64SMCCCTrap) error {
		if trap.PC != 0x10004 || trap.PSTATE&15 != 5 {
			return ErrHypercallInstruction
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for {
		exited, err := pump.RunOnce(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if exited {
			break
		}
	}
	if err := HandleKVMARM64SMCCC(fd, run, partition, 1, 0, validate); err != nil {
		t.Fatal(err)
	}
	var result uint64
	if err := kvmARM64CoreReg(fd, 0, &result, false); err != nil || result != 6<<32 {
		t.Fatalf("guest HVC result %#x: %v", result, err)
	}
	if err := pump.Refresh(); err != nil {
		t.Fatal(err)
	}
	for injector.calls == 0 {
		exited, err := pump.RunOnce(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if exited {
			t.Fatalf("unexpected KVM exit: %d", binary.LittleEndian.Uint32(run[8:]))
		}
	}
	if runningKicks.Load() == 0 {
		t.Fatal("timer did not kick KVM_RUN")
	}
	var pending uint32
	if err := testGICPending(m.gicFD, &pending, false); err != nil || pending&(1<<18) == 0 {
		t.Fatalf("interrupt pending %#x: %v", pending, err)
	}
	slot := 0x1000 + 2*slotSize
	if typ := binary.LittleEndian.Uint32(ram[slot:]); typ != timerExpiredMessage {
		t.Fatalf("message type %#x", typ)
	}
	if actual := binary.LittleEndian.Uint64(ram[slot+24:]); actual != due {
		t.Fatalf("deadline %d, want %d", actual, due)
	}
}
