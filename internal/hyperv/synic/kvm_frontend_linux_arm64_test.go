// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"pouf/internal/hyperv/vmbus"
)

func TestDecodeKVMSystemEvent(t *testing.T) {
	run := make([]byte, 48)
	binary.LittleEndian.PutUint32(run[32:], KVMARM64SystemEventPowerOff)
	binary.LittleEndian.PutUint32(run[36:], 1)
	binary.LittleEndian.PutUint64(run[40:], 7)
	kind, data, err := decodeKVMSystemEvent(run)
	if err != nil || kind != KVMARM64SystemEventPowerOff || len(data) != 1 || data[0] != 7 {
		t.Fatalf("event=%d data=%v err=%v", kind, data, err)
	}
	binary.LittleEndian.PutUint64(run[40:], 0)
	if data[0] != 7 {
		t.Fatal("event data aliases the KVM run mapping")
	}
	for _, bad := range [][]byte{run[:39], run[:40]} {
		if _, _, err := decodeKVMSystemEvent(bad); err == nil {
			t.Fatal("truncated event accepted")
		}
	}
	binary.LittleEndian.PutUint32(run[36:], 17)
	if _, _, err := decodeKVMSystemEvent(run); err == nil {
		t.Fatal("oversized event data accepted")
	}
}

func TestKVMARM64FrontendUnhandledMMIO(t *testing.T) {
	if os.Getenv("POUF_TEST_KVM_ARM64") != "1" {
		t.Skip("set POUF_TEST_KVM_ARM64=1")
	}
	if os.Getenv("POUF_TEST_KVM_FRONTEND_CHILD") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKVMARM64FrontendUnhandledMMIO$", "-test.v")
		cmd.Env = append(os.Environ(), "POUF_TEST_KVM_FRONTEND_CHILD=1")
		out, err := cmd.CombinedOutput()
		if err != nil || ctx.Err() != nil {
			t.Fatalf("frontend child: %v %v\n%s", err, ctx.Err(), out)
		}
		t.Logf("%s", out)
		return
	}
	ram := testMappedRAM(t, 128<<10)
	m, err := NewKVMARM64Machine(context.Background(), KVMARM64MachineConfig{RAM: []KVMRAMRegion{{GPA: 0, Data: ram}}, VPs: 1, Distributor: 0x8000000, Redistributor: 0x80a0000, SynICVector: 0x51, SynICPPI: 18, Interrupt: func(tid int) error { return syscall.Tgkill(syscall.Getpid(), tid, syscall.SIGURG) }})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	id, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	vmClock, err := NewVMClock(time.Now)
	if err != nil {
		t.Fatal(err)
	}
	_, err = NewKVMARM64MSVMRuntime(context.Background(), KVMARM64MSVMRuntimeConfig{Machine: m, Clock: vmClock, HeartbeatInstance: id, Authorize: func(KVMARM64SMCCCTrap) error { return nil }, PollInterval: time.Millisecond,
		Platform: MSVMARM64PlatformConfig{GenerationNotify: func() error { return nil }, WatchdogExpired: func() error { return nil }, SerialTransmit: func(uint64, byte) error { return nil }, Diagnostics: func(uint64) error { return nil }, EventLog: func(uint64) error { return nil }}})
	if !errors.Is(err, ErrConfig) {
		t.Fatalf("short firmware accepted: %v", err)
	}
	h, err := NewKVMARM64HyperV(context.Background(), KVMARM64HyperVConfig{Machine: m, HeartbeatInstance: id, Authorize: func(KVMARM64SMCCCTrap) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	bus, err := NewKVMARM64MMIOBus(nil)
	if err != nil {
		t.Fatal(err)
	}
	polls := 0
	f, err := NewKVMARM64Frontend(h, bus, time.Millisecond, time.Now, func() error { polls++; return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	const code = 0x10000
	binary.LittleEndian.PutUint32(ram[code:], 0xd503207f)   // WFI
	binary.LittleEndian.PutUint32(ram[code+4:], 0xb9400020) // LDR W0, [X1]
	binary.LittleEndian.PutUint32(ram[code+8:], 0xd503207f) // WFI after MMIO
	if err := m.SetBootState(0, KVMARM64BootState{PC: code, PSTATE: 5}); err != nil {
		t.Fatal(err)
	}
	pollCtx, pollCancel := context.WithTimeout(context.Background(), time.Second)
	defer pollCancel()
	for polls == 0 {
		result, err := f.Step(pollCtx)
		if err != nil || result.Kind != KVMARM64StepPolled {
			t.Fatalf("idle poll: %+v %v", result, err)
		}
	}
	state := KVMARM64BootState{PC: code + 4, PSTATE: 5}
	state.X[1] = 0x10000000
	if err := m.SetBootState(0, state); err != nil {
		t.Fatal(err)
	}
	// A busy owner can receive ordinary exits while periodic kicks occur
	// between entries. An overdue poll must run before another KVM entry.
	before := polls
	f.lastPoll = time.Now().Add(-2 * f.pollInterval)
	oldPoll := f.lastPoll
	if _, err := f.Step(nil); !errors.Is(err, ErrConfig) || polls != before {
		t.Fatalf("nil context polled devices: polls=%d err=%v", polls, err)
	}
	canceled, cancelEarly := context.WithCancel(context.Background())
	cancelEarly()
	if _, err := f.Step(canceled); !errors.Is(err, context.Canceled) || polls != before {
		t.Fatalf("canceled context polled devices: polls=%d err=%v", polls, err)
	}
	result, err := f.Step(pollCtx)
	if err != nil || result.Kind != KVMARM64StepPolled || polls != before+1 || !f.lastPoll.After(oldPoll) {
		t.Fatalf("overdue poll: %+v polls=%d before=%d err=%v", result, polls, before, err)
	}
	var pc uint64
	if err := kvmARM64CoreReg(h.vps[0].fd, 256, &pc, false); err != nil || pc != code+4 {
		t.Fatalf("overdue poll entered guest: pc=%#x err=%v", pc, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for {
		result, err := f.Step(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if result.Kind == KVMARM64StepPolled {
			continue
		}
		if result.Kind != KVMARM64StepUnhandled || result.Reason != 6 {
			t.Fatalf("unexpected exit: %+v", result)
		}
		break
	}
	if _, err := f.Step(ctx); !errors.Is(err, ErrKVMUnhandledExit) {
		t.Fatalf("unhandled exit was re-entered: %v", err)
	}
	_, run, err := m.VCPUAccess(0)
	if err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint32(run[40:], 0x12345678)
	if err := f.AcknowledgeUnhandled(); err != nil {
		t.Fatal(err)
	}
	if err := f.AcknowledgeUnhandled(); !errors.Is(err, ErrConfig) {
		t.Fatalf("duplicate acknowledgement: %v", err)
	}
	for {
		result, err := f.Step(ctx)
		if err != nil || result.Kind != KVMARM64StepPolled {
			t.Fatalf("resume after MMIO: %+v %v", result, err)
		}
		var x0 uint64
		if err := kvmARM64CoreReg(h.vps[0].fd, 0, &x0, false); err != nil {
			t.Fatal(err)
		}
		if x0 == 0x12345678 {
			break
		}
	}
	want := errors.New("device poll failed")
	f.pollDevices = func() error { return want }
	f.lastPoll = time.Now().Add(-2 * f.pollInterval)
	if _, err := f.Step(ctx); !errors.Is(err, want) {
		t.Fatalf("missing device error: %v", err)
	}
	if _, err := f.Step(ctx); !errors.Is(err, want) {
		t.Fatalf("frontend resumed after device error: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Step(context.Background()); !errors.Is(err, ErrConfig) {
		t.Fatalf("step after close: %v", err)
	}
}

// A timer tick while the owner is handling an ordinary exit does not kick an
// inactive vCPU in the multi-vCPU frontend. It must still cause a poll before
// the next entry, even if the guest will immediately exit again.
func TestKVMARM64FrontendPollBetweenExits(t *testing.T) {
	if os.Getenv("POUF_TEST_KVM_ARM64") != "1" {
		t.Skip("set POUF_TEST_KVM_ARM64=1")
	}
	if os.Getenv("POUF_TEST_KVM_POLL_EXITS_CHILD") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKVMARM64FrontendPollBetweenExits$", "-test.v")
		cmd.Env = append(os.Environ(), "POUF_TEST_KVM_POLL_EXITS_CHILD=1")
		out, err := cmd.CombinedOutput()
		if err != nil || ctx.Err() != nil {
			t.Fatalf("frontend child: %v %v\n%s", err, ctx.Err(), out)
		}
		return
	}
	ram := testMappedRAM(t, 128<<10)
	m, err := NewKVMARM64Machine(context.Background(), KVMARM64MachineConfig{RAM: []KVMRAMRegion{{GPA: 0, Data: ram}}, VPs: 2, PSCI: true, Distributor: 0x8000000, Redistributor: 0x80a0000, SynICVector: 0x51, SynICPPI: 18, Interrupt: func(tid int) error { return syscall.Tgkill(syscall.Getpid(), tid, syscall.SIGURG) }})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	id, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	h, err := NewKVMARM64HyperV(context.Background(), KVMARM64HyperVConfig{Machine: m, HeartbeatInstance: id, Authorize: func(KVMARM64SMCCCTrap) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	bus, err := NewKVMARM64MMIOBus(nil)
	if err != nil {
		t.Fatal(err)
	}
	polls := 0
	const interval = 40 * time.Millisecond
	f, err := NewKVMARM64Frontend(h, bus, interval, time.Now, func() error { polls++; return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	const code = 0x10000
	binary.LittleEndian.PutUint32(ram[code:], 0xb9400020)   // LDR W0, [X1]
	binary.LittleEndian.PutUint32(ram[code+4:], 0x17ffffff) // branch back to LDR
	state := KVMARM64BootState{PC: code, PSTATE: 5}
	state.X[1] = 0x10000000
	if err := m.SetBootState(0, state); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for {
		f.nextVP, f.stepsOnVP = 0, 0
		result, err := f.Step(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if result.Kind == KVMARM64StepUnhandled && result.Reason == 6 && result.VP == 0 {
			break
		}
		if result.Kind != KVMARM64StepPolled {
			t.Fatalf("unexpected first exit: %+v", result)
		}
	}
	var pcBefore uint64
	if err := kvmARM64CoreReg(h.vps[0].fd, 256, &pcBefore, false); err != nil {
		t.Fatal(err)
	}
	before := polls
	time.Sleep(3 * interval)
	if polls != before {
		t.Fatal("device poll ran outside the owner thread")
	}
	m.VCPUs[0].latch.mu.Lock()
	pending := m.VCPUs[0].latch.pending
	m.VCPUs[0].latch.mu.Unlock()
	if pending {
		t.Fatal("inactive vCPU retained a periodic kick")
	}
	_, run, err := m.VCPUAccess(0)
	if err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint32(run[40:], 0x12345678)
	if err := f.AcknowledgeUnhandled(); err != nil {
		t.Fatal(err)
	}
	result, err := f.Step(ctx)
	if err != nil || result.Kind != KVMARM64StepPolled || polls != before+1 {
		t.Fatalf("missing between-exit poll: %+v polls=%d before=%d err=%v", result, polls, before, err)
	}
	var pcAfter uint64
	if err := kvmARM64CoreReg(h.vps[0].fd, 256, &pcAfter, false); err != nil || pcAfter != pcBefore {
		t.Fatalf("guest entered before overdue poll: before=%#x after=%#x err=%v", pcBefore, pcAfter, err)
	}
	// Model a poll that took longer than its interval. The next Step must
	// give the guest an entry, rather than repeatedly polling forever.
	if err := f.pumps[0].Close(); err != nil {
		t.Fatal(err)
	}
	f.pumps[0], err = newKVMARM64EventPump(m.VCPUs[0], m.Quiescer, time.Second, f.poll, true)
	if err != nil {
		t.Fatal(err)
	}
	f.pollInterval = time.Nanosecond
	f.lastPoll = time.Now().Add(-time.Second)
	before = polls
	result, err = f.Step(ctx)
	if err != nil || result.Kind != KVMARM64StepUnhandled || result.Reason != 6 || polls != before {
		t.Fatalf("overdue polling starved guest entry: %+v polls=%d before=%d err=%v", result, polls, before, err)
	}
}

// Exercise the actual frontend's periodic wake and Hyper-V dispatcher with a
// guest HVC followed by WFI. The test supplies the register-call input buffer.
func TestKVMARM64FrontendGuestTimer(t *testing.T) {
	if os.Getenv("POUF_TEST_KVM_ARM64") != "1" {
		t.Skip("set POUF_TEST_KVM_ARM64=1")
	}
	if os.Getenv("POUF_TEST_KVM_FRONTEND_TIMER_CHILD") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKVMARM64FrontendGuestTimer$", "-test.v")
		cmd.Env = append(os.Environ(), "POUF_TEST_KVM_FRONTEND_TIMER_CHILD=1")
		out, err := cmd.CombinedOutput()
		if err != nil || ctx.Err() != nil {
			t.Fatalf("frontend timer child: %v %v\n%s", err, ctx.Err(), out)
		}
		t.Logf("%s", out)
		return
	}
	ram := testMappedRAM(t, 128<<10)
	m, err := NewKVMARM64Machine(context.Background(), KVMARM64MachineConfig{RAM: []KVMRAMRegion{{GPA: 0, Data: ram}}, VPs: 1, Distributor: 0x8000000, Redistributor: 0x80a0000, SynICVector: 0x51, SynICPPI: 18, Interrupt: func(tid int) error { return syscall.Tgkill(syscall.Getpid(), tid, syscall.SIGURG) }})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	clock, err := NewVMClock(time.Now)
	if err != nil {
		t.Fatal(err)
	}
	clock.Resume()
	id, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	h, err := NewKVMARM64HyperV(context.Background(), KVMARM64HyperVConfig{Machine: m, HeartbeatInstance: id, ReferenceCounter: clock.ReferenceCounter, SyntheticTimers: true, Authorize: func(KVMARM64SMCCCTrap) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	bus, err := NewKVMARM64MMIOBus(nil)
	if err != nil {
		t.Fatal(err)
	}
	f, err := NewKVMARM64Frontend(h, bus, time.Millisecond, clock.Now, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	binary.LittleEndian.PutUint32(ram[0x10000:], 0xd4000002) // HVC #0
	binary.LittleEndian.PutUint32(ram[0x10004:], 0xd503207f) // WFI
	binary.LittleEndian.PutUint32(ram[0x10008:], 0x17ffffff) // branch to WFI
	state := KVMARM64BootState{PC: 0x10000, PSTATE: 5}
	state.X[0], state.X[1], state.X[2] = ARM64SMCCCFunction, ARM64CallSetVPRegisters|6<<32, 0x6000
	if err := m.SetBootState(0, state); err != nil {
		t.Fatal(err)
	}
	now, err := clock.ReferenceCounter()
	if err != nil {
		t.Fatal(err)
	}
	due := now + 500_000
	request := arm64SetRequest(arm64RegValue{ARM64RegisterGuestOSID, 1}, arm64RegValue{ARM64RegisterMessagePage, 0x1001}, arm64RegValue{ARM64RegisterSINT0 + 2, 0x51}, arm64RegValue{ARM64RegisterControl, 1}, arm64RegValue{ARM64RegisterStimer0Config, 2<<16 | timerAutoEnable}, arm64RegValue{ARM64RegisterStimer0Config + 1, due})
	if err := m.Memory.Write(0x6000, request); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	handled := false
	for {
		step, err := f.Step(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if step.Kind == KVMARM64StepHandled && step.Reason == kvmHypercallExit {
			handled = true
		}
		if step.Kind == KVMARM64StepUnhandled {
			t.Fatalf("unexpected exit: %+v", step)
		}
		var message [40]byte
		if err := m.Memory.Read(0x1000+2*slotSize, message[:]); err != nil {
			t.Fatal(err)
		}
		if binary.LittleEndian.Uint32(message[:]) == timerExpiredMessage {
			if !handled || binary.LittleEndian.Uint64(message[24:]) != due {
				t.Fatalf("unexpected timer message %x handled=%v", message, handled)
			}
			break
		}
	}
	var pending uint32
	if err := testGICPending(m.gicFD, &pending, false); err != nil || pending&(1<<18) == 0 {
		t.Fatalf("interrupt pending %#x: %v", pending, err)
	}
}
