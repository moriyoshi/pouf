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

// This tiny guest invokes PSCI CPU_ON and reports the return value and the
// secondary's context argument using independent MMIO writes. It then
// checks that a fast Hyper-V register call is dispatched as CPU 1.
func TestKVMARM64PSCICPUOn(t *testing.T) {
	if os.Getenv("POUF_TEST_KVM_ARM64") != "1" {
		t.Skip("set POUF_TEST_KVM_ARM64=1")
	}
	if os.Getenv("POUF_TEST_PSCI_CHILD") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKVMARM64PSCICPUOn$", "-test.v")
		cmd.Env = append(os.Environ(), "POUF_TEST_PSCI_CHILD=1")
		out, err := cmd.CombinedOutput()
		if err != nil || ctx.Err() != nil {
			t.Fatalf("PSCI child: %v %v\n%s", err, ctx.Err(), out)
		}
		t.Logf("%s", out)
		return
	}
	ram := testMappedRAM(t, 128<<10)
	m, err := NewKVMARM64Machine(context.Background(), KVMARM64MachineConfig{RAM: []KVMRAMRegion{{GPA: 0, Data: ram}}, VPs: 2, PSCI: true, LegacySMCCCControls: true, Distributor: 0x8000000, Redistributor: 0x80a0000, SynICVector: 0x51, SynICPPI: 18, Interrupt: func(tid int) error { return syscall.Tgkill(syscall.Getpid(), tid, syscall.SIGURG) }})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	mpidr, err := m.MPIDR(1)
	if err != nil {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint32(ram[0x10000:], 0xd4000003) // smc #0
	binary.LittleEndian.PutUint32(ram[0x10004:], 0xf9000080) // str x0, [x4]
	binary.LittleEndian.PutUint32(ram[0x10008:], 0xd503207f) // wfi
	binary.LittleEndian.PutUint32(ram[0x11000:], 0xd2a20004) // mov x4, #0x10000000
	binary.LittleEndian.PutUint32(ram[0x11004:], 0xf9000080) // str x0, [x4]
	binary.LittleEndian.PutUint32(ram[0x11008:], 0xd4000002) // hvc #0
	binary.LittleEndian.PutUint32(ram[0x1100c:], 0xf90000a6) // str x6, [x5]
	binary.LittleEndian.PutUint32(ram[0x11010:], 0xd4000002) // hvc #0
	binary.LittleEndian.PutUint32(ram[0x11014:], 0xf90000af) // str x15, [x5]
	binary.LittleEndian.PutUint32(ram[0x11018:], 0xd4000002) // hvc #0
	binary.LittleEndian.PutUint32(ram[0x1101c:], 0xd503207f) // wfi
	state := KVMARM64BootState{PC: 0x10000, PSTATE: 5}
	state.X[0], state.X[1], state.X[2], state.X[3], state.X[4] = 0xc4000003, mpidr&0xff00ffffff, 0x11000, 0x12345678, 0x10000000
	if err := m.SetBootState(0, state); err != nil {
		t.Fatal(err)
	}
	pumps := make([]*KVMARM64EventPump, 2)
	for i := range pumps {
		pumps[i], err = newKVMARM64EventPump(m.VCPUs[i], m.Quiescer, time.Millisecond, func() error { return nil }, true)
		if err != nil {
			t.Fatal(err)
		}
		defer pumps[i].Close()
	}
	idle, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	for idle.Err() == nil {
		exited, e := pumps[1].RunOnce(idle)
		if e != nil && !errors.Is(e, context.DeadlineExceeded) {
			t.Fatal(e)
		}
		if exited {
			t.Fatal("secondary ran before CPU_ON")
		}
	}
	cancel()
	for _, pump := range pumps {
		if err := pump.Close(); err != nil {
			t.Fatal(err)
		}
	}
	id, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	denied := errors.New("secondary call denied")
	authorizations := 0
	h, err := NewKVMARM64HyperV(context.Background(), KVMARM64HyperVConfig{Machine: m, HeartbeatInstance: id, LegacySMCCC: true, Authorize: func(trap KVMARM64SMCCCTrap) error {
		if trap.VP != 1 {
			t.Errorf("authorization saw VP %d, want 1", trap.VP)
			return ErrConfig
		}
		authorizations++
		if authorizations == 3 {
			return denied
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if err := m.Memory.Write(0x6000, arm64SetRequest(arm64RegValue{ARM64RegisterGuestOSID, 0x1234})); err != nil {
		t.Fatal(err)
	}
	if status, err := h.partition.ARM64Hypercall(1, 0, ARM64CallSetVPRegisters|1<<32, 0x6000, 0); err != nil || status != 1<<32 {
		t.Fatalf("guest identity: %#x %v", status, err)
	}
	bus, err := NewKVMARM64MMIOBus(nil)
	if err != nil {
		t.Fatal(err)
	}
	f, err := NewKVMARM64Frontend(h, bus, time.Millisecond, time.Now, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	// CPU 1 is still powered off. One idle poll must yield to CPU 0,
	// rather than consuming the full batch while the bootstrap VP waits.
	f.nextVP = 1
	step, err := f.Step(ctx)
	if err != nil || step.Kind != KVMARM64StepPolled || step.VP != 1 || f.nextVP != 0 || f.stepsOnVP != 0 {
		t.Fatalf("idle VP did not yield: %+v next=%d steps=%d err=%v", step, f.nextVP, f.stepsOnVP, err)
	}
	hypercalls := 0
	runToWrite := func(vp int, want uint64) {
		t.Helper()
		for {
			step, e := f.Step(ctx)
			if e != nil {
				t.Fatal(e)
			}
			if step.Kind == KVMARM64StepPolled {
				continue
			}
			if step.Kind == KVMARM64StepHandled && step.Reason == kvmHypercallExit {
				if step.VP != 1 {
					t.Fatalf("hypercall from unexpected VP %d", step.VP)
				}
				var status uint64
				if e := kvmARM64CoreReg(h.vps[1].fd, 0, &status, false); e != nil || status != 1<<32 {
					t.Fatalf("secondary hypercall status %#x: %v", status, e)
				}
				hypercalls++
				continue
			}
			if step.Kind != KVMARM64StepUnhandled || step.VP != uint32(vp) {
				t.Fatalf("unexpected step: %+v", step)
			}
			_, run, e := m.VCPUAccess(step.VP)
			if e != nil {
				t.Fatal(e)
			}
			if binary.LittleEndian.Uint32(run[8:]) != 6 || binary.LittleEndian.Uint64(run[32:]) != 0x10000000 || binary.LittleEndian.Uint64(run[40:]) != want || binary.LittleEndian.Uint32(run[48:]) != 8 || run[52] != 1 {
				t.Fatalf("VP%d unexpected exit: reason=%d address=%#x value=%#x size=%d write=%d", vp, binary.LittleEndian.Uint32(run[8:]), binary.LittleEndian.Uint64(run[32:]), binary.LittleEndian.Uint64(run[40:]), binary.LittleEndian.Uint32(run[48:]), run[52])
			}
			if e := f.AcknowledgeUnhandled(); e != nil {
				t.Fatal(e)
			}
			return
		}
	}

	runToWrite(0, 0)
	runToWrite(1, 0x12345678)
	registers := []uint64{ARM64SMCCCFunction, ARM64CallGetVPRegisters | CallFast | 1<<32, ^uint64(0), uint64(arm64SelfVP), uint64(ARM64RegisterVPIndex), 0x10000000}
	for i, value := range registers {
		if err := kvmARM64CoreReg(h.vps[1].fd, uint64(i)*8, &value, true); err != nil {
			t.Fatal(err)
		}
	}
	runToWrite(1, 1)
	legacy := []uint64{ARM64CallGetVPRegisters | CallFast | 1<<32, ^uint64(0), uint64(arm64SelfVP), uint64(ARM64RegisterVPIndex)}
	for i, value := range legacy {
		if err := kvmARM64CoreReg(h.vps[1].fd, uint64(i)*8, &value, true); err != nil {
			t.Fatal(err)
		}
	}
	runToWrite(1, 1)
	if hypercalls != 2 {
		t.Fatalf("secondary hypercalls: %d", hypercalls)
	}
	function := ARM64SMCCCFunction
	if err := kvmARM64CoreReg(h.vps[1].fd, 0, &function, true); err != nil {
		t.Fatal(err)
	}
	for {
		_, err := f.Step(ctx)
		if err != nil {
			if !errors.Is(err, denied) {
				t.Fatalf("denied hypercall: %v", err)
			}
			break
		}
	}
	if authorizations != 3 {
		t.Fatalf("authorization calls: %d", authorizations)
	}
	if _, err := f.Step(ctx); !errors.Is(err, denied) {
		t.Fatalf("frontend resumed after denial: %v", err)
	}
}
