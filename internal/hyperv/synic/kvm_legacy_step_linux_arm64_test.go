// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"pouf/internal/hyperv/vmbus"
)

// This experiment checks KVM single stepping as a way to observe a legacy HVC
// before it runs, without changing the instruction bytes. It does not prove
// this approach safe or practical for firmware or arbitrary guests.
func TestKVMARM64LegacySingleStepExperiment(t *testing.T) {
	if os.Getenv("POUF_TEST_KVM_ARM64") != "1" {
		t.Skip("set POUF_TEST_KVM_ARM64=1 on a Linux/ARM64 KVM host")
	}
	if os.Getenv("POUF_TEST_KVM_LEGACY_STEP_CHILD") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKVMARM64LegacySingleStepExperiment$", "-test.v")
		cmd.Env = append(os.Environ(), "POUF_TEST_KVM_LEGACY_STEP_CHILD=1")
		output, err := cmd.CombinedOutput()
		if err != nil || ctx.Err() != nil {
			t.Fatalf("legacy single-step child: %v %v\n%s", err, ctx.Err(), output)
		}
		t.Logf("%s", output)
		return
	}
	ram := testMappedRAM(t, 128<<10)
	m, err := NewKVMARM64Machine(context.Background(), KVMARM64MachineConfig{RAM: []KVMRAMRegion{{GPA: 0, Data: ram}}, VPs: 1, Distributor: 0x8000000, Redistributor: 0x80a0000, SynICVector: 0x51, SynICPPI: 18, Interrupt: func(tid int) error { return syscall.Tgkill(syscall.Getpid(), tid, syscall.SIGURG) }})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	const code = 0x10000
	for i, op := range []uint32{0xd28000f3, 0xd4000022, 0x91000673} { // mov x19,#7; hvc #1; add x19,x19,#1
		binary.LittleEndian.PutUint32(ram[code+i*4:], op)
	}
	state := KVMARM64BootState{PC: code, PSTATE: 5}
	state.X[0] = ARM64CallGetVPRegisters | CallFast | 1<<32
	state.X[1] = ^uint64(0)
	state.X[2] = uint64(arm64SelfVP)
	state.X[3] = uint64(ARM64RegisterHypervisorVersion)
	if err := m.SetBootState(0, state); err != nil {
		t.Fatal(err)
	}
	id, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	p, err := NewPartition(PartitionConfig{Memory: m.Memory, Injector: m.Injector, VPCount: 1, HeartbeatInstance: id})
	if err != nil {
		t.Fatal(err)
	}
	fd, run, err := m.VCPUAccess(0)
	if err != nil {
		t.Fatal(err)
	}
	validate, err := NewKVMARM64LegacyHVCValidator(fd, m.Memory, func(pc, pstate uint64) error {
		if pc != code+4 || pstate&15 != 5 {
			return ErrHypercallInstruction
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := validate(code, 5); !errors.Is(err, ErrHypercallInstruction) {
		t.Fatalf("accepted non-HVC instruction: %v", err)
	}
	if err := validate(code+4, 0); !errors.Is(err, ErrHypercallInstruction) {
		t.Fatalf("accepted EL0 caller: %v", err)
	}
	// Layout and flags are from Apache-2.0 kvm-bindings.
	debug := struct {
		control, pad uint32
		arch         [64]uint64
	}{control: 3} // KVM_GUESTDBG_ENABLE | KVM_GUESTDBG_SINGLESTEP
	var pin runtime.Pinner
	pin.Pin(&debug)
	defer pin.Unpin()
	if err := machinePtr(fd, 0x4208ae9b, unsafe.Pointer(&debug)); err != nil {
		t.Fatal(err)
	}
	runtime.KeepAlive(&debug)
	intercepted, steps := 0, 0
	for steps < 4 {
		var pc uint64
		if err := kvmARM64CoreReg(fd, 256, &pc, false); err != nil {
			t.Fatal(err)
		}
		if pc == code+12 {
			break
		}
		if pc < code || pc >= code+12 || pc&3 != 0 {
			t.Fatalf("unexpected PC %#x", pc)
		}
		if binary.LittleEndian.Uint32(ram[pc:]) == 0xd4000022 {
			denied := errors.New("denied")
			if err := HandleKVMARM64LegacyHVC(fd, p, 1, 0, func(uint64, uint64) error { return denied }); !errors.Is(err, denied) {
				t.Fatalf("authorization: %v", err)
			}
			var unchanged uint64
			if err := kvmARM64CoreReg(fd, 256, &unchanged, false); err != nil || unchanged != pc {
				t.Fatalf("rejected call changed PC: %#x %v", unchanged, err)
			}
			if err := HandleKVMARM64LegacyHVC(fd, p, 1, 0, validate); err != nil {
				t.Fatal(err)
			}
			intercepted++
			continue
		}
		for {
			err = m.VCPUs[0].Run(context.Background(), m.Quiescer)
			if !errors.Is(err, syscall.EINTR) {
				break
			}
		}
		if err != nil {
			t.Fatal(err)
		}
		if reason := binary.LittleEndian.Uint32(run[8:]); reason != 4 {
			t.Fatalf("single-step exit reason %d", reason)
		}
		if ec := binary.LittleEndian.Uint32(run[32:]) >> 26; ec != 0x32 && ec != 0x33 {
			t.Fatalf("unexpected debug exception class %#x", ec)
		}
		steps++
	}
	var result, version, x19 uint64
	for i, value := range []*uint64{&result, &version, &x19} {
		if err := kvmARM64CoreReg(fd, []uint64{0, 15 * 8, 19 * 8}[i], value, false); err != nil {
			t.Fatal(err)
		}
	}
	if intercepted != 1 || steps != 2 || result != 1<<32 || version != uint64(10<<16)<<32|17763 || x19 != 8 || binary.LittleEndian.Uint32(ram[code+4:]) != 0xd4000022 {
		t.Fatalf("intercepted=%d steps=%d result=%#x version=%#x x19=%d", intercepted, steps, result, version, x19)
	}
}
