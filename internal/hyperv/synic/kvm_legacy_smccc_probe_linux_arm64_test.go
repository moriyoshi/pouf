// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"context"
	"encoding/binary"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// Test whether KVM can forward the legacy control value when firmware is
// deliberately built with HVC #0 instead of HVC #1. This is only a feasibility
// probe: changing the immediate in arbitrary firmware bytes is not safe.
func TestKVMARM64LegacyControlSMCCCProbe(t *testing.T) {
	if os.Getenv("POUF_TEST_KVM_ARM64") != "1" {
		t.Skip("set POUF_TEST_KVM_ARM64=1")
	}
	if os.Getenv("POUF_TEST_KVM_LEGACY_SMCCC_CHILD") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKVMARM64LegacyControlSMCCCProbe$", "-test.v")
		cmd.Env = append(os.Environ(), "POUF_TEST_KVM_LEGACY_SMCCC_CHILD=1")
		out, err := cmd.CombinedOutput()
		if err != nil || ctx.Err() != nil {
			t.Fatalf("probe: %v %v\n%s", err, ctx.Err(), out)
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
	const code = 0x10000
	const control = ARM64CallGetVPRegisters | CallFast | 1<<32
	if err := machineSMCCCFilter(m.vmFD, uint32(control&0xffffffff)); err != nil {
		t.Logf("legacy control filter rejected: %v", err)
		return
	}
	binary.LittleEndian.PutUint32(ram[code:], 0xd4000002)   // HVC #0
	binary.LittleEndian.PutUint32(ram[code+4:], 0xd503207f) // WFI
	state := KVMARM64BootState{PC: code, PSTATE: 5}
	state.X[0] = control
	if err := m.SetBootState(0, state); err != nil {
		t.Fatal(err)
	}
	_, run, err := m.VCPUAccess(0)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	pump, err := NewKVMARM64EventPump(m.VCPUs[0], m.Quiescer, 5*time.Millisecond, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer pump.Close()
	for {
		exited, err := pump.RunOnce(ctx)
		if err != nil {
			if ctx.Err() != nil {
				t.Log("legacy control HVC #0 was not forwarded")
				return
			}
			t.Fatal(err)
		}
		if exited {
			reason := binary.LittleEndian.Uint32(run[8:])
			if reason == kvmHypercallExit {
				t.Logf("forwarded legacy control %#x as function %#x", control, binary.LittleEndian.Uint64(run[32:]))
				return
			}
			t.Logf("legacy control produced exit reason %d", reason)
			return
		}
	}
}
