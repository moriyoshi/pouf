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
)

func TestKVMARM64EventPump(t *testing.T) {
	if os.Getenv("POUF_TEST_KVM_ARM64") != "1" {
		t.Skip("set POUF_TEST_KVM_ARM64=1 on a Linux/ARM64 KVM host")
	}
	if os.Getenv("POUF_TEST_KVM_PUMP_CHILD") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKVMARM64EventPump$", "-test.v")
		cmd.Env = append(os.Environ(), "POUF_TEST_KVM_PUMP_CHILD=1")
		out, err := cmd.CombinedOutput()
		if err != nil || ctx.Err() != nil {
			t.Fatalf("event pump child: %v %v\n%s", err, ctx.Err(), out)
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
	binary.LittleEndian.PutUint32(ram[0x10000:], 0xd503207f) // WFI
	binary.LittleEndian.PutUint32(ram[0x10004:], 0x17ffffff) // branch back
	if err := m.SetBootState(0, KVMARM64BootState{PC: 0x10000, PSTATE: 5}); err != nil {
		t.Fatal(err)
	}
	if _, err := NewKVMARM64EventPump(m.VCPUs[0], m.Quiescer, 0, func() error { return nil }); !errors.Is(err, ErrConfig) {
		t.Fatalf("zero interval: %v", err)
	}
	var polls int
	pump, err := NewKVMARM64EventPump(m.VCPUs[0], m.Quiescer, 2*time.Millisecond, func() error { polls++; return nil })
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	for {
		exit, err := pump.RunOnce(ctx)
		if errors.Is(err, context.DeadlineExceeded) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if exit {
			t.Fatalf("unexpected KVM exit: %d", binary.LittleEndian.Uint32(m.runMappings[0][8:]))
		}
	}
	if polls == 0 {
		t.Fatal("idle vCPU was never polled")
	}
	if err := pump.Close(); err != nil {
		t.Fatal(err)
	}
	if err := pump.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := pump.RunOnce(context.Background()); !errors.Is(err, ErrConfig) {
		t.Fatalf("run after close: %v", err)
	}
	want := errors.New("test poll failure")
	failing, err := NewKVMARM64EventPump(m.VCPUs[0], m.Quiescer, time.Millisecond, func() error { return want })
	if err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()
	for {
		exit, err := failing.RunOnce(ctx2)
		if errors.Is(err, want) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if exit {
			t.Fatal("unexpected KVM exit before poll failure")
		}
	}
	if err := failing.Close(); err != nil {
		t.Fatal(err)
	}
}
