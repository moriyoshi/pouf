// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"syscall"
	"testing"

	"pouf/internal/hyperv/vmbus"
)

func TestKVMARM64FastRegisterHVC(t *testing.T) {
	if os.Getenv("POUF_TEST_KVM_ARM64") == "" {
		t.Skip("set POUF_TEST_KVM_ARM64 to exercise KVM")
	}
	ram := testMappedRAM(t, 128<<10)
	m, err := NewKVMARM64Machine(context.Background(), KVMARM64MachineConfig{RAM: []KVMRAMRegion{{GPA: 0, Data: ram}}, VPs: 1, Distributor: 0x8000000, Redistributor: 0x80a0000, SynICVector: 0x51, SynICPPI: 18, Interrupt: func(tid int) error { return syscall.Tgkill(syscall.Getpid(), tid, syscall.SIGURG) }})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := m.Close(); err != nil {
			t.Error(err)
		}
	}()
	binary.LittleEndian.PutUint32(ram[0x10000:], 0xd4000002) // HVC #0
	state := KVMARM64BootState{PC: 0x10000, PSTATE: 5}
	state.X[0] = ARM64SMCCCFunction
	state.X[1] = ARM64CallGetVPRegisters | CallFast | 1<<32
	state.X[2] = ^uint64(0)
	state.X[3] = uint64(arm64SelfVP)
	state.X[4] = uint64(ARM64RegisterHypervisorVersion)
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
	for {
		err = m.VCPUs[0].Run(context.Background(), m.Quiescer)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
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
	if err := HandleKVMARM64SMCCC(fd, run, p, 1, 0, validate); err != nil {
		t.Fatal(err)
	}
	var result, value, high uint64
	for i, reg := range []*uint64{&result, &value, &high} {
		offset := []uint64{0, 48, 56}[i]
		if err := kvmARM64CoreReg(fd, offset, reg, false); err != nil {
			t.Fatal(err)
		}
	}
	if result != 1<<32 || value != uint64(10<<16)<<32|17763 || high != 0 {
		t.Fatalf("fast return result=%#x value=%#x high=%#x", result, value, high)
	}
}
