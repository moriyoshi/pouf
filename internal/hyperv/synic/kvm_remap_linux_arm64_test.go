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

	"golang.org/x/sys/unix"
)

// KVM's documented userspace API describes changes to registered host
// mappings: https://docs.kernel.org/virt/kvm/api.html#kvm-set-user-memory-region
func TestKVMARM64RegisteredSlotHostRemap(t *testing.T) {
	if os.Getenv("POUF_TEST_KVM_ARM64") != "1" {
		t.Skip("set POUF_TEST_KVM_ARM64=1")
	}
	if os.Getenv("POUF_TEST_KVM_REMAP_CHILD") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKVMARM64RegisteredSlotHostRemap$", "-test.v")
		cmd.Env = append(os.Environ(), "POUF_TEST_KVM_REMAP_CHILD=1")
		output, err := cmd.CombinedOutput()
		if err != nil || ctx.Err() != nil {
			t.Fatalf("remap child: %v %v\n%s", err, ctx.Err(), output)
		}
		t.Logf("%s", output)
		return
	}
	if os.Getpagesize() != 4096 {
		t.Skip("the experiment requires 4 KiB host pages")
	}
	const size = 128 << 10
	owner, err := NewKVMRemappableRAM(size)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	ram, backingFD := owner.Bytes(), owner.fd
	readBacking := func(fd int, offset int64) uint32 {
		t.Helper()
		var word [4]byte
		if n, err := unix.Pread(fd, word[:], offset); err != nil || n != len(word) {
			t.Fatalf("read backing: n=%d err=%v", n, err)
		}
		return binary.LittleEndian.Uint32(word[:])
	}
	writeBacking := func(fd int, offset int64, value uint32) {
		t.Helper()
		var word [4]byte
		binary.LittleEndian.PutUint32(word[:], value)
		if n, err := unix.Pwrite(fd, word[:], offset); err != nil || n != len(word) {
			t.Fatalf("write backing: n=%d err=%v", n, err)
		}
	}
	ctx := context.Background()
	machine, err := NewKVMARM64Machine(ctx, KVMARM64MachineConfig{
		RAM: []KVMRAMRegion{{GPA: 0, Data: ram}}, RemappableRAM: owner, VPs: 1,
		Distributor: 0x8000000, Redistributor: 0x80a0000, SynICVector: 0x51, SynICPPI: 18,
		Interrupt: func(tid int) error { return syscall.Tgkill(syscall.Getpid(), tid, syscall.SIGURG) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := machine.Close(); err != nil {
			t.Error(err)
		}
	}()
	synicOverlay, err := newKVMSynICOverlay(ctx, machine.Memory, machine.Quiescer, owner)
	if err != nil {
		t.Fatal(err)
	}
	const code, source, output, mmio = 0x10000, 0x2000, 0x3000, 0x10000000
	// Load the source, copy it to RAM, increment the source, then exit by
	// writing to an unmapped address. These are project-authored instructions.
	instructions := []uint32{0xb9400020, 0xb9000040, 0x11000403, 0xb9000023, 0xb9000080}
	for block := 0; block < 3; block++ {
		for i, instruction := range instructions {
			binary.LittleEndian.PutUint32(ram[code+(block*len(instructions)+i)*4:], instruction)
		}
	}
	_, run, err := machine.VCPUAccess(0)
	if err != nil {
		t.Fatal(err)
	}
	state := KVMARM64BootState{PC: code, PSTATE: 5}
	state.X[1], state.X[2], state.X[4] = source, output, mmio
	if err := machine.SetBootState(0, state); err != nil {
		t.Fatal(err)
	}
	guestReadWrite := func(want uint32) {
		t.Helper()
		if err := machine.VCPUs[0].Run(ctx, machine.Quiescer); err != nil {
			t.Fatal(err)
		}
		if reason := binary.LittleEndian.Uint32(run[8:]); reason != 6 {
			t.Fatalf("unexpected KVM exit: %d", reason)
		}
		if got := binary.LittleEndian.Uint32(ram[output:]); got != want {
			t.Fatalf("guest read %#x, want %#x", got, want)
		}
	}
	writeBacking(backingFD, source, 0x11223344)
	guestReadWrite(0x11223344)
	if got := readBacking(backingFD, source); got != 0x11223345 {
		t.Fatalf("original backing write: %#x", got)
	}
	if err := synicOverlay.SetSynICPages(0, 0, 0, source, 0); err != nil {
		t.Fatal(err)
	}
	overlayFD, err := unix.Dup(owner.overlays[source])
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(overlayFD)
	writeBacking(overlayFD, 0, 0x88776655)
	guestReadWrite(0x88776655)
	if got := readBacking(overlayFD, 0); got != 0x88776656 {
		t.Fatalf("overlay write: %#x", got)
	}
	if got := readBacking(backingFD, source); got != 0x11223345 {
		t.Fatalf("hidden backing changed: %#x", got)
	}
	if err := machine.Memory.Store32(source, 0xaabbccdd); err != nil {
		t.Fatal(err)
	}
	if got := readBacking(overlayFD, 0); got != 0xaabbccdd {
		t.Fatalf("host callback did not write overlay: %#x", got)
	}
	if err := synicOverlay.SetSynICPages(0, source, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	guestReadWrite(0x11223345)
	if got := readBacking(backingFD, source); got != 0x11223346 {
		t.Fatalf("restored backing write: %#x", got)
	}
	if got := readBacking(overlayFD, 0); got != 0xaabbccdd {
		t.Fatalf("hidden overlay changed: %#x", got)
	}
	if got, err := machine.Memory.Load32(source); err != nil || got != 0x11223346 {
		t.Fatalf("host callback did not read restored backing: %#x %v", got, err)
	}
}

func TestKVMARM64RemapQuiescesRunningVP(t *testing.T) {
	if os.Getenv("POUF_TEST_KVM_ARM64") != "1" {
		t.Skip("set POUF_TEST_KVM_ARM64=1")
	}
	if os.Getenv("POUF_TEST_KVM_REMAP_RUNNING_CHILD") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKVMARM64RemapQuiescesRunningVP$", "-test.v")
		cmd.Env = append(os.Environ(), "POUF_TEST_KVM_REMAP_RUNNING_CHILD=1")
		output, err := cmd.CombinedOutput()
		if err != nil || ctx.Err() != nil {
			t.Fatalf("running-vCPU child: %v %v\n%s", err, ctx.Err(), output)
		}
		t.Logf("%s", output)
		return
	}
	if os.Getpagesize() != 4096 {
		t.Skip("the test requires 4 KiB host pages")
	}
	owner, err := NewKVMRemappableRAM(128 << 10)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	ram := owner.Bytes()
	ctx := context.Background()
	machine, err := NewKVMARM64Machine(ctx, KVMARM64MachineConfig{
		RAM: []KVMRAMRegion{{GPA: 0, Data: ram}}, RemappableRAM: owner, VPs: 1,
		Distributor: 0x8000000, Redistributor: 0x80a0000, SynICVector: 0x51, SynICPPI: 18,
		Interrupt: func(tid int) error { return syscall.Tgkill(syscall.Getpid(), tid, syscall.SIGURG) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer machine.Close()
	overlay, err := newKVMSynICOverlay(ctx, machine.Memory, machine.Quiescer, owner)
	if err != nil {
		t.Fatal(err)
	}
	const code = 0x10000
	binary.LittleEndian.PutUint32(ram[code:], 0x14000000) // branch to itself
	if err := machine.SetBootState(0, KVMARM64BootState{PC: code, PSTATE: 5}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- machine.VCPUs[0].Run(ctx, machine.Quiescer) }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		machine.Quiescer.mu.Lock()
		running := machine.Quiescer.running[0]
		machine.Quiescer.mu.Unlock()
		if running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("vCPU did not enter the coordinated run")
		}
		time.Sleep(time.Millisecond)
	}
	realRemap := owner.remap
	remapped := false
	owner.remap = func(page uint64, fd int, offset uint64) error {
		machine.Quiescer.mu.Lock()
		running := machine.Quiescer.running[0]
		machine.Quiescer.mu.Unlock()
		if running {
			return errors.New("remap occurred while vCPU was running")
		}
		remapped = true
		return realRemap(page, fd, offset)
	}
	if err := overlay.SetSynICPages(0, 0, 0, 0x2000, 0); err != nil {
		t.Fatal(err)
	}
	if !remapped {
		t.Fatal("overlay did not remap RAM")
	}
	if err := <-done; err != nil && !errors.Is(err, syscall.EINTR) && !errors.Is(err, ErrVPKicked) {
		t.Fatalf("kicked vCPU: %v", err)
	}
	if err := overlay.SetSynICPages(0, 0x2000, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
}
