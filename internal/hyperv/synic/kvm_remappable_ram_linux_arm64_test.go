// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"context"
	"errors"
	"os"
	"syscall"
	"testing"

	"pouf/internal/hyperv/vmbus"
)

func TestKVMRemappableRAMTransitionsAndRollback(t *testing.T) {
	if os.Getpagesize() != pageSize {
		t.Skip("requires 4 KiB host pages")
	}
	r, err := NewKVMRemappableRAM(4 * pageSize)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := r.Close(); err != nil {
			t.Error(err)
		}
	}()
	ram := r.Bytes()
	ram[pageSize], ram[2*pageSize] = 0x11, 0x22
	if err := r.replacePages(map[uint64]bool{pageSize: true}); err != nil {
		t.Fatal(err)
	}
	if ram[pageSize] != 0 || ram[2*pageSize] != 0x22 {
		t.Fatal("overlay was not independently zeroed")
	}
	ram[pageSize] = 0xaa
	// Replacing a live overlay creates a fresh page, but retains the original
	// guest RAM behind it for the eventual removal.
	if err := r.replacePages(map[uint64]bool{pageSize: true, 2 * pageSize: true}); err != nil {
		t.Fatal(err)
	}
	if ram[pageSize] != 0 || ram[2*pageSize] != 0 {
		t.Fatal("replacement did not create fresh overlays")
	}
	ram[pageSize], ram[2*pageSize] = 0xbb, 0xcc
	if err := r.replacePages(map[uint64]bool{pageSize: false, 2 * pageSize: false}); err != nil {
		t.Fatal(err)
	}
	if ram[pageSize] != 0x11 || ram[2*pageSize] != 0x22 {
		t.Fatal("underlying RAM was not restored")
	}
	if err := r.replacePages(map[uint64]bool{pageSize: false}); !errors.Is(err, ErrConfig) {
		t.Fatalf("removing missing overlay: %v", err)
	}
	if err := r.replacePages(map[uint64]bool{uint64(len(ram)): true}); !errors.Is(err, ErrConfig) {
		t.Fatalf("out-of-range overlay: %v", err)
	}
	realRemap := r.remap
	calls := 0
	r.remap = func(page uint64, fd int, offset uint64) error {
		calls++
		if calls == 2 {
			return syscall.EIO
		}
		return realRemap(page, fd, offset)
	}
	if err := r.replacePages(map[uint64]bool{pageSize: true, 2 * pageSize: true}); !errors.Is(err, syscall.EIO) || errors.Is(err, ErrKVMRemapUnrecoverable) {
		t.Fatalf("recoverable remap failure: %v", err)
	}
	if ram[pageSize] != 0x11 || ram[2*pageSize] != 0x22 || len(r.overlays) != 0 {
		t.Fatal("failed transition did not restore both original mappings")
	}
	r.remap = realRemap
	if err := r.replacePages(map[uint64]bool{pageSize: true}); err != nil {
		t.Fatalf("owner unusable after successful rollback: %v", err)
	}
}

func TestKVMRemappedSynICOverlayAndFailureContainment(t *testing.T) {
	if os.Getpagesize() != pageSize {
		t.Skip("requires 4 KiB host pages")
	}
	r, err := NewKVMRemappableRAM(8 * pageSize)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ram := r.Bytes()
	ram[pageSize], ram[2*pageSize] = 0x11, 0x22
	memory, err := NewKVMGuestMemory([]KVMRAMRegion{{GPA: 0, Data: ram}})
	if err != nil {
		t.Fatal(err)
	}
	q, err := NewVPQuiescer([]func() error{func() error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	o, err := newKVMSynICOverlay(context.Background(), memory, q, r)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	p, err := NewPartition(PartitionConfig{Memory: memory, Injector: &testInjector{}, VPCount: 1, HeartbeatInstance: id, SynICPageOverlay: o, RejectGPADLOverlayAliases: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.ConfigurePages(1, 0, pageSize, 2*pageSize); err != nil {
		t.Fatal(err)
	}
	if ram[pageSize] != 0 || ram[2*pageSize] != 0 {
		t.Fatal("new SynIC overlays not zeroed")
	}
	ram[pageSize], ram[2*pageSize] = 0xaa, 0xbb
	if err := o.SetSynICPages(0, pageSize, 2*pageSize, 2*pageSize, pageSize); err != nil {
		t.Fatal(err)
	}
	if ram[pageSize] != 0 || ram[2*pageSize] != 0 {
		t.Fatal("exchanged roles did not receive fresh pages")
	}
	if err := o.SetSynICPages(0, 2*pageSize, pageSize, pageSize, 2*pageSize); err != nil {
		t.Fatal(err)
	}
	if err := p.ConfigurePages(1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	if ram[pageSize] != 0x11 || ram[2*pageSize] != 0x22 {
		t.Fatal("underlying RAM not restored")
	}
	realRemap := r.remap
	calls := 0
	r.remap = func(page uint64, fd int, offset uint64) error {
		calls++
		if calls == 2 {
			return syscall.EIO
		}
		return realRemap(page, fd, offset)
	}
	if err := p.ConfigurePages(1, 0, pageSize, 2*pageSize); !errors.Is(err, syscall.EIO) || errors.Is(err, ErrKVMRemapUnrecoverable) {
		t.Fatalf("expected recoverable transition failure: %v", err)
	}
	if ram[pageSize] != 0x11 || ram[2*pageSize] != 0x22 || len(o.pages) != 0 {
		t.Fatal("recoverable transition changed state")
	}
	if err := q.Run(context.Background(), 0, func() error { return nil }); err != nil {
		t.Fatalf("recoverable failure blocked vCPU: %v", err)
	}
	calls = 0
	r.remap = func(page uint64, fd int, offset uint64) error {
		calls++
		if calls == 2 || calls == 3 {
			return syscall.EIO
		}
		return realRemap(page, fd, offset)
	}
	if err := p.ConfigurePages(1, 0, pageSize, 2*pageSize); !errors.Is(err, ErrKVMRemapUnrecoverable) {
		t.Fatalf("expected fatal rollback failure: %v", err)
	}
	if err := q.Run(context.Background(), 0, func() error { t.Error("poisoned vCPU entered"); return nil }); !errors.Is(err, ErrQuiescerPoisoned) {
		t.Fatalf("poisoned vCPU was not blocked: %v", err)
	}
	checks := []error{memory.Validate(pageSize, 4), memory.Read(pageSize, make([]byte, 4)), memory.Write(pageSize, make([]byte, 4)), memory.Store32(pageSize, 1)}
	_, loadErr := memory.Load32(pageSize)
	_, orErr := memory.Or32(pageSize, 1)
	checks = append(checks, loadErr, orErr)
	for _, err := range checks {
		if !errors.Is(err, ErrKVMRemapUnrecoverable) {
			t.Fatalf("guest memory access after failed rollback: %v", err)
		}
	}
}

func TestKVMRemappableRAMFailedRollbackPoisonsOwner(t *testing.T) {
	if os.Getpagesize() != pageSize {
		t.Skip("requires 4 KiB host pages")
	}
	r, err := NewKVMRemappableRAM(4 * pageSize)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	realRemap := r.remap
	calls := 0
	r.remap = func(page uint64, fd int, offset uint64) error {
		calls++
		if calls == 2 || calls == 3 {
			return syscall.EIO
		}
		return realRemap(page, fd, offset)
	}
	if err := r.replacePages(map[uint64]bool{pageSize: true, 2 * pageSize: true}); !errors.Is(err, ErrKVMRemapUnrecoverable) {
		t.Fatalf("rollback failure not reported: %v", err)
	}
	if err := r.replacePages(map[uint64]bool{3 * pageSize: true}); !errors.Is(err, ErrKVMRemapUnrecoverable) {
		t.Fatalf("poisoned owner accepted another transition: %v", err)
	}
}

func TestKVMRemappableRAMRejectsMismatchedMemory(t *testing.T) {
	if os.Getpagesize() != pageSize {
		t.Skip("requires 4 KiB host pages")
	}
	r, err := NewKVMRemappableRAM(2 * pageSize)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	other := testMappedRAM(t, 2*pageSize)
	memory, err := NewKVMGuestMemory([]KVMRAMRegion{{GPA: 0, Data: other}})
	if err != nil {
		t.Fatal(err)
	}
	q, err := NewVPQuiescer([]func() error{func() error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newKVMSynICOverlay(context.Background(), memory, q, r); !errors.Is(err, ErrConfig) {
		t.Fatalf("overlay accepted a different RAM mapping: %v", err)
	}
	if _, err := NewKVMARM64Machine(context.Background(), KVMARM64MachineConfig{
		RAM: []KVMRAMRegion{{GPA: 0, Data: other}}, RemappableRAM: r, VPs: 1,
		Distributor: 0x8000000, Redistributor: 0x80a0000, SynICVector: 0x51, SynICPPI: 18,
		Interrupt: func(int) error { return nil },
	}); !errors.Is(err, ErrConfig) {
		t.Fatalf("machine accepted a different RAM mapping: %v", err)
	}
}
