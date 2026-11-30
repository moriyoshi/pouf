// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"pouf/internal/hyperv/vmbus"
)

func TestKVMSynICOverlayLifecycle(t *testing.T) {
	ram := testMappedRAM(t, 16<<10)
	for i := range ram {
		ram[i] = byte(i%251 + 1)
	}
	original := append([]byte(nil), ram...)
	memory, err := NewKVMGuestMemory([]KVMRAMRegion{{GPA: 0, Data: ram}})
	if err != nil {
		t.Fatal(err)
	}
	q, err := NewVPQuiescer([]func() error{func() error { return nil }, func() error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	overlay, err := NewKVMSynICOverlay(context.Background(), memory, q)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	p, err := NewPartition(PartitionConfig{Memory: memory, Injector: &testInjector{}, VPCount: 2, HeartbeatInstance: id, SynICInitiallyEnabled: true, SynICPageOverlay: overlay})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.ConfigurePages(1, 0, 0x1000, 0x2000); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ram[0x1000:0x3000], make([]byte, 8192)) {
		t.Fatal("overlays not zeroed")
	}
	ram[0x1000] = 42
	ram[0x2000] = 43
	if err := overlay.SetSynICPages(1, 0, 0, 0x1000, 0); !errors.Is(err, ErrConfig) {
		t.Fatalf("collision: %v", err)
	}
	if ram[0x1000] != 42 {
		t.Fatal("failed transition modified active overlay")
	}
	if _, err := p.Reset(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ram, original) {
		t.Fatal("reset failed to restore underlying RAM")
	}
	if got, err := p.ReadMSR(2, 0, MSRControl); err != nil || got != 1 {
		t.Fatalf("reset control=%d %v", got, err)
	}
	if err := p.ConfigurePages(2, 1, 0x1000, 0); err != nil {
		t.Fatal(err)
	}
	ram[0x1000] = 99
	if err := p.ConfigurePages(2, 1, 0, 0); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ram, original) {
		t.Fatal("disable failed to restore RAM")
	}
}
