// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"context"
	"errors"
	"testing"

	"pouf/internal/hyperv/vmbus"
)

// This uses the actual KVM RAM and overlay implementation with a constructed
// stopped-machine shell. It does not issue KVM ioctls or run a guest.
func TestKVMARM64HyperVGuardsOverlayGPADLAliases(t *testing.T) {
	ram := testMappedRAM(t, 128*1024)
	memory, err := NewKVMGuestMemory([]KVMRAMRegion{{GPA: 0, Data: ram}})
	if err != nil {
		t.Fatal(err)
	}
	quiescer, err := NewVPQuiescer([]func() error{func() error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	machine := &KVMARM64Machine{
		Memory: memory, Quiescer: quiescer, Injector: &KVMGICPendingInjector{},
		VCPUs: []*KVMVCPU{{}}, vcpuFDs: []int{0}, runMappings: [][]byte{make([]byte, 256)},
	}
	id, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	h, err := NewKVMARM64HyperV(context.Background(), KVMARM64HyperVConfig{
		Machine: machine, HeartbeatInstance: id, Authorize: func(KVMARM64SMCCCTrap) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := h.Close(); err != nil {
			t.Error(err)
		}
	}()
	p := h.partition
	if err := p.WriteMSR(1, 0, MSRMessagePage, 0x8001); err != nil {
		t.Fatal(err)
	}
	for _, payload := range [][]byte{
		msg(vmbus.InitiateContact, 3<<16, 0, 0x3000, 0, 0x4000, 0, 0x5000, 0),
		msg(vmbus.RequestOffers),
	} {
		if status, err := p.PostMessage(1, hypercall(payload)); err != nil || status != vmbus.Success {
			t.Fatalf("VMBus setup: status=%v err=%v", status, err)
		}
	}
	if status, err := p.PostMessage(1, hypercall(testGPADLHeader(100, 8))); err != nil || status != vmbus.InvalidParameter {
		t.Fatalf("overlay accepted as GPADL: status=%v err=%v", status, err)
	}
	if status, err := p.PostMessage(1, hypercall(testGPADLHeader(101, 12))); err != nil || status != vmbus.Success {
		t.Fatalf("ordinary GPADL rejected: status=%v err=%v", status, err)
	}
	if err := p.WriteMSR(1, 0, MSREventPage, 0xc001); !errors.Is(err, ErrConfig) {
		t.Fatalf("GPADL page accepted as overlay: %v", err)
	}
}
