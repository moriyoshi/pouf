// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"errors"
	"testing"

	"pouf/internal/hyperv/vmbus"
)

type cpuidPageOverlay struct{}

func (*cpuidPageOverlay) SetSynICPages(uint32, uint64, uint64, uint64, uint64) error {
	return nil
}

func TestX64CPUIDFeatureDiscovery(t *testing.T) {
	id, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	cfg := PartitionConfig{
		Memory: &testRAM{data: make([]byte, 0x10000)}, Injector: &autoEOIRecorder{},
		VPCount: 2, HeartbeatInstance: id, HypercallOverlay: &overlayFixture{},
		VPAssistOverlay:  &assistFixture{pages: map[uint32]uint64{}, failVP: -1},
		SynICPageOverlay: &cpuidPageOverlay{}, ReferenceCounter: func() (uint64, error) { return 1, nil },
		SyntheticTimers: true,
	}
	for _, tc := range []struct {
		name string
		omit func(*PartitionConfig)
	}{
		{"hypercall", func(c *PartitionConfig) { c.HypercallOverlay = nil; c.SyntheticTimers = false }},
		{"assist", func(c *PartitionConfig) { c.VPAssistOverlay = nil }},
		{"synic pages", func(c *PartitionConfig) { c.SynICPageOverlay = nil }},
		{"auto eoi", func(c *PartitionConfig) { c.Injector = &testInjector{} }},
		{"clock", func(c *PartitionConfig) { c.ReferenceCounter = nil; c.SyntheticTimers = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := cfg
			tc.omit(&c)
			p, err := NewPartition(c)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := p.X64CPUID(1, 0, 0x40000000); !errors.Is(err, ErrConfig) {
				t.Fatalf("missing capability accepted: %v", err)
			}
		})
	}
	p, err := NewPartition(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for leaf, want := range map[uint32][4]uint32{
		0x40000000: {0x40000005, 0x7263694d, 0x666f736f, 0x76482074},
		0x40000001: {0x31237648, 0, 0, 0},
		0x40000002: {17763, 10 << 16, 0, 0},
		0x40000003: {0x66, 0x30, 0, 0},
		0x40000004: {0, ^uint32(0), 0, 0},
		0x40000005: {2, 0, 0, 0},
		0x40000006: {},
	} {
		for vp := uint32(0); vp < 2; vp++ {
			if got, err := p.X64CPUID(1, vp, leaf); err != nil || got != want {
				t.Fatalf("VP%d leaf %#x: %#v %v, want %#v", vp, leaf, got, err, want)
			}
		}
	}
	if _, err := p.X64CPUID(1, 2, 0x40000000); !errors.Is(err, ErrConfig) {
		t.Fatalf("invalid VP: %v", err)
	}
	if _, err := p.Reset(); err != nil {
		t.Fatal(err)
	}
	if _, err := p.X64CPUID(1, 0, 0x40000000); !errors.Is(err, vmbus.ErrStaleGeneration) {
		t.Fatalf("stale generation: %v", err)
	}
	if got, err := p.X64CPUID(2, 0, 0x40000003); err != nil || got[0] != 0x66 {
		t.Fatalf("after reset: %#v %v", got, err)
	}
}
