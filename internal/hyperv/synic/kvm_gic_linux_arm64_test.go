// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"errors"
	"testing"

	"pouf/internal/hyperv/vmbus"
)

// The GIC pending-latch injector can deliver only its configured vector, so a
// partition built on it must reject other unmasked SINT vectors when written.
func TestKVMGICPendingInjectorRejectsOtherSINTVectors(t *testing.T) {
	injector := &KVMGICPendingInjector{vector: 0x12, affinities: []uint32{0}}
	if !injector.CanInject(0x12) || injector.CanInject(0x20) {
		t.Fatal("CanInject does not match the configured vector")
	}
	p, err := NewPartition(PartitionConfig{Memory: &testRAM{data: make([]byte, 64*1024)}, Injector: injector, VPCount: 1, HeartbeatInstance: vmbus.GUID{1}})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 0, MSRSINT0+2, 0x20); !errors.Is(err, ErrConfig) {
		t.Fatalf("undeliverable vector accepted: %v", err)
	}
	if err := p.WriteMSR(1, 0, MSRSINT0+2, 0x12); err != nil {
		t.Fatalf("configured vector rejected: %v", err)
	}
}
