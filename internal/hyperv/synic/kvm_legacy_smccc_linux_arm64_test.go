// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestLegacySMCCCRejectsUnfilteredCalls(t *testing.T) {
	for _, id := range []uint64{0, 0x52, 0x1005c, 0x46000001, 0x100000050} {
		if isLegacySMCCCControl(id) {
			t.Fatalf("unfiltered control accepted: %#x", id)
		}
	}
	for _, id := range legacySMCCCControls {
		if !isLegacySMCCCControl(uint64(id)) {
			t.Fatalf("filter missing %#x", id)
		}
	}
	run := make([]byte, 104)
	binary.LittleEndian.PutUint32(run[8:], kvmHypercallExit)
	binary.LittleEndian.PutUint64(run[32:], 0x52)
	if err := HandleKVMARM64LegacySMCCC(0, run, &Partition{}, 1, 0, func(KVMARM64SMCCCTrap) error { return nil }); !errors.Is(err, ErrHypercallInstruction) {
		t.Fatal(err)
	}
	binary.LittleEndian.PutUint64(run[32:], 0x50)
	binary.LittleEndian.PutUint64(run[96:], 1)
	if err := HandleKVMARM64LegacySMCCC(0, run, &Partition{}, 1, 0, func(KVMARM64SMCCCTrap) error { return nil }); !errors.Is(err, ErrHypercallInstruction) {
		t.Fatal(err)
	}
}
