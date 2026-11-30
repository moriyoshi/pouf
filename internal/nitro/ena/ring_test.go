// SPDX-License-Identifier: MIT OR Apache-2.0

package ena

import (
	"errors"
	"testing"
)

func TestRingBoundsAndTransactionalDoorbell(t *testing.T) {
	for _, depth := range []uint16{0, 1, 3, 4097, 8192} {
		if _, err := NewRing(depth); !errors.Is(err, ErrRingSize) {
			t.Fatalf("depth %d: %v", depth, err)
		}
	}
	r, _ := NewRing(4)
	if err := r.Submit(4); err != nil {
		t.Fatal(err)
	}
	if err := r.Submit(5); !errors.Is(err, ErrDoorbell) {
		t.Fatalf("overflow: %v", err)
	}
	for i := uint16(0); i < 4; i++ {
		index, phase, ok := r.Peek()
		if !ok || index != i || !phase || !r.Consume() {
			t.Fatalf("entry %d: %d %v %v", i, index, phase, ok)
		}
	}
	if r.Consume() {
		t.Fatal("consumed unsubmitted entry")
	}
	if err := r.Submit(5); err != nil {
		t.Fatal(err)
	}
	index, phase, ok := r.Peek()
	if !ok || index != 0 || phase {
		t.Fatalf("wrapped entry: %d %v %v", index, phase, ok)
	}
	r.Reset()
	if _, _, ok := r.Peek(); ok {
		t.Fatal("reset retained pending entry")
	}
	if err := r.Submit(1); err != nil {
		t.Fatal(err)
	}
	if index, phase, ok = r.Peek(); !ok || index != 0 || !phase {
		t.Fatal("reset failed to restore initial phase")
	}
}

func TestRingDoorbellCounterWrap(t *testing.T) {
	r, _ := NewRing(8)
	for i := 0; i < 65536; i++ {
		if err := r.Submit(uint16(i + 1)); err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
		index, phase, ok := r.Peek()
		if !ok || index != uint16(i%8) || phase != ((i/8)%2 == 0) {
			t.Fatalf("entry %d: %d %v %v", i, index, phase, ok)
		}
		if !r.Consume() {
			t.Fatal("missing entry")
		}
	}
	if err := r.Submit(1); err != nil {
		t.Fatal(err)
	}
	index, phase, ok := r.Peek()
	if !ok || index != 0 || !phase {
		t.Fatalf("counter wrap: %d %v %v", index, phase, ok)
	}
}
