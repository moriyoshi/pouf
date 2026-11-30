// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"bytes"
	"errors"
	"testing"
)

func TestMSVMGenerationID(t *testing.T) {
	m := &testRAM{data: make([]byte, 4096)}
	var calls int
	old := [16]byte{1, 2, 3}
	next := [16]byte{9, 8, 7}
	g, err := NewMSVMGenerationID(m, old, func() error {
		calls++
		if !bytes.Equal(m.data[256:272], next[:]) {
			t.Error("notification before update")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.WritePointerLow(256); err != nil {
		t.Fatal(err)
	}
	if m.data[256] != 0 {
		t.Fatal("wrote before both pointer halves")
	}
	if err := g.WritePointerHigh(0); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(m.data[256:272], old[:]) {
		t.Fatal("initial ID not published")
	}
	if err := g.Update(next); err != nil || calls != 1 {
		t.Fatalf("update: %v, notifications %d", err, calls)
	}
	g.Reset()
	clear(m.data[256:272])
	if err := g.WritePointerHigh(0); err != nil {
		t.Fatal(err)
	}
	if m.data[256] != 0 {
		t.Fatal("reset retained pointer")
	}
	if err := g.WritePointerLow(256); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(m.data[256:272], next[:]) {
		t.Fatal("reset lost ID")
	}
	if err := g.WritePointerLow(4090); err == nil {
		t.Fatal("invalid pointer accepted")
	}
	if err := g.Update(old); err == nil || calls != 1 {
		t.Fatalf("failed publication sent notification: %v, %d", err, calls)
	}
}
func TestMSVMGenerationIDNotificationFailure(t *testing.T) {
	m := &testRAM{data: make([]byte, 512)}
	want := errors.New("interrupt failed")
	g, _ := NewMSVMGenerationID(m, [16]byte{}, func() error { return want })
	_ = g.WritePointerLow(32)
	_ = g.WritePointerHigh(0)
	if err := g.Update([16]byte{1}); !errors.Is(err, want) {
		t.Fatalf("notification error: %v", err)
	}
	if _, err := NewMSVMGenerationID(m, [16]byte{}, nil); err == nil {
		t.Fatal("missing notification accepted")
	}
}
