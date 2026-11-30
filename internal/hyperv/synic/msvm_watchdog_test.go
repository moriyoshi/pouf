// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"errors"
	"testing"
	"time"
)

func TestMSVMWatchdog(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	calls := 0
	w, err := NewMSVMWatchdog(func() time.Time { return now }, func() error { calls++; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := w.WriteFirmwareWatchdog(0x29, 3); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteFirmwareWatchdog(0x27, 0x13); err != nil {
		t.Fatal(err)
	}
	deadline, armed := w.Deadline()
	if !armed || !deadline.Equal(now.Add(3*time.Second)) {
		t.Fatal("wrong deadline")
	}
	now = now.Add(2 * time.Second)
	if err := w.Poll(); err != nil || calls != 0 {
		t.Fatal("early expiry")
	}
	now = now.Add(time.Second)
	if err := w.Poll(); err != nil || calls != 1 {
		t.Fatal("missing expiry")
	}
	if err := w.Poll(); err != nil || calls != 1 {
		t.Fatal("duplicate expiry")
	}
	if v, _ := w.ReadFirmwareWatchdog(0x27); v&3 != 0 {
		t.Fatalf("still armed %#x", v)
	}
	if err := w.WriteFirmwareWatchdog(0x27, 0x13); err != nil {
		t.Fatal(err)
	}
	w.Reset()
	if _, armed := w.Deadline(); armed {
		t.Fatal("reset left timer armed")
	}
	if v, _ := w.ReadFirmwareWatchdog(0x29); v != 120 {
		t.Fatal("reset count")
	}
	if err := w.WriteFirmwareWatchdog(0x27, 0x20); err == nil {
		t.Fatal("invalid config accepted")
	}
	if err := w.WriteFirmwareWatchdog(0x28, 1); err == nil {
		t.Fatal("resolution writable")
	}
}
func TestMSVMWatchdogTimeoutError(t *testing.T) {
	now := time.Now()
	want := errors.New("reset failed")
	w, _ := NewMSVMWatchdog(func() time.Time { return now }, func() error { return want })
	_ = w.WriteFirmwareWatchdog(0x29, 1)
	_ = w.WriteFirmwareWatchdog(0x27, 3)
	now = now.Add(time.Second)
	if err := w.Poll(); !errors.Is(err, want) {
		t.Fatalf("missing timeout error: %v", err)
	}
}
