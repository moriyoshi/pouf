// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

func TestVMClockPauseAndWatchdog(t *testing.T) {
	host := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	start := host
	c, err := NewVMClock(func() time.Time { return host })
	if err != nil {
		t.Fatal(err)
	}
	host = host.Add(time.Hour)
	if got := c.Now(); !got.Equal(start) {
		t.Fatalf("initial pause advanced: %v", got)
	}
	c.Resume()
	c.Resume()
	expired := 0
	w, err := NewMSVMWatchdog(c.Now, func() error { expired++; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := w.WriteFirmwareWatchdog(0x29, 3); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteFirmwareWatchdog(0x27, 3); err != nil {
		t.Fatal(err)
	}
	host = host.Add(time.Second)
	c.Pause()
	c.Pause()
	host = host.Add(2 * time.Hour)
	if got := c.Now(); !got.Equal(start.Add(time.Second)) {
		t.Fatalf("pause advanced: %v", got)
	}
	if err := w.Poll(); err != nil || expired != 0 {
		t.Fatalf("expired during pause: %d %v", expired, err)
	}
	c.Resume()
	host = host.Add(2 * time.Second)
	if err := w.Poll(); err != nil || expired != 1 {
		t.Fatalf("watchdog after resume: %d %v", expired, err)
	}
	if got := c.Now(); !got.Equal(start.Add(3 * time.Second)) {
		t.Fatalf("resumed clock: %v", got)
	}
	if _, err := NewVMClock(nil); !errors.Is(err, ErrConfig) {
		t.Fatalf("nil source: %v", err)
	}
}

func TestVMClockRejectsBackwardsTime(t *testing.T) {
	host := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c, _ := NewVMClock(func() time.Time { return host })
	c.Resume()
	host = host.Add(2 * time.Second)
	last := c.Now()
	host = host.Add(-time.Second)
	if got := c.Now(); !got.Equal(last) {
		t.Fatalf("clock moved backwards: %v", got)
	}
	host = host.Add(1500 * time.Millisecond)
	if got := c.Now(); !got.Equal(last.Add(500 * time.Millisecond)) {
		t.Fatalf("counted time twice: %v", got)
	}
}

func TestVMClockReferenceCounter(t *testing.T) {
	host := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c, _ := NewVMClock(func() time.Time { return host })
	a, err := c.ReferenceCounter()
	if err != nil || a != 0 {
		t.Fatalf("initial count: %d %v", a, err)
	}
	c.Resume()
	b, err := c.ReferenceCounter()
	if err != nil || b <= a {
		t.Fatalf("running count: %d %v", b, err)
	}
	d, err := c.ReferenceCounter()
	if err != nil || d <= b {
		t.Fatalf("coarse clock count: %d %v", d, err)
	}
	c.Pause()
	host = host.Add(time.Hour)
	e, err := c.ReferenceCounter()
	if err != nil || e != d {
		t.Fatalf("paused count: %d %v", e, err)
	}
	c.Resume()
	host = host.Add(time.Microsecond)
	f, err := c.ReferenceCounter()
	if err != nil || f != 10 {
		t.Fatalf("resumed count: %d %v", f, err)
	}
}

// A pinned clock (pouf msvm --clock) starts guest-visible wall time, the
// firmware's EFI GetTime included, at the pinned instant when the VM first
// runs, advances by host elapsed time only while running, and leaves the
// partition reference counter starting at zero.
func TestVMClockAtPinsWallTimeOnly(t *testing.T) {
	host := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	pinned := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	c, err := NewVMClockAt(func() time.Time { return host }, pinned)
	if err != nil {
		t.Fatal(err)
	}
	host = host.Add(time.Minute) // setup before the vCPUs start is not counted
	if got := c.Now(); !got.Equal(pinned) {
		t.Fatalf("paused pinned clock %v", got)
	}
	c.Resume()
	if ticks, err := c.ReferenceCounter(); err != nil || ticks != 0 {
		t.Fatalf("reference counter %d %v", ticks, err)
	}
	host = host.Add(90 * time.Second)
	if got := c.Now(); !got.Equal(pinned.Add(90 * time.Second)) {
		t.Fatalf("running pinned clock %v", got)
	}
	if ticks, err := c.ReferenceCounter(); err != nil || ticks != uint64(90*time.Second/(100*time.Nanosecond)) {
		t.Fatalf("reference counter %d %v", ticks, err)
	}
	m := &testRAM{data: make([]byte, 64)}
	rtc, err := NewMSVMClock(m, c.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := rtc.GetTime(0); err != nil {
		t.Fatal(err)
	}
	if year, month, day, hour, minute, second := binary.LittleEndian.Uint16(m.data[8:]), m.data[10], m.data[11], m.data[12], m.data[13], m.data[14]; year != 2030 || month != 1 || day != 1 || hour != 0 || minute != 1 || second != 30 {
		t.Fatalf("EFI time %d-%d-%d %d:%d:%d", year, month, day, hour, minute, second)
	}
	c.Pause()
	host = host.Add(time.Hour)
	if got := c.Now(); !got.Equal(pinned.Add(90 * time.Second)) {
		t.Fatalf("paused clock advanced %v", got)
	}
	if _, err := NewVMClockAt(nil, pinned); !errors.Is(err, ErrConfig) {
		t.Fatalf("nil source: %v", err)
	}
	if _, err := NewVMClockAt(time.Now, time.Time{}); !errors.Is(err, ErrConfig) {
		t.Fatalf("zero start: %v", err)
	}
}
