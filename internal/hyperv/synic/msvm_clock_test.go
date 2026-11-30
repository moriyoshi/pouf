// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"testing"
	"time"
)

func TestMSVMClock(t *testing.T) {
	m := &testRAM{data: make([]byte, 1024)}
	now := time.Date(2026, 11, 19, 12, 1, 2, 123, time.UTC)
	c, err := NewMSVMClock(m, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if err := c.GetTime(32); err != nil {
		t.Fatal(err)
	}
	p := m.data[32:56]
	if binary.LittleEndian.Uint64(p) != 0 || binary.LittleEndian.Uint16(p[8:]) != 2026 || p[10] != 11 || p[11] != 19 || binary.LittleEndian.Uint32(p[16:]) != 123 {
		t.Fatalf("initial clock %x", p)
	}
	binary.LittleEndian.PutUint16(p[8:], 2030)
	p[10] = 2
	p[11] = 28
	p[12] = 10
	p[13] = 20
	p[14] = 30
	binary.LittleEndian.PutUint32(p[16:], 42)
	binary.LittleEndian.PutUint16(p[20:], 2047)
	p[22] = 1
	if err := c.SetTime(32); err != nil || binary.LittleEndian.Uint64(p) != 0 {
		t.Fatalf("set: %v %x", err, p)
	}
	now = now.Add(2 * time.Second)
	if err := c.GetTime(32); err != nil || p[14] != 32 || binary.LittleEndian.Uint16(p[20:]) != 2047 || p[22] != 1 {
		t.Fatalf("elapsed clock: %v %x", err, p)
	}
	p[11] = 30
	if err := c.SetTime(32); err != nil || binary.LittleEndian.Uint64(p) != 1<<63|nvInvalid {
		t.Fatalf("invalid date accepted: %v %x", err, p)
	}
	if err := c.GetTime(32); err != nil || p[11] != 28 {
		t.Fatal("invalid set modified clock")
	}
	if err := c.GetTime(1010); err == nil {
		t.Fatal("invalid guest address accepted")
	}
}
