// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

func TestMSVMARM64PeripheralDeadlines(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	mem := &testRAM{data: make([]byte, 4096)}
	nvram, _ := NewMSVMInMemoryNVRAM(mem)
	gen, _ := NewMSVMGenerationID(mem, [16]byte{1}, func() error { return nil })
	wall, _ := NewMSVMClock(mem, clock)
	crypto, _ := NewMSVMCrypto(mem)
	want := errors.New("watchdog expired")
	watchdog, _ := NewMSVMWatchdog(clock, func() error { return want })
	firmware, err := NewMSVMFirmwareMMIO(nvram, gen, wall, crypto, watchdog, func(uint64) error { return nil }, func(uint64) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	irq := false
	second, _ := NewMSVMPL011(MSVMPL011SecondBase, 24_000_000, clock, func(byte) error { return nil }, func(bool) error { return nil })
	console, _ := NewMSVMPL011(MSVMPL011ConsoleBase, 24_000_000, clock, func(byte) error { return nil }, func(v bool) error { irq = v; return nil })
	p, err := NewMSVMARM64Peripherals(firmware, watchdog, second, console)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewMSVMARM64Peripherals(firmware, watchdog, console, second); !errors.Is(err, ErrConfig) {
		t.Fatal("swapped UARTs accepted")
	}
	if _, armed := p.Deadline(); armed {
		t.Fatal("unexpected deadline")
	}
	if err := watchdog.WriteFirmwareWatchdog(0x29, 1); err != nil {
		t.Fatal(err)
	}
	if err := watchdog.WriteFirmwareWatchdog(0x27, 3); err != nil {
		t.Fatal(err)
	}
	var mask [4]byte
	binary.LittleEndian.PutUint32(mask[:], 0x40)
	if err := console.Access(MSVMPL011ConsoleBase+0x38, mask[:], true); err != nil {
		t.Fatal(err)
	}
	if n, err := console.Receive([]byte("x")); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	deadline, armed := p.Deadline()
	if !armed || !deadline.Equal(now.Add(time.Millisecond)) {
		t.Fatalf("serial deadline %v %v", deadline, armed)
	}
	now = deadline
	if err := p.Poll(); err != nil || !irq {
		t.Fatalf("serial timer: %v irq=%v", err, irq)
	}
	deadline, armed = p.Deadline()
	if !armed || !deadline.Equal(now.Add(999*time.Millisecond)) {
		t.Fatalf("watchdog deadline %v %v", deadline, armed)
	}
	now = deadline
	if err := p.Poll(); !errors.Is(err, want) {
		t.Fatalf("watchdog: %v", err)
	}
	if err := p.Poll(); err != nil {
		t.Fatalf("watchdog fired twice: %v", err)
	}
}
