// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

func TestMSVMARM64VolatilePlatform(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	mem := &testRAM{data: make([]byte, 4096)}
	var sent []uint64
	var irq uint32
	notified := 0
	c := MSVMARM64PlatformConfig{
		Memory: mem, Now: func() time.Time { return now }, GenerationID: [16]byte{1},
		GenerationNotify: func() error { notified++; return nil }, WatchdogExpired: func() error { return nil },
		SerialTransmit: func(base uint64, b byte) error { sent = append(sent, base+uint64(b)); return nil },
		SerialInterrupt: func(i uint32, level bool) error {
			if level {
				irq = i
			}
			return nil
		},
		Diagnostics: func(uint64) error { return nil }, EventLog: func(uint64) error { return nil },
	}
	if _, err := NewMSVMARM64VolatilePlatform(MSVMARM64PlatformConfig{}); !errors.Is(err, ErrConfig) {
		t.Fatalf("incomplete config: %v", err)
	}
	p, err := NewMSVMARM64VolatilePlatform(c)
	if err != nil {
		t.Fatal(err)
	}
	write := func(addr uint64, value uint32) {
		t.Helper()
		run := make([]byte, 53)
		binary.LittleEndian.PutUint32(run[8:], 6)
		binary.LittleEndian.PutUint64(run[32:], addr)
		binary.LittleEndian.PutUint32(run[40:], value)
		binary.LittleEndian.PutUint32(run[48:], 4)
		run[52] = 1
		if ok, err := p.Peripherals.MMIOBus().Dispatch(run); !ok || err != nil {
			t.Fatalf("MMIO %#x: %v %v", addr, ok, err)
		}
	}
	write(MSVMPL011SecondBase, 'A')
	write(MSVMPL011ConsoleBase, 'B')
	if len(sent) != 2 || sent[0] != MSVMPL011SecondBase+'A' || sent[1] != MSVMPL011ConsoleBase+'B' {
		t.Fatalf("UART routing: %v", sent)
	}
	write(MSVMPL011ConsoleBase+0x38, 0x40)
	if n, err := p.ReceiveSerial(MSVMPL011ConsoleBase, []byte("x")); n != 1 || err != nil {
		t.Fatalf("serial input: %d %v", n, err)
	}
	now = now.Add(time.Millisecond)
	if err := p.Peripherals.Poll(); err != nil || irq != MSVMPL011ConsoleInterrupt {
		t.Fatalf("serial IRQ %d: %v", irq, err)
	}
	if _, err := p.ReceiveSerial(0, nil); !errors.Is(err, ErrConfig) {
		t.Fatalf("unknown serial port: %v", err)
	}
	write(MSVMFirmwareMMIOBase, 0x0e)
	write(MSVMFirmwareMMIOBase+4, 256)
	write(MSVMFirmwareMMIOBase, 0x0f)
	write(MSVMFirmwareMMIOBase+4, 0)
	if err := p.UpdateGenerationID([16]byte{42}); err != nil || mem.data[256] != 42 || notified != 1 {
		t.Fatalf("generation ID: %d %d %v", mem.data[256], notified, err)
	}
}
