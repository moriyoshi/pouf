// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

func TestMSVMFirmwareIO(t *testing.T) {
	memory := &testRAM{data: make([]byte, 4096)}
	nvram, _ := NewMSVMInMemoryNVRAM(memory)
	generation, _ := NewMSVMGenerationID(memory, [16]byte{42}, func() error { return nil })
	clock, _ := NewMSVMClock(memory, func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) })
	crypto, _ := NewMSVMCrypto(memory)
	watchdog := &testFirmwareWatchdog{}
	firmware, err := NewMSVMFirmwareMMIO(nvram, generation, clock, crypto, watchdog, func(uint64) error { return nil }, func(uint64) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewMSVMFirmwareIO(nil); !errors.Is(err, ErrConfig) {
		t.Fatalf("nil firmware: %v", err)
	}
	port, err := NewMSVMFirmwareIO(firmware)
	if err != nil {
		t.Fatal(err)
	}
	write := func(addr uint16, value uint32) {
		t.Helper()
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], value)
		if err := port.Access(addr, b[:], true); err != nil {
			t.Fatal(err)
		}
	}
	write(MSVMFirmwareIOBase, 0x0e)
	write(MSVMFirmwareIOBase+4, 256)
	write(MSVMFirmwareIOBase, 0x0f)
	write(MSVMFirmwareIOBase+4, 0)
	if memory.data[256] != 42 {
		t.Fatal("generation ID was not written")
	}
	write(MSVMFirmwareIOBase, 0x34)
	write(MSVMFirmwareIOBase+4, 512)
	if binary.LittleEndian.Uint16(memory.data[520:]) != 2026 {
		t.Fatal("clock response missing")
	}
	write(MSVMFirmwareIOBase, 0x27)
	write(MSVMFirmwareIOBase+4, 7)
	var b [4]byte
	if err := port.Access(MSVMFirmwareIOBase+4, b[:], false); err != nil || binary.LittleEndian.Uint32(b[:]) != 7 {
		t.Fatalf("watchdog read: %x %v", b, err)
	}
	if err := port.Access(MSVMFirmwareIOBase+1, b[:], true); err == nil {
		t.Fatal("misaligned port accepted")
	}
	if err := port.Access(MSVMFirmwareIOBase, b[:2], true); err == nil {
		t.Fatal("narrow access accepted")
	}
	if err := port.Access(MSVMFirmwareIOBase+4, b[:], false); err != nil || binary.LittleEndian.Uint32(b[:]) != 7 {
		t.Fatal("invalid access changed selector")
	}
	watchdog.err = errors.New("watchdog failure")
	if err := port.Access(MSVMFirmwareIOBase+4, b[:], false); !errors.Is(err, watchdog.err) {
		t.Fatalf("watchdog error not propagated: %v", err)
	}
	watchdog.err = nil
	write(MSVMFirmwareIOBase, 0xffff)
	if err := port.Access(MSVMFirmwareIOBase+4, b[:], false); err == nil {
		t.Fatal("unknown read accepted")
	}
}
