// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

type testFirmwareWatchdog struct {
	reg, value uint32
	err        error
}

func (w *testFirmwareWatchdog) ReadFirmwareWatchdog(reg uint32) (uint32, error) {
	w.reg = reg
	return w.value, w.err
}
func (w *testFirmwareWatchdog) WriteFirmwareWatchdog(reg, value uint32) error {
	w.reg, w.value = reg, value
	return w.err
}
func TestMSVMFirmwareMMIODispatch(t *testing.T) {
	m := &testRAM{data: make([]byte, 4096)}
	n, _ := NewMSVMInMemoryNVRAM(m)
	id := [16]byte{42}
	g, _ := NewMSVMGenerationID(m, id, func() error { return nil })
	c, _ := NewMSVMClock(m, func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) })
	crypto, _ := NewMSVMCrypto(m)
	w := &testFirmwareWatchdog{}
	var diagnostics, eventGPA uint64
	f, err := NewMSVMFirmwareMMIO(n, g, c, crypto, w, func(gpa uint64) error { diagnostics = gpa; return nil }, func(gpa uint64) error { eventGPA = gpa; return nil })
	if err != nil {
		t.Fatal(err)
	}
	selectReg := func(reg uint32) {
		t.Helper()
		p := make([]byte, 4)
		binary.LittleEndian.PutUint32(p, reg)
		if err := f.Access(MSVMFirmwareMMIOBase, p, true); err != nil {
			t.Fatal(err)
		}
	}
	write := func(value uint32) error {
		p := make([]byte, 4)
		binary.LittleEndian.PutUint32(p, value)
		return f.Access(MSVMFirmwareMMIOBase+4, p, true)
	}
	read := func() (uint32, error) {
		p := make([]byte, 4)
		err := f.Access(MSVMFirmwareMMIOBase+4, p, false)
		return binary.LittleEndian.Uint32(p), err
	}
	selectReg(0x0e)
	if err := write(256); err != nil {
		t.Fatal(err)
	}
	selectReg(0x0f)
	if err := write(0); err != nil || m.data[256] != 42 {
		t.Fatalf("generation ID: %v", err)
	}
	selectReg(0x34)
	if err := write(512); err != nil || binary.LittleEndian.Uint16(m.data[520:]) != 2026 {
		t.Fatalf("clock: %v", err)
	}
	selectReg(0x2b)
	_ = write(123)
	selectReg(0x2c)
	if err := write(0); err != nil || diagnostics != 123 {
		t.Fatalf("diagnostics: %d %v", diagnostics, err)
	}
	selectReg(0x30)
	if err := write(321); err != nil || eventGPA != 321 {
		t.Fatalf("event log: %d %v", eventGPA, err)
	}
	selectReg(0x27)
	if err := write(7); err != nil || w.reg != 0x27 || w.value != 7 {
		t.Fatalf("watchdog write: %v", err)
	}
	if v, err := read(); err != nil || v != 7 {
		t.Fatalf("watchdog read: %d %v", v, err)
	}
	w.err = errors.New("watchdog error")
	if err := write(8); !errors.Is(err, w.err) {
		t.Fatal("missing watchdog error")
	}
	selectReg(0x37)
	if v, err := read(); err != nil || v != 0 {
		t.Fatalf("NFIT size: %d %v", v, err)
	}
	selectReg(0xffff)
	if err := write(0); err == nil {
		t.Fatal("unknown write accepted")
	}
	if _, err := read(); err == nil {
		t.Fatal("unknown read accepted")
	}
	if err := f.Access(MSVMFirmwareMMIOBase+1, make([]byte, 4), true); err == nil {
		t.Fatal("unaligned register accepted")
	}
	if err := f.Access(MSVMFirmwareMMIOBase, make([]byte, 2), false); err == nil {
		t.Fatal("wrong access size accepted")
	}
}
