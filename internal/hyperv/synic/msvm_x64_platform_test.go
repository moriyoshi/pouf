// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

func TestMSVMX64VolatilePlatform(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	memory := &testRAM{data: make([]byte, 4096)}
	var finalized uint32
	expired, notified := 0, 0
	wantErr := errors.New("MTRR setup failed")
	fail := false
	cfg := MSVMX64PlatformConfig{
		Memory: memory, Now: func() time.Time { return now }, GenerationID: [16]byte{1},
		GenerationNotify: func() error { notified++; return nil },
		WatchdogExpired:  func() error { expired++; return nil },
		BootFinalize: func(bits uint32) error {
			finalized = bits
			if fail {
				return wantErr
			}
			return nil
		},
		Diagnostics: func(uint64) error { return nil }, EventLog: func(uint64) error { return nil },
	}
	if _, err := NewMSVMX64VolatilePlatform(MSVMX64PlatformConfig{}); !errors.Is(err, ErrConfig) {
		t.Fatalf("incomplete config: %v", err)
	}
	p, err := NewMSVMX64VolatilePlatform(cfg)
	if err != nil {
		t.Fatal(err)
	}
	write := func(reg, value uint32) error {
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], reg)
		if err := p.IO.Access(MSVMFirmwareIOBase, b[:], true); err != nil {
			return err
		}
		binary.LittleEndian.PutUint32(b[:], value)
		return p.IO.Access(MSVMFirmwareIOBase+4, b[:], true)
	}
	if err := write(0x1a, 48); err != nil || finalized != 48 {
		t.Fatalf("boot finalization: %d %v", finalized, err)
	}
	if err := write(0x1a, 31); err == nil || finalized != 48 {
		t.Fatalf("invalid physical width: %v", err)
	}
	fail = true
	if err := write(0x1a, 42); !errors.Is(err, wantErr) {
		t.Fatalf("finalization failure: %v", err)
	}
	fail = false
	if err := write(0x0e, 256); err != nil {
		t.Fatal(err)
	}
	if err := write(0x0f, 0); err != nil || memory.data[256] != 1 {
		t.Fatalf("initial generation: %v", err)
	}
	if err := p.UpdateGenerationID([16]byte{2}); err != nil || memory.data[256] != 2 || notified != 1 {
		t.Fatalf("updated generation: %v", err)
	}
	if err := write(0x29, 1); err != nil {
		t.Fatal(err)
	}
	if err := write(0x27, 3); err != nil {
		t.Fatal(err)
	}
	deadline, armed := p.Deadline()
	if !armed || !deadline.Equal(now.Add(time.Second)) {
		t.Fatalf("watchdog deadline: %v %v", deadline, armed)
	}
	if err := p.Poll(); err != nil || expired != 0 {
		t.Fatalf("early watchdog: %d %v", expired, err)
	}
	now = deadline
	if err := p.Poll(); err != nil || expired != 1 {
		t.Fatalf("watchdog expiry: %d %v", expired, err)
	}
	if err := p.Poll(); err != nil || expired != 1 {
		t.Fatalf("watchdog repeated: %d %v", expired, err)
	}
}
