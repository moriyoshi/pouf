// SPDX-License-Identifier: MIT OR Apache-2.0

package nvme

import (
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

const enabledCC = 4<<20 | 6<<16 | 1

type shutdownDisk struct {
	syncs int
	err   error
}

func TestIndependentInterruptVectors(t *testing.T) {
	disk := newTestDisk(t)
	id := testIdentity()
	id.CapacityBytes = 1 << 20
	var delivered []uint32
	r, err := NewRegistersWithBackendVectors(make(ram, 0x10000), id, disk, 3, func(vector uint32) error {
		delivered = append(delivered, vector)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	configureRegisters(t, r, 1<<16|1, 0x1000, 0x2000)
	if err := r.Write(RegINTMS, 4, 6); err != nil {
		t.Fatal(err)
	}
	for _, vector := range []uint32{1, 2, 1, 0} {
		if err := r.raiseVector(vector); err != nil {
			t.Fatal(err)
		}
	}
	if len(delivered) != 1 || delivered[0] != 0 || r.pendingIRQ != 6 {
		t.Fatalf("masked vectors: delivered=%v pending=%x", delivered, r.pendingIRQ)
	}
	if err := r.Write(RegINTMC, 4, 2); err != nil || len(delivered) != 2 || delivered[1] != 1 || r.pendingIRQ != 4 {
		t.Fatalf("unmask vector 1: delivered=%v pending=%x err=%v", delivered, r.pendingIRQ, err)
	}
	if err := r.Write(RegCC, 4, 0); err != nil {
		t.Fatal(err)
	}
	if r.pendingIRQ != 0 || r.interruptMask != 0 {
		t.Fatal("controller reset retained vector state")
	}
	cmd := make([]byte, 64)
	cmd[0] = 5
	binary.LittleEndian.PutUint64(cmd[24:], 0x4000)
	binary.LittleEndian.PutUint32(cmd[40:], 1<<16|1)
	binary.LittleEndian.PutUint32(cmd[44:], 3<<16|3)
	if status, _, _, _ := r.adminCommand(cmd); status != 0x108 {
		t.Fatalf("accepted out-of-range vector: %#x", status)
	}
	binary.LittleEndian.PutUint32(cmd[44:], 2<<16|3)
	if status, _, _, _ := r.adminCommand(cmd); status != 0 {
		t.Fatalf("rejected valid vector: %#x", status)
	}
}

func (*shutdownDisk) ReadAt([]byte, int64) (int, error)  { return 0, io.EOF }
func (*shutdownDisk) WriteAt([]byte, int64) (int, error) { return 0, io.ErrShortWrite }
func (d *shutdownDisk) Sync() error                      { d.syncs++; return d.err }

func TestControllerShutdownAndReset(t *testing.T) {
	for _, shn := range []uint32{1, 2} {
		disk := &shutdownDisk{}
		r, err := NewRegistersWithBackend(make(ram, 0x8000), testIdentity(), disk, nil)
		if err != nil {
			t.Fatal(err)
		}
		configureRegisters(t, r, 1<<16|1, 0x1000, 0x2000)
		cc := uint64(enabledCC | shn<<14)
		if err := r.Write(RegCC, 4, cc); err != nil {
			t.Fatalf("shutdown %d: %v", shn, err)
		}
		wantSyncs := 0
		if shn == 1 {
			wantSyncs = 1
		}
		if status, _ := r.Read(RegCSTS, 4); status != 9 || disk.syncs != wantSyncs {
			t.Fatalf("shutdown %d status=%#x syncs=%d", shn, status, disk.syncs)
		}
		if err := r.Write(RegCC, 4, cc); err != nil || disk.syncs != wantSyncs {
			t.Fatalf("repeated shutdown: syncs=%d err=%v", disk.syncs, err)
		}
		if err := r.Write(RegAdminSQTail, 4, 1); !errors.Is(err, ErrRegister) {
			t.Fatalf("accepted command after shutdown: %v", err)
		}
		if err := r.Write(RegCC, 4, enabledCC); !errors.Is(err, ErrRegister) {
			t.Fatalf("resumed without reset: %v", err)
		}
		if err := r.Write(RegCC, 4, 0); err != nil {
			t.Fatal(err)
		}
		configureRegisters(t, r, 1<<16|1, 0x1000, 0x2000)
		if status, _ := r.Read(RegCSTS, 4); status != 1 {
			t.Fatalf("reset status=%#x", status)
		}
	}
}

func TestControllerShutdownSyncFailure(t *testing.T) {
	disk := &shutdownDisk{err: errMissing}
	r, err := NewRegistersWithBackend(make(ram, 0x8000), testIdentity(), disk, nil)
	if err != nil {
		t.Fatal(err)
	}
	configureRegisters(t, r, 1<<16|1, 0x1000, 0x2000)
	if err := r.Write(RegCC, 4, enabledCC|1<<14); !errors.Is(err, errMissing) {
		t.Fatalf("shutdown sync failure: %v", err)
	}
	if status, _ := r.Read(RegCSTS, 4); status&2 == 0 || status&0x0c == 8 {
		t.Fatalf("failed shutdown reported complete: %#x", status)
	}
}

func configureRegisters(t *testing.T, r *Registers, aqa uint32, sq, cq uint64) {
	t.Helper()
	for _, w := range []struct {
		offset uint32
		width  int
		value  uint64
	}{{RegAQA, 4, uint64(aqa)}, {RegASQ, 8, sq}, {RegACQ, 8, cq}, {RegCC, 4, enabledCC}} {
		if err := r.Write(w.offset, w.width, w.value); err != nil {
			t.Fatalf("register %#x: %v", w.offset, err)
		}
	}
}

func TestRegistersIdentifyBackpressureAndInterrupts(t *testing.T) {
	m := make(ram, 0x8000)
	interrupts := 0
	r, err := NewRegisters(m, testIdentity(), func() error { interrupts++; return nil })
	if err != nil {
		t.Fatal(err)
	}
	cap64, err := r.Read(RegCAP, 8)
	if err != nil {
		t.Fatal(err)
	}
	for _, offset := range []uint32{0x38, 0x3c} {
		if v, err := r.Read(offset, 4); err != nil || v != 0 {
			t.Fatalf("optional register %#x: %#x %v", offset, v, err)
		}
	}
	lo, _ := r.Read(RegCAP, 4)
	hi, _ := r.Read(RegCAP+4, 4)
	if cap64 != lo|hi<<32 || cap64&0xffff != 4095 {
		t.Fatalf("capabilities: %#x %#x %#x", cap64, lo, hi)
	}
	configureRegisters(t, r, 1<<16|3, 0x1000, 0x2000)
	if status, _ := r.Read(RegCSTS, 4); status != 1 {
		t.Fatalf("status %#x", status)
	}
	if err := r.Write(RegASQ, 8, 0x3000); !errors.Is(err, ErrRegister) {
		t.Fatalf("changed active queue: %v", err)
	}
	copy(m[0x1000:], adminIdentify(5, 1, 0, 0x3000))
	copy(m[0x1040:], adminIdentify(6, 0, 1, 0x4000))
	if err := r.Write(RegINTMS, 4, 1); err != nil {
		t.Fatal(err)
	}
	if err := r.Write(RegAdminSQTail, 4, 2); err != nil {
		t.Fatal(err)
	}
	if interrupts != 0 || binary.LittleEndian.Uint16(m[0x200c:]) != 5 || binary.LittleEndian.Uint16(m[0x201c:]) != 0 {
		t.Fatal("mask or completion backpressure failed")
	}
	if err := r.Write(RegAdminCQHead, 4, 1); err != nil {
		t.Fatal(err)
	}
	if interrupts != 0 || binary.LittleEndian.Uint16(m[0x201c:]) != 6 || string(m[0x3004:0x3018]) != "vol0123456789abcdef0" {
		t.Fatal("pending command did not resume")
	}
	if err := r.Write(RegINTMC, 4, 1); err != nil || interrupts != 1 {
		t.Fatalf("unmask: %d %v", interrupts, err)
	}
	if err := r.Write(RegCC, 4, 0); err != nil {
		t.Fatal(err)
	}
	if status, _ := r.Read(RegCSTS, 4); status != 0 {
		t.Fatalf("disable status %#x", status)
	}
	if err := r.Write(RegAdminSQTail, 4, 1); !errors.Is(err, ErrRegister) {
		t.Fatalf("disabled doorbell: %v", err)
	}
	r.Reset()
	if v, _ := r.Read(RegAQA, 4); v != 0 {
		t.Fatalf("reset AQA %#x", v)
	}
}

func TestRegistersInvalidConfigurations(t *testing.T) {
	for _, tc := range []struct {
		name   string
		aqa    uint32
		sq, cq uint64
		cc     uint32
	}{
		{"single-entry", 0, 0x1000, 0x2000, enabledCC},
		{"overlap", 1<<16 | 1, 0x1000, 0x1000, enabledCC},
		{"unsupported-css", 1<<16 | 1, 0x1000, 0x2000, enabledCC | 1<<4},
		{"unsupported-page-size", 1<<16 | 1, 0x1000, 0x2000, enabledCC | 5<<7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := NewRegisters(make(ram, 0x8000), testIdentity(), nil)
			for _, w := range []struct {
				o uint32
				n int
				v uint64
			}{{RegAQA, 4, uint64(tc.aqa)}, {RegASQ, 8, tc.sq}, {RegACQ, 8, tc.cq}} {
				if err := r.Write(w.o, w.n, w.v); err != nil {
					t.Fatal(err)
				}
			}
			if err := r.Write(RegCC, 4, uint64(tc.cc)); err == nil {
				t.Fatal("invalid config accepted")
			}
			if s, _ := r.Read(RegCSTS, 4); s != 2 {
				t.Fatalf("status %#x", s)
			}
			if err := r.Write(RegCC, 4, 0); err != nil {
				t.Fatal(err)
			}
			if s, _ := r.Read(RegCSTS, 4); s != 0 {
				t.Fatalf("reset status %#x", s)
			}
		})
	}
	r, _ := NewRegisters(make(ram, 0x8000), testIdentity(), nil)
	if _, err := r.Read(RegCC, 8); !errors.Is(err, ErrRegister) {
		t.Fatalf("unsupported read: %v", err)
	}
	if err := r.Write(RegAQA+1, 4, 0); !errors.Is(err, ErrRegister) {
		t.Fatalf("unaligned write: %v", err)
	}
}

func TestRegistersDMAFaultIsFatal(t *testing.T) {
	m := failingMemory{ram: make(ram, 0x8000), failWrite: 0x200e}
	r, _ := NewRegisters(m, testIdentity(), nil)
	configureRegisters(t, r, 1<<16|1, 0x1000, 0x2000)
	copy(m.ram[0x1000:], adminIdentify(3, 1, 0, 0x3000))
	if err := r.Write(RegAdminSQTail, 4, 1); !errors.Is(err, errMissing) {
		t.Fatalf("DMA fault: %v", err)
	}
	if status, _ := r.Read(RegCSTS, 4); status&2 == 0 {
		t.Fatalf("fatal bit not set: %#x", status)
	}
	if err := r.Write(RegAdminSQTail, 4, 1); !errors.Is(err, errMissing) {
		t.Fatalf("fault not latched: %v", err)
	}
}
