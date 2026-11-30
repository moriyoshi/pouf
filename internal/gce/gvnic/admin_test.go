// SPDX-License-Identifier: MIT OR Apache-2.0

package gvnic

import (
	"encoding/binary"
	"errors"
	"testing"
)

type adminMemory struct {
	memory
	failStatus bool
	failAddr   uint64
}

func (m *adminMemory) WriteGuest(addr uint64, src []byte) error {
	if m.failStatus || (m.failAddr != 0 && m.failAddr == addr) || addr > uint64(len(m.bytes)) || uint64(len(src)) > uint64(len(m.bytes))-addr {
		return fault
	}
	copy(m.bytes[int(addr):int(addr)+len(src)], src)
	return nil
}

func TestAdminRegisterUnregisterAndFaultRollback(t *testing.T) {
	m := &adminMemory{memory: memory{bytes: make([]byte, 0x5000)}}
	q, err := NewAdminQueue(m, 4, 0x1000)
	if err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint64(m.bytes[0x3000:0x3008], 0x4000)
	cmd := m.bytes[0x1000:0x1040]
	binary.BigEndian.PutUint32(cmd[:4], 3)
	binary.BigEndian.PutUint32(cmd[8:12], 42)
	binary.BigEndian.PutUint32(cmd[12:16], 1)
	binary.BigEndian.PutUint64(cmd[16:24], 0x3000)
	if err := q.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	m.failStatus = true
	if n, err := q.Process(1); n != 0 || !errors.Is(err, fault) {
		t.Fatalf("%d %v", n, err)
	}
	if q.EventCounter() != 0 {
		t.Fatal("event counter advanced")
	}
	if _, err := q.pages.Segments(42, 0, 1); !errors.Is(err, ErrPageListMissing) {
		t.Fatal("failed status committed list")
	}
	m.failStatus = false
	if n, err := q.Process(1); n != 1 || err != nil {
		t.Fatalf("%d %v", n, err)
	}
	if binary.BigEndian.Uint32(cmd[4:8]) != StatusPassed || q.EventCounter() != 1 {
		t.Fatal("registration status")
	}
	cmd = m.bytes[0x1040:0x1080]
	binary.BigEndian.PutUint32(cmd[:4], 4)
	binary.BigEndian.PutUint32(cmd[8:12], 42)
	if err := q.Doorbell(2); err != nil {
		t.Fatal(err)
	}
	m.failStatus = true
	if n, err := q.Process(1); n != 0 || !errors.Is(err, fault) {
		t.Fatalf("%d %v", n, err)
	}
	if _, err := q.pages.Segments(42, 0, 1); err != nil {
		t.Fatal("failed status removed list")
	}
	m.failStatus = false
	if n, err := q.Process(1); n != 1 || err != nil {
		t.Fatalf("%d %v", n, err)
	}
	if binary.BigEndian.Uint32(cmd[4:8]) != StatusPassed {
		t.Fatal("unregister status")
	}
}

func TestAdminCannotUnregisterActivePageList(t *testing.T) {
	m := &adminMemory{memory: memory{bytes: make([]byte, 0x8000)}}
	a, err := NewAdminQueue(m, 4, 0x1000)
	if err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint64(m.bytes[0x3000:], 0x4000)
	if err := a.pages.Register(m, 7, 1, 0x3000); err != nil {
		t.Fatal(err)
	}
	tx, err := NewGQITxQueue(m, a.pages, 7, 0x5000, 0x6000, 4)
	if err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 2; index++ {
		cmd := m.bytes[0x1000+index*64:]
		binary.BigEndian.PutUint32(cmd, 4)
		binary.BigEndian.PutUint32(cmd[8:], 7)
		if err := a.Doorbell(uint32(index + 1)); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Process(1); err != nil {
			t.Fatal(err)
		}
		status := binary.BigEndian.Uint32(cmd[4:])
		if index == 0 {
			if status != StatusPrecondition {
				t.Fatalf("active status %x", status)
			}
			if err := tx.Close(); err != nil {
				t.Fatal(err)
			}
		} else if status != StatusPassed {
			t.Fatalf("close status %x", status)
		}
	}
}

func TestAdminInvalidBoundsAndReset(t *testing.T) {
	m := &adminMemory{memory: memory{bytes: make([]byte, 0x5000)}}
	q, _ := NewAdminQueue(m, 4, 0x1000)
	if err := q.Doorbell(64); !errors.Is(err, ErrAdmin) {
		t.Fatal(err)
	}
	if err := q.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	if n, err := q.Process(64); n != 0 || !errors.Is(err, ErrAdmin) {
		t.Fatalf("%d %v", n, err)
	}
	if n, err := q.Process(1); n != 1 || err != nil {
		t.Fatalf("%d %v", n, err)
	}
	if binary.BigEndian.Uint32(m.bytes[0x1004:0x1008]) != StatusUnimplemented {
		t.Fatal("unknown command")
	}
	q.Reset()
	if q.EventCounter() != 0 {
		t.Fatal("reset")
	}
}

func TestAdminCounterWrapAndBatch(t *testing.T) {
	m := &adminMemory{memory: memory{bytes: make([]byte, 0x5000)}}
	q, _ := NewAdminQueue(m, 4, 0x1000)
	q.head, q.tail = ^uint32(1), ^uint32(1)
	if err := q.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	if n, err := q.Process(2); n != 2 || err != nil {
		t.Fatalf("%d %v", n, err)
	}
	if q.EventCounter() != 0 {
		t.Fatalf("counter=%x", q.EventCounter())
	}
	for _, slot := range []int{62, 63} {
		start := 0x1000 + slot*AdminEntrySize
		if binary.BigEndian.Uint32(m.bytes[start+4:start+8]) != StatusUnimplemented {
			t.Fatalf("slot %d", slot)
		}
	}
	if n, err := q.Process(1); n != 1 || err != nil {
		t.Fatalf("%d %v", n, err)
	}
	if q.EventCounter() != 1 || binary.BigEndian.Uint32(m.bytes[0x1004:0x1008]) != StatusUnimplemented {
		t.Fatal("wrapped slot")
	}
}

func TestDiscoveryDescriptorAndRetry(t *testing.T) {
	m := &adminMemory{memory: memory{bytes: make([]byte, 0x5000)}}
	q, _ := NewAdminQueue(m, 128, 0x1000)
	if err := q.EnableDiscovery([6]byte{}); !errors.Is(err, ErrAdmin) {
		t.Fatal(err)
	}
	mac := [6]byte{2, 0, 0, 0, 0, 9}
	if err := q.EnableDiscovery(mac); err != nil {
		t.Fatal(err)
	}
	cmd := m.bytes[0x1000:0x1040]
	binary.BigEndian.PutUint32(cmd[:4], 1)
	binary.BigEndian.PutUint64(cmd[8:16], 0x3000)
	binary.BigEndian.PutUint32(cmd[16:20], 1)
	binary.BigEndian.PutUint32(cmd[20:24], 4096)
	if err := q.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	m.failAddr = 0x1004
	if n, err := q.Process(1); n != 0 || !errors.Is(err, fault) {
		t.Fatalf("%d %v", n, err)
	}
	if q.EventCounter() != 0 {
		t.Fatal("published event after failed status")
	}
	m.failAddr = 0
	if n, err := q.Process(1); n != 1 || err != nil {
		t.Fatalf("%d %v", n, err)
	}
	desc := m.bytes[0x3000:0x3028]
	if binary.BigEndian.Uint32(cmd[4:8]) != StatusPassed || binary.BigEndian.Uint64(desc[:8]) != 128 ||
		binary.BigEndian.Uint16(desc[10:12]) != 256 || binary.BigEndian.Uint16(desc[16:18]) != 1500 ||
		binary.BigEndian.Uint16(desc[22:24]) != 64 ||
		string(desc[24:30]) != string(mac[:]) || binary.BigEndian.Uint16(desc[32:34]) != 40 {
		t.Fatalf("%x", desc)
	}
	cmd = m.bytes[0x1040:0x1080]
	binary.BigEndian.PutUint32(cmd[:4], 1)
	binary.BigEndian.PutUint64(cmd[8:16], 0x1000)
	binary.BigEndian.PutUint32(cmd[16:20], 1)
	binary.BigEndian.PutUint32(cmd[20:24], 4096)
	if err := q.Doorbell(2); err != nil {
		t.Fatal(err)
	}
	if n, err := q.Process(1); n != 1 || err != nil {
		t.Fatalf("%d %v", n, err)
	}
	if binary.BigEndian.Uint32(cmd[4:8]) != StatusInvalid {
		t.Fatal("admin ring alias accepted")
	}
}

func TestDiscoveryReceivePagesCoverRing(t *testing.T) {
	m := &adminMemory{memory: memory{bytes: make([]byte, 0x2000)}}
	q, _ := NewAdminQueue(m, 4096, 0x1000)
	if err := q.EnableDiscovery([6]byte{2, 0, 0, 0, 0, 7}); err != nil {
		t.Fatal(err)
	}
	desc := q.deviceDescription()
	if binary.BigEndian.Uint16(desc[22:24]) != binary.BigEndian.Uint16(desc[12:14]) {
		t.Fatal("receive page list does not cover the ring")
	}
}
