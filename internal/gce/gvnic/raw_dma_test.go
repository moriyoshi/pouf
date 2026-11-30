// SPDX-License-Identifier: MIT OR Apache-2.0

package gvnic

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestRawGQIQueuesDMAAndRetry(t *testing.T) {
	mem := &adminMemory{memory: memory{bytes: make([]byte, 0xc000)}}
	a, _ := NewAdminQueue(mem, 4, 0x1000)
	m, _ := a.EnableGQI(3)
	run := func(cmd []byte, want uint32) {
		t.Helper()
		status, _, _, err := m.prepare(cmd)
		if err != nil || status != want {
			t.Fatalf("command %d: status %x err %v", binary.BigEndian.Uint32(cmd), status, err)
		}
	}
	cmd := make([]byte, 64)
	binary.BigEndian.PutUint32(cmd, 2)
	binary.BigEndian.PutUint64(cmd[8:], 0x2000)
	binary.BigEndian.PutUint64(cmd[16:], 0x3000)
	binary.BigEndian.PutUint32(cmd[24:], 2)
	binary.BigEndian.PutUint32(cmd[28:], 2)
	binary.BigEndian.PutUint32(cmd[32:], 64)
	binary.BigEndian.PutUint32(cmd[36:], 1)
	cmd[40] = 1
	run(cmd, StatusPassed)
	tx := make([]byte, 64)
	binary.BigEndian.PutUint32(tx, 5)
	binary.BigEndian.PutUint64(tx[16:], 0x5000)
	binary.BigEndian.PutUint64(tx[24:], 0x6000)
	binary.BigEndian.PutUint32(tx[32:], RawAddressingID)
	binary.BigEndian.PutUint16(tx[48:], 4)
	run(tx, StatusPassed)
	rx := make([]byte, 64)
	binary.BigEndian.PutUint32(rx, 6)
	binary.BigEndian.PutUint32(rx[20:], 1)
	binary.BigEndian.PutUint64(rx[24:], 0x7000)
	binary.BigEndian.PutUint64(rx[32:], 0x8000)
	binary.BigEndian.PutUint64(rx[40:], 0x8400)
	binary.BigEndian.PutUint32(rx[48:], RawAddressingID)
	binary.BigEndian.PutUint16(rx[52:], 4)
	binary.BigEndian.PutUint16(rx[54:], 64)
	run(rx, StatusPassed)
	desc := mem.bytes[0x6000:0x6010]
	desc[3] = 1
	binary.BigEndian.PutUint16(desc[4:], 5)
	binary.BigEndian.PutUint16(desc[6:], 5)
	binary.BigEndian.PutUint64(desc[8:], 0x8000) // another queue's descriptor ring
	if err := m.TX().Doorbell(1); err != nil {
		t.Fatal(err)
	}
	sender := &txCapture{}
	if _, err := m.TX().Transmit(sender, 1522); !errors.Is(err, ErrDescriptor) {
		t.Fatal("TX ring alias accepted", err)
	}
	binary.BigEndian.PutUint64(desc[8:], 0xa000)
	copy(mem.bytes[0xa000:], "frame")
	if ok, err := m.TX().Transmit(sender, 1522); !ok || err != nil || len(sender.frames) != 1 {
		t.Fatalf("raw TX: %v %v", ok, err)
	}
	binary.BigEndian.PutUint64(mem.bytes[0x8400:], 0x1000) // admin ring
	if err := m.RX().Doorbell(1); err != nil {
		t.Fatal(err)
	}
	if ok, err := m.RX().Receive(sender.frames[0]); ok || !errors.Is(err, ErrDescriptor) {
		t.Fatal("RX admin alias accepted", err)
	}
	binary.BigEndian.PutUint64(mem.bytes[0x8400:], 0x9000)
	mem.failAddr = 0x9000
	if ok, err := m.RX().Receive(sender.frames[0]); !ok || !errors.Is(err, fault) {
		t.Fatalf("raw RX retry: %v %v", ok, err)
	}
	if m.freeRanges([]guestRange{{0x9000, 64}}) {
		t.Fatal("pending raw RX buffer not reserved")
	}
	mem.failAddr = 0
	if err := m.RX().Flush(); err != nil {
		t.Fatal(err)
	}
	if string(mem.bytes[0x9002:0x9007]) != "frame" || !m.freeRanges([]guestRange{{0x9000, 64}}) {
		t.Fatal("raw RX result or reservation")
	}
	m.reset()
	a.pages.Reset()
	if m.TX() != nil || m.RX() != nil {
		t.Fatal("reset retained raw queues")
	}
}

func TestRawQPLModeMismatch(t *testing.T) {
	mem := &adminMemory{memory: memory{bytes: make([]byte, 0xa000)}}
	a, _ := NewAdminQueue(mem, 4, 0x1000)
	m, _ := a.EnableGQI(3)
	m.resources = &gqiResources{raw: false, numIRQs: 2}
	cmd := make([]byte, 64)
	binary.BigEndian.PutUint32(cmd, 5)
	binary.BigEndian.PutUint64(cmd[16:], 0x5000)
	binary.BigEndian.PutUint64(cmd[24:], 0x6000)
	binary.BigEndian.PutUint32(cmd[32:], RawAddressingID)
	binary.BigEndian.PutUint16(cmd[48:], 4)
	if s, _, _, _ := m.prepare(cmd); s != StatusInvalid {
		t.Fatal("raw queue accepted in QPL mode")
	}
	m.resources.raw = true
	binary.BigEndian.PutUint32(cmd[32:], 1)
	if s, _, _, _ := m.prepare(cmd); s != StatusInvalid {
		t.Fatal("QPL queue accepted in raw mode")
	}
}
