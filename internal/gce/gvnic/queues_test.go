// SPDX-License-Identifier: MIT OR Apache-2.0

package gvnic

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestGQIAdminLifecycleAndPacketLoopback(t *testing.T) {
	m := &adminMemory{memory: memory{bytes: make([]byte, 0xc000)}}
	a, err := NewAdminQueue(m, 4, 0x1000)
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := a.EnableGQI(3)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.EnableGQI(3); !errors.Is(err, ErrAdmin) {
		t.Fatal("enabled twice")
	}
	cmd := func(index int, op uint32) []byte {
		dst := m.bytes[0x1000+index*64 : 0x1040+index*64]
		binary.BigEndian.PutUint32(dst, op)
		return dst
	}
	run := func(index int, want uint32) {
		t.Helper()
		if err := a.Doorbell(uint32(index + 1)); err != nil {
			t.Fatal(err)
		}
		if n, err := a.Process(1); n != 1 || err != nil {
			t.Fatalf("cmd %d: %d %v", index, n, err)
		}
		if got := binary.BigEndian.Uint32(m.bytes[0x1004+index*64:]); got != want {
			t.Fatalf("cmd %d status %x want %x", index, got, want)
		}
	}
	binary.BigEndian.PutUint64(m.bytes[0x4000:], 0x9000)
	binary.BigEndian.PutUint64(m.bytes[0x4008:], 0xa000)
	for i := 0; i < 2; i++ {
		b := cmd(i, 3)
		binary.BigEndian.PutUint32(b[8:], uint32(i+1))
		binary.BigEndian.PutUint32(b[12:], 1)
		binary.BigEndian.PutUint64(b[16:], uint64(0x4000+i*8))
		run(i, StatusPassed)
	}
	b := cmd(2, 2)
	binary.BigEndian.PutUint64(b[8:], 0x2000)
	binary.BigEndian.PutUint64(b[16:], 0x3000)
	binary.BigEndian.PutUint32(b[24:], 2)
	binary.BigEndian.PutUint32(b[28:], 2)
	binary.BigEndian.PutUint32(b[32:], 64)
	binary.BigEndian.PutUint32(b[36:], 1)
	b[40] = 2
	run(2, StatusPassed)
	if binary.BigEndian.Uint32(m.bytes[0x3040:]) != 1 {
		t.Fatal("IRQ doorbell index")
	}
	if vector, ok := mgr.IRQVector(1); !ok || vector != 2 {
		t.Fatal("IRQ vector mapping")
	}
	if _, ok := mgr.IRQVector(2); ok {
		t.Fatal("invalid IRQ index accepted")
	}
	b = cmd(3, 5)
	binary.BigEndian.PutUint64(b[16:], 0x5000)
	binary.BigEndian.PutUint64(b[24:], 0x6000)
	binary.BigEndian.PutUint32(b[32:], 1)
	binary.BigEndian.PutUint16(b[48:], 4)
	if err := a.Doorbell(4); err != nil {
		t.Fatal(err)
	}
	m.failAddr = 0x1004 + 3*64
	if n, err := a.Process(1); n != 0 || !errors.Is(err, fault) {
		t.Fatalf("TX status fault %d %v", n, err)
	}
	if mgr.TX() != nil || a.pages.refs[1] != 0 {
		t.Fatal("failed create retained TX queue or page reference")
	}
	m.failAddr = 0
	if n, err := a.Process(1); n != 1 || err != nil {
		t.Fatal("retry TX create", err)
	}
	if mgr.TX() == nil || binary.BigEndian.Uint32(m.bytes[0x5000:]) != GQITXDoorbell {
		t.Fatal("TX queue missing")
	}
	if vector, ok := mgr.TXVector(); !ok || vector != 1 {
		t.Fatal("TX vector")
	}
	b = cmd(4, 6)
	binary.BigEndian.PutUint32(b[20:], 1)
	binary.BigEndian.PutUint64(b[24:], 0x7000)
	binary.BigEndian.PutUint64(b[32:], 0x8000)
	binary.BigEndian.PutUint64(b[40:], 0x8400)
	binary.BigEndian.PutUint32(b[48:], 1) // aliases the active TX QPL
	binary.BigEndian.PutUint16(b[52:], 4)
	binary.BigEndian.PutUint16(b[54:], 2048)
	run(4, StatusInvalid)
	b = cmd(5, 6)
	copy(b[8:], m.bytes[0x1108:0x1140])
	binary.BigEndian.PutUint32(b[48:], 2)
	run(5, StatusPassed)
	if vector, ok := mgr.RXVector(); !ok || vector != 2 {
		t.Fatal("RX vector")
	}
	irq := &irqCapture{}
	if err := mgr.BindInterrupts(irq); err != nil {
		t.Fatal(err)
	}
	for i := uint32(0); i < 2; i++ {
		if err := mgr.InterruptDoorbell(i, IRQACK|IRQEvent); err != nil {
			t.Fatal(err)
		}
	}
	if err := mgr.QueueDoorbell(GQIRXDoorbell, 2, nil); err != nil {
		t.Fatal(err)
	}
	tx := m.bytes[0x6000:0x6010]
	tx[3] = 1
	binary.BigEndian.PutUint16(tx[4:], 5)
	binary.BigEndian.PutUint16(tx[6:], 5)
	copy(m.bytes[0x9000:], "frame")
	sender := &txCapture{}
	if err := mgr.QueueDoorbell(GQITXDoorbell, 1, sender); err != nil {
		t.Fatal(err)
	}
	if len(sender.frames) != 1 {
		t.Fatal("missing TX frame")
	}
	if accepted, err := mgr.Receive(sender.frames[0]); !accepted || err != nil {
		t.Fatalf("RX loopback %v %v", accepted, err)
	}
	if len(irq.vectors) != 2 || irq.vectors[0] != 1 || irq.vectors[1] != 2 {
		t.Fatalf("interrupts %v", irq.vectors)
	}
	if string(m.bytes[0xa002:0xa007]) != "frame" || binary.BigEndian.Uint32(m.bytes[0x2000:]) != 1 {
		t.Fatal("packet or counter mismatch")
	}
	cmd(6, 7)
	mgr.tx[0].pending = true // a masked completion awaits the notification block
	if err := a.Doorbell(7); err != nil {
		t.Fatal(err)
	}
	m.failAddr = 0x1004 + 6*64
	if _, err := a.Process(1); !errors.Is(err, fault) || mgr.TX() == nil || !mgr.tx[0].pending {
		t.Fatal("failed destroy did not restore TX")
	}
	if err := a.pages.Unregister(1); !errors.Is(err, ErrPageListBusy) {
		t.Fatal("failed destroy released QPL")
	}
	m.failAddr = 0
	if n, err := a.Process(1); n != 1 || err != nil {
		t.Fatal("destroy retry", err)
	}
	if mgr.TX() != nil || mgr.tx[0].pending {
		t.Fatal("TX retained")
	}
	cmd(7, 8)
	run(7, StatusPassed) // one posted receive buffer is still unused
	cmd(8, 9)
	run(8, StatusPassed)
	if err := a.pages.Unregister(1); err != nil {
		t.Fatal(err)
	}
	if err := a.pages.Unregister(2); err != nil {
		t.Fatal(err)
	}
}

func TestGQIResourceConfigurationRollback(t *testing.T) {
	m := &adminMemory{memory: memory{bytes: make([]byte, 0x6000)}}
	a, _ := NewAdminQueue(m, 3, 0x1000)
	mgr, _ := a.EnableGQI(3)
	b := m.bytes[0x1000:0x1040]
	binary.BigEndian.PutUint32(b, 2)
	binary.BigEndian.PutUint64(b[8:], 0x2000)
	binary.BigEndian.PutUint64(b[16:], 0x3000)
	binary.BigEndian.PutUint32(b[24:], 2)
	binary.BigEndian.PutUint32(b[28:], 2)
	binary.BigEndian.PutUint32(b[32:], 64)
	binary.BigEndian.PutUint32(b[36:], 1)
	b[40] = 2
	if err := a.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	m.failAddr = 0x1004
	if _, err := a.Process(1); !errors.Is(err, fault) || mgr.resources != nil {
		t.Fatal("resource configuration did not roll back")
	}
	m.failAddr = 0
	if n, err := a.Process(1); n != 1 || err != nil || mgr.resources == nil {
		t.Fatal("configuration retry failed")
	}
	a.Reset()
	if mgr.resources != nil || mgr.TX() != nil || mgr.RX() != nil {
		t.Fatal("reset retained resources")
	}
	if _, ok := mgr.IRQVector(0); ok {
		t.Fatal("reset retained interrupt mapping")
	}
}
