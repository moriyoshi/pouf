// SPDX-License-Identifier: MIT OR Apache-2.0

package nvme

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestWriteCacheFeatureAcrossQueues(t *testing.T) {
	m := make(ram, 0x10000)
	disk := &discardTestDisk{File: newTestDisk(t), supported: true}
	id := testIdentity()
	id.CapacityBytes = 1 << 20
	r, err := NewRegistersWithBackend(m, id, disk, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctrl, _ := r.identity.IdentifyController()
	if ctrl[525]&1 == 0 {
		t.Fatal("volatile cache not advertised")
	}
	admin := func(op byte, d10, d11 uint32, base uint64) (uint16, uint32, error) {
		t.Helper()
		c := make([]byte, 64)
		c[0] = op
		binary.LittleEndian.PutUint64(c[24:], base)
		binary.LittleEndian.PutUint32(c[40:], d10)
		binary.LittleEndian.PutUint32(c[44:], d11)
		status, result, handled, err := r.adminCommand(c)
		if !handled {
			t.Fatal("unhandled command")
		}
		return status, result, err
	}
	for id := uint32(1); id <= 2; id++ {
		base := uint64(0x3000 + (id-1)*0x2000)
		for _, c := range []struct {
			op  byte
			ptr uint64
			d11 uint32
		}{{5, base + 0x1000, 1}, {1, base, id<<16 | 1}} {
			if status, _, err := admin(c.op, 3<<16|id, c.d11, c.ptr); status != 0 || err != nil {
				t.Fatalf("create queue %d: status=%x err=%v", id, status, err)
			}
		}
	}
	write := func(qid uint16, tail uint16, control uint32) {
		t.Helper()
		q := r.io[qid].queue
		cmd := ioCommand(1, tail, uint64(qid), 1, 0x7000, 0)
		binary.LittleEndian.PutUint32(cmd[48:], control)
		copy(m[q.sqBase+uint64(tail-1)*64:], cmd)
		if n, err := q.Submit(tail, 1); n != 1 || err != nil {
			t.Fatalf("queue %d write: n=%d err=%v", qid, n, err)
		}
	}
	write(1, 1, 0)
	write(2, 1, 0)
	if disk.syncs != 0 {
		t.Fatalf("cached writes synchronized: %d", disk.syncs)
	}
	write(1, 2, 1<<30)
	if disk.syncs != 1 {
		t.Fatal("FUA write was not synchronized")
	}
	if s, _, err := admin(9, 6, 0, 0); s != 0 || err != nil || disk.syncs != 2 {
		t.Fatalf("cache disable: status=%x syncs=%d err=%v", s, disk.syncs, err)
	}
	write(2, 2, 0)
	if disk.syncs != 3 {
		t.Fatal("other queue did not observe cache disable")
	}
	for _, tc := range []struct{ sel, want uint32 }{{0, 0}, {1, 1}, {2, 1}, {3, 4}} {
		if s, value, err := admin(10, 6|tc.sel<<8, 0, 0); s != 0 || value != tc.want || err != nil {
			t.Fatalf("get select %d: status=%x value=%x err=%v", tc.sel, s, value, err)
		}
	}
	if s, _, _ := admin(9, 6|1<<31, 1, 0); s != 0x10d {
		t.Fatalf("saveable status=%x", s)
	}
	if s, _, err := admin(9, 6, 1, 0); s != 0 || err != nil {
		t.Fatal("cache re-enable failed")
	}
	disk.syncErr = errors.New("flush failure")
	if _, _, err := admin(9, 6, 0, 0); !errors.Is(err, disk.syncErr) || !r.writeCacheEnabled {
		t.Fatalf("failed disable changed cache: enabled=%v err=%v", r.writeCacheEnabled, err)
	}
	r.Reset()
	if !r.writeCacheEnabled {
		t.Fatal("reset did not restore default cache setting")
	}
}

func TestGuestCreatesIOQueueAndTransfersDiskData(t *testing.T) {
	m := make(ram, 0x10000)
	disk := newTestDisk(t)
	id := testIdentity()
	id.CapacityBytes = 1 << 20
	interrupts := 0
	r, err := NewRegistersWithBackend(m, id, disk, func() error { interrupts++; return nil })
	if err != nil {
		t.Fatal(err)
	}
	configureRegisters(t, r, 7<<16|7, 0x1000, 0x2000)
	seq := uint16(0)
	admin := func(op byte, d10, d11 uint32, prp uint64, want uint16) {
		t.Helper()
		slot := seq % 8
		c := m[0x1000+int(slot)*64:]
		clear(c[:64])
		c[0] = op
		binary.LittleEndian.PutUint16(c[2:], seq+1)
		binary.LittleEndian.PutUint64(c[24:], prp)
		binary.LittleEndian.PutUint32(c[40:], d10)
		binary.LittleEndian.PutUint32(c[44:], d11)
		next := (seq + 1) % 8
		if err := r.Write(RegAdminSQTail, 4, uint64(next)); err != nil {
			t.Fatalf("admin %#x: %v", op, err)
		}
		entry := m[0x2000+int(slot)*16:]
		phase := uint16(1 - (seq/8)%2)
		status := binary.LittleEndian.Uint16(entry[14:])
		if status != want<<1|phase || binary.LittleEndian.Uint16(entry[12:]) != seq+1 {
			t.Fatalf("admin %#x completion %x want status %#x", op, entry[:16], want)
		}
		if err := r.Write(RegAdminCQHead, 4, uint64(next)); err != nil {
			t.Fatal(err)
		}
		seq++
	}
	admin(9, 7, 0, 0, 0)                      // Set Number of Queues: one pair.
	admin(1, 3<<16|1, 1<<16|1, 0x3000, 0x100) // Missing CQ.
	admin(5, 3<<16|1, 3, 0x4000, 0)
	admin(5, 3<<16|1, 3, 0x4000, 0x101) // Duplicate CQ.
	admin(1, 3<<16|1, 1<<16|1, 0x3000, 0)
	admin(4, 1, 0, 0, 0x10c) // Cannot delete CQ while SQ exists.
	payload := bytes.Repeat([]byte{0x9b}, 512)
	copy(m[0x5000:], payload)
	copy(m[0x3000:], ioCommand(1, 42, 4, 1, 0x5000, 0))
	if err := r.Write(RegAdminSQTail+8, 4, 1); err != nil {
		t.Fatal(err)
	}
	if got := binary.LittleEndian.Uint32(m[0x400c:]); got != 0x1002a {
		t.Fatalf("write completion %#x", got)
	}
	if err := r.Write(RegAdminCQHead+8, 4, 1); err != nil {
		t.Fatal(err)
	}
	copy(m[0x3040:], ioCommand(2, 43, 4, 1, 0x6000, 0))
	if err := r.Write(RegAdminSQTail+8, 4, 2); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(m[0x6000:0x6200], payload) {
		t.Fatal("readback mismatch")
	}
	if interrupts != 8 {
		t.Fatalf("expected admin and I/O interrupts, got %d", interrupts)
	}
	admin(0, 1, 0, 0, 0)
	admin(1, 3<<16|1, 1<<16|1, 0x3000, 0) // Preserve CQ indices on recreation.
	copy(m[0x3000:], ioCommand(2, 44, 4, 1, 0x7000, 0))
	if err := r.Write(RegAdminSQTail+8, 4, 1); err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint16(m[0x402c:]) != 44 || !bytes.Equal(m[0x7000:0x7200], payload) {
		t.Fatal("recreated SQ did not preserve CQ state")
	}
	admin(0, 1, 0, 0, 0)
	admin(4, 1, 0, 0, 0)
	if err := r.Write(RegAdminSQTail+8, 4, 1); err == nil {
		t.Fatal("deleted SQ accepted doorbell")
	}
}

func TestControllerDisableDropsIOQueueState(t *testing.T) {
	m := make(ram, 0x8000)
	id := testIdentity()
	id.CapacityBytes = 1 << 20
	r, err := NewRegistersWithBackend(m, id, newTestDisk(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	configureRegisters(t, r, 3<<16|3, 0x1000, 0x2000)
	create := func(slot int, op byte, base uint64, d11 uint32) {
		t.Helper()
		c := m[0x1000+slot*64:]
		c[0] = op
		binary.LittleEndian.PutUint64(c[24:], base)
		binary.LittleEndian.PutUint32(c[40:], 1<<16|1)
		binary.LittleEndian.PutUint32(c[44:], d11)
		if err := r.Write(RegAdminSQTail, 4, uint64(slot+1)); err != nil {
			t.Fatal(err)
		}
	}
	create(0, 5, 0x4000, 1)
	create(1, 1, 0x3000, 1<<16|1)
	if err := r.Write(RegCC, 4, 0); err != nil {
		t.Fatal(err)
	}
	if err := r.Write(RegCC, 4, enabledCC); err != nil {
		t.Fatal(err)
	}
	if err := r.Write(RegAdminSQTail+8, 4, 1); err == nil {
		t.Fatal("queue survived controller disable")
	}
	// Old admin memory is still guest-owned; a fresh queue may be configured.
	create(0, 5, 0x4000, 1)
	if status := binary.LittleEndian.Uint16(m[0x200e:]); status != 1 {
		t.Fatalf("CQ creation after reset: %#x", status)
	}
}

func TestEightIndependentIOQueues(t *testing.T) {
	m := make(ram, 0x30000)
	disk := newTestDisk(t)
	id := testIdentity()
	id.CapacityBytes = 1 << 20
	var interrupts []uint32
	r, err := NewRegistersWithBackendVectors(m, id, disk, MaxIOQueues+1, func(vector uint32) error {
		interrupts = append(interrupts, vector)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var observed []uint16
	r.ObserveIOCompletions(func(qid uint16, op byte, nsid uint32, dwords uint64, status uint16) {
		if op != 1 || nsid != 1 || dwords != uint64(qid) || status != 0 {
			t.Errorf("unexpected observed completion: queue=%d op=%d nsid=%d dwords=%d status=%d", qid, op, nsid, dwords, status)
		}
		observed = append(observed, qid)
	})
	configureRegisters(t, r, 7<<16|7, 0x1000, 0x2000)
	feature := make([]byte, 64)
	feature[0] = 9
	binary.LittleEndian.PutUint32(feature[40:], 7)
	binary.LittleEndian.PutUint32(feature[44:], 0x00ff00ff)
	status, result, handled, err := r.adminCommand(feature)
	if !handled || status != 0 || result != 0x70007 || err != nil {
		t.Fatalf("queue feature: %#x %#x %v", status, result, err)
	}
	admin := func(op byte, qid uint16, base uint64, d11 uint32) {
		t.Helper()
		c := make([]byte, 64)
		c[0] = op
		binary.LittleEndian.PutUint64(c[24:], base)
		binary.LittleEndian.PutUint32(c[40:], 3<<16|uint32(qid))
		binary.LittleEndian.PutUint32(c[44:], d11)
		status, _, handled, err := r.adminCommand(c)
		if !handled || status != 0 || err != nil {
			t.Fatalf("create %#x q%d: status=%#x err=%v", op, qid, status, err)
		}
	}
	for qid := uint16(1); qid <= maxIOQueues; qid++ {
		base := uint64(qid) * 0x2000
		admin(5, qid, 0x4000+base, uint32(qid)<<16|3)
		admin(1, qid, 0x3000+base, uint32(qid)<<16|1)
	}
	for qid := uint16(1); qid <= maxIOQueues; qid++ {
		base := uint64(qid) * 0x2000
		sq, cq, buf := 0x3000+base, 0x4000+base, uint64(0x20000)+uint64(qid)*0x1000
		copy(m[buf:], bytes.Repeat([]byte{byte(qid)}, 512))
		copy(m[sq:], ioCommand(1, qid, uint64(qid), 1, buf, 0))
		if err := r.Write(RegAdminSQTail+uint32(qid)*8, 4, 1); err != nil {
			t.Fatal(err)
		}
		if got := binary.LittleEndian.Uint16(m[cq+12:]); got != qid {
			t.Fatalf("q%d completion ID %d", qid, got)
		}
	}
	data := make([]byte, maxIOQueues*512)
	if _, err := disk.ReadAt(data, 512); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxIOQueues; i++ {
		if !bytes.Equal(data[i*512:(i+1)*512], bytes.Repeat([]byte{byte(i + 1)}, 512)) {
			t.Fatalf("queue %d writes interfered", i+1)
		}
	}
	if len(interrupts) != maxIOQueues {
		t.Fatalf("expected %d interrupts, got %v", maxIOQueues, interrupts)
	}
	for i, vector := range interrupts {
		if vector != uint32(i+1) {
			t.Fatalf("interrupt %d reached vector %d", i, vector)
		}
	}
	if len(observed) != maxIOQueues {
		t.Fatalf("completion observer saw %v", observed)
	}
	for i, qid := range observed {
		if qid != uint16(i+1) {
			t.Fatalf("completion observer queue %d: got %d", i, qid)
		}
	}
	if status, _, handled, err := r.adminCommand(feature); !handled || status != 0x0c || err != nil {
		t.Fatalf("set queues after creation: %#x %v", status, err)
	}
}

func TestQueueNegotiationLimitsAndReset(t *testing.T) {
	mem := make(ram, 0x10000)
	disk := newTestDisk(t)
	id := testIdentity()
	id.CapacityBytes = 1 << 20
	r, err := NewRegistersWithBackend(mem, id, disk, nil)
	if err != nil {
		t.Fatal(err)
	}
	feature := make([]byte, 64)
	feature[0] = 9
	binary.LittleEndian.PutUint32(feature[40:], 7)
	binary.LittleEndian.PutUint32(feature[44:], 0xffff0000)
	if status, _, _, _ := r.adminCommand(feature); status != statusInvalidField {
		t.Fatalf("accepted reserved queue count: %#x", status)
	}
	binary.LittleEndian.PutUint32(feature[44:], 0) // one queue pair
	if status, result, _, _ := r.adminCommand(feature); status != 0 || result != 0 {
		t.Fatalf("one-queue negotiation: %#x %#x", status, result)
	}
	binary.LittleEndian.PutUint32(feature[44:], 0x70007)
	if status, result, _, _ := r.adminCommand(feature); status != 0 || result != 0 {
		t.Fatalf("changed allocation before reset: %#x %#x", status, result)
	}
	create := make([]byte, 64)
	create[0] = 5
	binary.LittleEndian.PutUint64(create[24:], 0x4000)
	binary.LittleEndian.PutUint32(create[40:], 3<<16|1)
	binary.LittleEndian.PutUint32(create[44:], 1)
	if status, _, _, _ := r.adminCommand(create); status != 0 {
		t.Fatalf("first queue: %#x", status)
	}
	binary.LittleEndian.PutUint64(create[24:], 0x5000)
	binary.LittleEndian.PutUint32(create[40:], 3<<16|2)
	if status, _, _, _ := r.adminCommand(create); status != 0x101 {
		t.Fatalf("created more than negotiated: %#x", status)
	}
	if status, _, _, _ := r.adminCommand(feature); status != 0x0c {
		t.Fatalf("set queues after creation: %#x", status)
	}
	r.Reset()
	if status, result, _, _ := r.adminCommand(feature); status != 0 || result != 0x70007 {
		t.Fatalf("renegotiation after reset: %#x %#x", status, result)
	}
}
