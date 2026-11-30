// SPDX-License-Identifier: MIT OR Apache-2.0

package gvnic

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestMultiQueueReceiveSteeringAndRetry(t *testing.T) {
	mem := &adminMemory{memory: memory{bytes: make([]byte, 0xb000)}}
	pages, _ := NewPageLists(2)
	binary.BigEndian.PutUint64(mem.bytes[0x5000:], 0x6000)
	binary.BigEndian.PutUint64(mem.bytes[0x5008:], 0x8000)
	for i := 0; i < 2; i++ {
		if err := pages.Register(mem, uint32(i+1), 1, uint64(0x5000+i*8)); err != nil {
			t.Fatal(err)
		}
	}
	m := &GQIManager{mem: mem, pages: pages, vectors: 5, resources: &gqiResources{numIRQs: 4, msixBase: 1}}
	for i := 0; i < 2; i++ {
		q, err := NewGQIRxQueue(mem, pages, uint32(i+1), uint64(0x1000+i*0x2000), uint64(0x2000+i*0x2000), 2, 2048)
		if err != nil {
			t.Fatal(err)
		}
		if err := q.Doorbell(1); err != nil {
			t.Fatal(err)
		}
		m.rx[i] = rxState{queue: q, vector: uint32(1 + i*3)}
	}
	irq := &irqCapture{}
	if err := m.BindInterrupts(irq); err != nil {
		t.Fatal(err)
	}
	for _, index := range []uint32{0, 3} {
		if err := m.InterruptDoorbell(index, IRQACK|IRQEvent); err != nil {
			t.Fatal(err)
		}
	}
	var flows [2][]byte
	for b := byte(0); b < 8; b++ {
		f := make([]byte, 60)
		f[0], f[5], f[6], f[11], f[12], f[13] = 2, b, 2, 7, 8, 6
		flows[flowHash(f)%2] = f
	}
	if flows[0] == nil || flows[1] == nil {
		t.Fatal("flow hashing did not exercise both queues")
	}
	changed := append([]byte(nil), flows[0]...)
	changed[30] = 0xaa
	if flowHash(changed) != flowHash(flows[0]) {
		t.Fatal("payload changed flow steering")
	}
	mem.failAddr = 0x303c
	if ok, err := m.Receive(flows[1]); !ok || !errors.Is(err, fault) || len(irq.vectors) != 0 {
		t.Fatal("queue 1 completion fault")
	}
	if ok, err := m.Receive(flows[0]); !ok || err != nil || len(irq.vectors) != 1 || irq.vectors[0] != 1 {
		t.Fatal("queue 0 stalled by queue 1")
	}
	mem.failAddr = 0
	if err := m.RetryRX(); err != nil || len(irq.vectors) != 2 || irq.vectors[1] != 4 {
		t.Fatal("queue 1 retry or interrupt")
	}
	if !bytes.Equal(mem.bytes[0x6002:0x603e], flows[0]) || !bytes.Equal(mem.bytes[0x8002:0x803e], flows[1]) {
		t.Fatal("packet steered to wrong queue")
	}
	for i, flow := range flows {
		if accepted, err := m.ReceiveDroppingOnNoBuffer(flow); accepted || !errors.Is(err, ErrNoReceiveBuffer) {
			t.Fatalf("queue %d: expected no buffers, got %v %v", i, accepted, err)
		}
	}
	if m.rx[0].noBufferDrops != 1 || m.rx[1].noBufferDrops != 1 {
		t.Fatalf("drops attributed to wrong queues: %d %d", m.rx[0].noBufferDrops, m.rx[1].noBufferDrops)
	}
}

func TestStatisticsDoNotOverwriteOldLayoutAfterQueueExpansion(t *testing.T) {
	mem := &adminMemory{memory: memory{bytes: make([]byte, 0x9000)}}
	m := &GQIManager{mem: mem, vectors: 5, stats: &gqiStats{region: guestRange{0x5000, 200}, interval: 20}}
	m.tx[0].queue, m.rx[0].queue = &GQITxQueue{}, &GQIRxQueue{}
	if err := m.RefreshStats(); err != nil {
		t.Fatal(err)
	}
	before := append([]byte(nil), mem.bytes[0x5000:0x50c8]...)
	m.tx[1].queue, m.rx[1].queue = &GQITxQueue{}, &GQIRxQueue{}
	if err := m.RefreshStats(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, mem.bytes[0x5000:0x50c8]) {
		t.Fatal("queue expansion changed old report layout")
	}
}

func TestSecondQueueAdminRollbackAndResources(t *testing.T) {
	mem := &adminMemory{memory: memory{bytes: make([]byte, 0xa000)}}
	a, _ := NewAdminQueue(mem, 6, 0x1000)
	m, _ := a.EnableGQI(5)
	m.resources = &gqiResources{counters: guestRange{0x2000, 16}, irqs: guestRange{0x2800, 196}, numCounters: 4, numIRQs: 4, stride: 64, msixBase: 1}
	binary.BigEndian.PutUint64(mem.bytes[0x3000:], 0x6000)
	if err := a.pages.Register(mem, 2, 1, 0x3000); err != nil {
		t.Fatal(err)
	}
	cmd := mem.bytes[0x1000:0x1040]
	binary.BigEndian.PutUint32(cmd, 5)
	binary.BigEndian.PutUint32(cmd[8:], 1)
	binary.BigEndian.PutUint64(cmd[16:], 0x7000)
	binary.BigEndian.PutUint64(cmd[24:], 0x8000)
	binary.BigEndian.PutUint32(cmd[32:], 2)
	binary.BigEndian.PutUint32(cmd[36:], 3)
	binary.BigEndian.PutUint16(cmd[48:], 4)
	if err := a.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	mem.failAddr = 0x1004
	if n, err := a.Process(1); n != 0 || !errors.Is(err, fault) || m.tx[1].queue != nil || a.pages.refs[2] != 0 {
		t.Fatal("failed second queue creation retained state")
	}
	mem.failAddr = 0
	if n, err := a.Process(1); n != 1 || err != nil || m.tx[1].queue == nil {
		t.Fatalf("create second queue: %d %v", n, err)
	}
	if binary.BigEndian.Uint32(mem.bytes[0x7000:]) != 5 || binary.BigEndian.Uint32(mem.bytes[0x7004:]) != 1 || m.tx[1].vector != 4 {
		t.Fatal("second queue resource mapping")
	}
	destroy := mem.bytes[0x1040:0x1080]
	binary.BigEndian.PutUint32(destroy, 7)
	binary.BigEndian.PutUint32(destroy[8:], 1)
	if err := a.Doorbell(2); err != nil {
		t.Fatal(err)
	}
	mem.failAddr = 0x1044
	if _, err := a.Process(1); !errors.Is(err, fault) || m.tx[1].queue == nil || a.pages.refs[2] != 1 {
		t.Fatal("failed destroy lost second queue")
	}
	mem.failAddr = 0
	if n, err := a.Process(1); n != 1 || err != nil || m.tx[1].queue != nil || a.pages.refs[2] != 0 {
		t.Fatal("second queue teardown")
	}
	var rx [64]byte
	binary.BigEndian.PutUint32(rx[:], 6)
	binary.BigEndian.PutUint32(rx[8:], 1)
	binary.BigEndian.PutUint32(rx[20:], 3)
	binary.BigEndian.PutUint64(rx[24:], 0x7000)
	binary.BigEndian.PutUint64(rx[32:], 0x8000)
	binary.BigEndian.PutUint64(rx[40:], 0x9000)
	binary.BigEndian.PutUint32(rx[48:], 2)
	binary.BigEndian.PutUint16(rx[52:], 4)
	binary.BigEndian.PutUint16(rx[54:], 2048)
	if status, _, _, _ := m.prepare(rx[:]); status != StatusInvalid {
		t.Fatal("mismatched RX queue index accepted")
	}
	binary.BigEndian.PutUint32(rx[12:], 1)
	if status, rollback, _, err := m.prepare(rx[:]); status != StatusPassed || err != nil {
		t.Fatalf("second RX queue: %x %v", status, err)
	} else {
		rollback()
	}
}

func TestStatisticsAttributeDropsPerQueue(t *testing.T) {
	mem := &adminMemory{memory: memory{bytes: make([]byte, 0x9000)}}
	pages, err := NewPageLists(2)
	if err != nil {
		t.Fatal(err)
	}
	m := &GQIManager{mem: mem, pages: pages, vectors: 5, stats: &gqiStats{region: guestRange{0x5000, 392}, interval: 20}}
	for i := 0; i < int(m.queueLimit()); i++ {
		q, err := NewGQIRxQueue(mem, pages, RawAddressingID, uint64(0x1000+i*0x800), uint64(0x3000+i*0x100), 4, 2048)
		if err != nil {
			t.Fatal(err)
		}
		m.tx[i].queue, m.rx[i].queue = &GQITxQueue{}, q
	}
	var flows [2][]byte
	for b := byte(0); b < 8; b++ {
		f := make([]byte, 1600)
		f[0], f[5], f[6], f[11], f[12], f[13] = 2, b, 2, 7, 8, 6
		flows[flowHash(f)%2] = f
	}
	for _, frame := range [][]byte{flows[0], flows[1], flows[1]} {
		if ok, err := m.Receive(frame); !ok || err != nil {
			t.Fatal("oversize drop failed")
		}
	}
	if err := m.RefreshStats(); err != nil {
		t.Fatal(err)
	}
	for id, want := range []uint64{1, 2} {
		off := 0x5000 + 264 + id*64 + 2*16
		if binary.BigEndian.Uint32(mem.bytes[off:]) != 67 || binary.BigEndian.Uint32(mem.bytes[off+4:]) != uint32(id) || binary.BigEndian.Uint64(mem.bytes[off+8:]) != want {
			t.Fatalf("queue %d drop count", id)
		}
	}
}

func TestQueueLimitMatchesMSIXCapacity(t *testing.T) {
	for _, tc := range []struct{ vectors, queues uint32 }{{0, 1}, {3, 1}, {5, 2}, {8, 3}, {9, 4}, {17, 8}, {2048, 8}} {
		if got := queueLimit(tc.vectors); got != tc.queues {
			t.Fatalf("%d vectors: %d queues, want %d", tc.vectors, got, tc.queues)
		}
	}
}

func TestQueueDiscoveryRespectsPageBudget(t *testing.T) {
	for _, tc := range []struct{ pages, vectors, want uint32 }{
		{1, 17, 0}, {2, 17, 0}, {3, 17, 1}, {4, 17, 1},
		{7, 17, 2}, {16, 17, 5}, {24, 17, 8}, {4096, 5, 2},
	} {
		mem := &adminMemory{memory: memory{bytes: make([]byte, 0x2000)}}
		r, err := NewRegisters(mem, tc.pages, [6]byte{2, 0, 0, 0, 0, 1})
		if err != nil {
			t.Fatal(err)
		}
		err = r.EnableGQI(tc.vectors)
		if tc.want == 0 {
			if !errors.Is(err, ErrRegister) {
				t.Fatalf("pages=%d: enabled without a viable TX/RX ring: %v", tc.pages, err)
			}
			a, err := NewAdminQueue(mem, tc.pages, 0x1000)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := a.EnableGQI(tc.vectors); !errors.Is(err, ErrAdmin) {
				t.Fatalf("pages=%d: admin accepted GQI: %v", tc.pages, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("pages=%d: %v", tc.pages, err)
		}
		for _, reg := range []uint32{RegMaxTXQueues, RegMaxRXQueues} {
			got, err := r.Read32(reg)
			if err != nil || got != tc.want {
				t.Fatalf("pages=%d register=%#x: %d %v, want %d", tc.pages, reg, got, err, tc.want)
			}
		}
		if err := r.Write32(RegAdminPFN, 1); err != nil {
			t.Fatal(err)
		}
		q := r.admin
		desc := q.deviceDescription()
		pairs := uint32(binary.BigEndian.Uint16(desc[14:16]))
		tx := uint32(binary.BigEndian.Uint16(desc[20:22]))
		rx := uint32(binary.BigEndian.Uint16(desc[22:24]))
		ring := uint32(binary.BigEndian.Uint16(desc[12:14]))
		if pairs != tc.want || q.gqi.queueLimit() != tc.want || tx == 0 || rx < 2 || ring != rx || pairs*(tx+rx) > tc.pages {
			t.Fatalf("pages=%d: pairs=%d tx=%d rx=%d manager=%d", tc.pages, pairs, tx, rx, q.gqi.queueLimit())
		}
		r.Reset()
		got, err := r.Read32(RegMaxRXQueues)
		if err != nil || got != tc.want {
			t.Fatalf("pages=%d after reset: %d %v", tc.pages, got, err)
		}
	}
}
