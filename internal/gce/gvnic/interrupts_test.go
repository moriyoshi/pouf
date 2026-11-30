// SPDX-License-Identifier: MIT OR Apache-2.0

package gvnic

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

type irqCapture struct{ vectors []uint32 }

func (i *irqCapture) Notify(vector uint32) { i.vectors = append(i.vectors, vector) }

func TestManagementVectorUsesConfiguredNotificationRange(t *testing.T) {
	for _, tc := range []struct {
		name      string
		vectors   uint32
		resources *gqiResources
		want      uint32
		ok        bool
	}{
		{"unconfigured", 5, nil, 0, false},
		{"following-data", 5, &gqiResources{msixBase: 0, numIRQs: 4}, 4, true},
		{"shorter-allocation", 5, &gqiResources{msixBase: 0, numIRQs: 2}, 2, true},
		{"preceding-data", 3, &gqiResources{msixBase: 1, numIRQs: 2}, 0, true},
		{"no-spare", 3, &gqiResources{msixBase: 0, numIRQs: 3}, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &GQIManager{vectors: tc.vectors, resources: tc.resources}
			if got, ok := m.ManagementVector(); got != tc.want || ok != tc.ok {
				t.Fatalf("management vector = %d, %v; want %d, %v", got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestGQIInterruptsAndCompletionRetry(t *testing.T) {
	memory := &adminMemory{memory: memory{bytes: make([]byte, 0xa000)}}
	pages, _ := NewPageLists(4)
	binary.BigEndian.PutUint64(memory.bytes[0x5000:], 0x6000)
	binary.BigEndian.PutUint64(memory.bytes[0x5008:], 0x8000)
	if err := pages.Register(memory, 1, 1, 0x5000); err != nil {
		t.Fatal(err)
	}
	if err := pages.Register(memory, 2, 1, 0x5008); err != nil {
		t.Fatal(err)
	}
	tx, err := NewGQITxQueue(memory, pages, 1, 0x1000, 0x2000, 4)
	if err != nil {
		t.Fatal(err)
	}
	rx, err := NewGQIRxQueue(memory, pages, 2, 0x3000, 0x4000, 4, 2048)
	if err != nil {
		t.Fatal(err)
	}
	manager := &GQIManager{mem: memory, pages: pages, vectors: 3,
		resources: &gqiResources{numIRQs: 2, msixBase: 1}, tx: [maxGQIQueues]txState{{queue: tx, vector: 1}}, rx: [maxGQIQueues]rxState{{queue: rx, vector: 2}}}
	irq := &irqCapture{}
	if err := manager.BindInterrupts(irq); err != nil {
		t.Fatal(err)
	}
	if err := manager.BindInterrupts(irq); !errors.Is(err, ErrQueue) {
		t.Fatal("interrupt sink replaced")
	}
	if err := manager.InterruptDoorbell(2, IRQACK|IRQEvent); !errors.Is(err, ErrQueue) {
		t.Fatal("invalid IRQ index")
	}
	if err := manager.InterruptDoorbell(0, IRQACK|IRQMask|IRQEvent); !errors.Is(err, ErrQueue) {
		t.Fatal("invalid IRQ operation")
	}
	for i := uint32(0); i < 2; i++ {
		if err := manager.InterruptDoorbell(i, IRQACK|IRQEvent); err != nil {
			t.Fatal(err)
		}
	}
	if err := manager.QueueDoorbell(GQIRXDoorbell, 2, nil); err != nil {
		t.Fatal(err)
	}
	memory.failAddr = 0x303c
	if accepted, err := manager.Receive([]byte("packet")); !accepted || !errors.Is(err, fault) {
		t.Fatalf("RX %v %v", accepted, err)
	}
	if len(irq.vectors) != 0 {
		t.Fatal("RX interrupt before completion")
	}
	memory.failAddr = 0
	if err := manager.RetryRX(); err != nil {
		t.Fatal(err)
	}
	if len(irq.vectors) != 1 || irq.vectors[0] != 2 {
		t.Fatalf("RX IRQ %v", irq.vectors)
	}
	if err := manager.RetryRX(); err != nil || len(irq.vectors) != 1 {
		t.Fatal("duplicate RX interrupt")
	}
	desc := memory.bytes[0x1000:0x1010]
	desc[3] = 1
	binary.BigEndian.PutUint16(desc[4:], 5)
	binary.BigEndian.PutUint16(desc[6:], 5)
	copy(memory.bytes[0x6000:], "frame")
	sender := &txCapture{}
	memory.failAddr = 0x2000
	if err := manager.QueueDoorbell(GQITXDoorbell, 1, sender); !errors.Is(err, fault) {
		t.Fatalf("TX completion fault %v", err)
	}
	if len(irq.vectors) != 1 || len(sender.frames) != 1 {
		t.Fatal("premature TX IRQ or missing packet")
	}
	memory.failAddr = 0
	if err := manager.PumpTX(sender); err != nil {
		t.Fatal(err)
	}
	if len(irq.vectors) != 2 || irq.vectors[1] != 1 || len(sender.frames) != 1 {
		t.Fatalf("TX retry %v", irq.vectors)
	}
	// Queue pairs sharing a notification block coalesce into one interrupt.
	manager.rx[0].vector = 1
	if err := manager.InterruptDoorbell(0, IRQMask); err != nil {
		t.Fatal(err)
	}
	copy(memory.bytes[0x1010:0x1020], desc)
	if err := manager.QueueDoorbell(GQITXDoorbell, 2, sender); err != nil {
		t.Fatal(err)
	}
	if accepted, err := manager.Receive([]byte("again")); !accepted || err != nil {
		t.Fatalf("RX %v %v", accepted, err)
	}
	if len(irq.vectors) != 2 {
		t.Fatal("masked IRQ delivered")
	}
	if err := manager.InterruptDoorbell(0, 0); err != nil {
		t.Fatal(err)
	}
	if len(irq.vectors) != 3 || irq.vectors[2] != 1 || manager.tx[0].pending || manager.rx[0].pending {
		t.Fatal("shared IRQ did not coalesce")
	}
	if err := manager.InterruptDoorbell(0, IRQACK|IRQEvent); err != nil || len(irq.vectors) != 3 {
		t.Fatal("duplicate shared IRQ")
	}
	manager.reset()
	pages.Reset()
	if err := manager.InterruptDoorbell(0, IRQACK|IRQEvent); !errors.Is(err, ErrQueue) {
		t.Fatal("reset retained interrupt mapping")
	}
}

type oneSlotSender struct {
	busy   bool
	frames [][]byte
}

func (s *oneSlotSender) SendPacket(frame []byte) error {
	if s.busy {
		return fault
	}
	s.busy = true
	s.frames = append(s.frames, append([]byte(nil), frame...))
	return nil
}

func TestGQIPumpRotatesAfterPartialTSO(t *testing.T) {
	mem := &adminMemory{memory: memory{bytes: make([]byte, 0xa000)}}
	pages, _ := NewPageLists(2)
	q0, err := NewGQITxQueue(mem, pages, RawAddressingID, 0x1000, 0x2000, 4)
	if err != nil {
		t.Fatal(err)
	}
	q1, err := NewGQITxQueue(mem, pages, RawAddressingID, 0x3000, 0x4000, 4)
	if err != nil {
		t.Fatal(err)
	}
	frame := ipv4TSOFrame(3000)
	copy(mem.bytes[0x5000:], frame)
	first := mem.bytes[0x1000:0x1010]
	first[0], first[1], first[2], first[3] = 0x11, 8, 17, 2
	binary.BigEndian.PutUint16(first[4:], uint16(len(frame)))
	binary.BigEndian.PutUint16(first[6:], 54)
	binary.BigEndian.PutUint64(first[8:], 0x5000)
	seg := mem.bytes[0x1010:0x1020]
	seg[0], seg[1] = 0x20, 7
	binary.BigEndian.PutUint16(seg[4:], 1000)
	binary.BigEndian.PutUint16(seg[6:], 3000)
	binary.BigEndian.PutUint64(seg[8:], 0x5000+54)
	other := []byte("other queue frame")
	copy(mem.bytes[0x7000:], other)
	desc := mem.bytes[0x3000:0x3010]
	desc[3] = 1
	binary.BigEndian.PutUint16(desc[4:], uint16(len(other)))
	binary.BigEndian.PutUint16(desc[6:], uint16(len(other)))
	binary.BigEndian.PutUint64(desc[8:], 0x7000)
	if err := q0.Doorbell(2); err != nil {
		t.Fatal(err)
	}
	if err := q1.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	m := &GQIManager{mem: mem, pages: pages, vectors: 5, tx: [maxGQIQueues]txState{{queue: q0}, {queue: q1}}}
	sender := &oneSlotSender{}
	for len(sender.frames) < 4 {
		sender.busy = false
		before := len(sender.frames)
		if err := m.PumpTX(sender); err != nil && !errors.Is(err, fault) {
			t.Fatal(err)
		}
		if len(sender.frames) != before+1 {
			t.Fatalf("pump failed to advance: %d frames", len(sender.frames))
		}
	}
	if !bytes.Equal(sender.frames[1], other) {
		t.Fatal("second queue was starved behind the segmented packet")
	}
	for n, index := range []int{0, 2, 3} {
		got := sender.frames[index]
		if binary.BigEndian.Uint32(got[38:]) != uint32(1000+n*1000) || !bytes.Equal(got[54:], frame[54+n*1000:54+(n+1)*1000]) {
			t.Fatalf("segment %d replayed or corrupted", n)
		}
		checkTCPv4(t, got)
	}
	if q0.head != 2 || q1.head != 1 || binary.BigEndian.Uint32(mem.bytes[0x2000:]) != 2 || binary.BigEndian.Uint32(mem.bytes[0x4000:]) != 1 {
		t.Fatalf("incorrect completions: head=%d,%d", q0.head, q1.head)
	}
	m.reset()
	if m.nextTX != 0 {
		t.Fatal("reset retained the scheduler cursor")
	}
}

func TestTrackedSenderRetainsRejectedFrameEvidence(t *testing.T) {
	t.Setenv("POUF_GVE_TRACE", "1")
	backend := &gatedSender{failAt: 1}
	var state txState
	sender := trackedSender{sender: backend, state: &state, queue: 0}
	frame := []byte("unchanged rejected frame")
	if err := sender.SendPacket(frame); !errors.Is(err, fault) || !state.sendBlocked || sender.sent {
		t.Fatalf("rejection was not recorded: state=%+v err=%v", state, err)
	}
	if err := sender.SendPacket(frame); err != nil || state.sendBlocked || !sender.sent || len(backend.frames) != 1 || !bytes.Equal(backend.frames[0], frame) {
		t.Fatalf("retry evidence or packet acceptance incorrect: state=%+v err=%v", state, err)
	}
}

func TestPumpTXDistinguishesMissingAndInvalidQueue(t *testing.T) {
	memory := &adminMemory{memory: memory{bytes: make([]byte, 0x8000)}}
	pages, err := NewPageLists(2)
	if err != nil {
		t.Fatal(err)
	}
	m := &GQIManager{mem: memory, pages: pages, vectors: 3}
	sender := &txCapture{}
	if err := m.PumpTX(sender); !errors.Is(err, ErrNoTXQueue) || !errors.Is(err, ErrQueue) {
		t.Fatalf("missing queue: %v", err)
	}
	q, err := NewGQITxQueue(memory, pages, RawAddressingID, 0x1000, 0x2000, 4)
	if err != nil {
		t.Fatal(err)
	}
	m.tx[0].queue = q
	pages.Reset() // Invalidates the queue generation without removing it.
	if err := m.PumpTX(sender); !errors.Is(err, ErrQueue) || errors.Is(err, ErrNoTXQueue) {
		t.Fatalf("invalid queue: %v", err)
	}
}

func TestReceiveDistinguishesMissingAndInvalidQueue(t *testing.T) {
	memory := &adminMemory{memory: memory{bytes: make([]byte, 0x8000)}}
	pages, err := NewPageLists(2)
	if err != nil {
		t.Fatal(err)
	}
	m := &GQIManager{mem: memory, pages: pages, vectors: 3}
	frame := bytes.Repeat([]byte{1}, 60)
	if accepted, err := m.Receive(frame); accepted || !errors.Is(err, ErrNoRXQueue) || !errors.Is(err, ErrQueue) {
		t.Fatalf("missing queue: accepted=%t err=%v", accepted, err)
	}
	q, err := NewGQIRxQueue(memory, pages, RawAddressingID, 0x1000, 0x2000, 4, 2048)
	if err != nil {
		t.Fatal(err)
	}
	m.rx[0].queue = q
	pages.Reset() // Invalidate the queue without removing it.
	for _, frame := range [][]byte{frame, bytes.Repeat([]byte{1}, 10000)} {
		if accepted, err := m.Receive(frame); accepted || !errors.Is(err, ErrQueue) || errors.Is(err, ErrNoRXQueue) {
			t.Fatalf("invalid queue: length=%d accepted=%t err=%v", len(frame), accepted, err)
		}
	}
}

type queueAwareTestSender struct {
	queues []uint32
	reject bool
}

func (*queueAwareTestSender) SendPacket([]byte) error { return errors.New("unlabeled send was used") }
func (s *queueAwareTestSender) SendPacketOnQueue(queue uint32, _ []byte) error {
	if s.reject {
		return fault
	}
	s.queues = append(s.queues, queue)
	return nil
}
func TestTrackedSenderPreservesQueueAndAcceptance(t *testing.T) {
	backend := &queueAwareTestSender{reject: true}
	var state txState
	sender := trackedSender{sender: backend, state: &state, queue: 3}
	if err := sender.SendPacket([]byte("frame")); !errors.Is(err, fault) || sender.sent || len(backend.queues) != 0 {
		t.Fatalf("rejection: sent=%t err=%v queues=%v", sender.sent, err, backend.queues)
	}
	backend.reject = false
	if err := sender.SendPacket([]byte("frame")); err != nil || !sender.sent || len(backend.queues) != 1 || backend.queues[0] != 3 {
		t.Fatalf("acceptance: sent=%t err=%v queues=%v", sender.sent, err, backend.queues)
	}
}

func TestPumpTXLabelsBothActiveQueues(t *testing.T) {
	memory := &adminMemory{memory: memory{bytes: make([]byte, 0xa000)}}
	pages, err := NewPageLists(2)
	if err != nil {
		t.Fatal(err)
	}
	m := &GQIManager{mem: memory, pages: pages, vectors: 5}
	for id := 0; id < 2; id++ {
		ring := uint64(0x1000 + id*0x2000)
		counter := ring + 0x1000
		payload := uint64(0x7000 + id*0x100)
		q, err := NewGQITxQueue(memory, pages, RawAddressingID, ring, counter, 4)
		if err != nil {
			t.Fatal(err)
		}
		copy(memory.bytes[payload:], []byte("queue frame"))
		desc := memory.bytes[ring : ring+16]
		desc[3] = 1
		binary.BigEndian.PutUint16(desc[4:], 11)
		binary.BigEndian.PutUint16(desc[6:], 11)
		binary.BigEndian.PutUint64(desc[8:], payload)
		if err := q.Doorbell(1); err != nil {
			t.Fatal(err)
		}
		m.tx[id].queue = q
	}
	sender := &queueAwareTestSender{}
	if err := m.PumpTX(sender); err != nil {
		t.Fatal(err)
	}
	if len(sender.queues) != 2 || sender.queues[0] != 0 || sender.queues[1] != 1 {
		t.Fatalf("queue labels: %v", sender.queues)
	}
	if binary.BigEndian.Uint32(memory.bytes[0x2000:]) != 1 || binary.BigEndian.Uint32(memory.bytes[0x4000:]) != 1 {
		t.Fatal("queue completions missing")
	}
}
