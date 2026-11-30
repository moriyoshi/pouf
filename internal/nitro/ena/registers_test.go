// SPDX-License-Identifier: MIT OR Apache-2.0

package ena

import (
	"encoding/binary"
	"errors"
	"fmt"
	"testing"
)

type interruptCapture struct{ vectors []uint16 }

func (i *interruptCapture) Notify(v uint16) { i.vectors = append(i.vectors, v) }

func TestRegisterAdminDiscoveryAndInterrupt(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0x6000)}}
	irq := &interruptCapture{}
	r, err := NewRegisters(m, [6]byte{2, 0, 0, 0, 0, 7}, irq)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range [][2]uint32{
		{RegSQBaseLow, 0x1000}, {RegSQBaseHigh, 0}, {RegCQBaseLow, 0x2000}, {RegCQBaseHigh, 0},
		{RegSQCaps, 64<<16 | 2}, {RegCQCaps, 64<<16 | 2},
	} {
		if err := r.Write32(v[0], v[1]); err != nil {
			t.Fatal(err)
		}
	}
	req := m.data[0x1000:0x1040]
	req[2], req[3], req[17] = 8, 1, 1
	m.failAt = 0x2003
	if err := r.Write32(RegAdminDoorbell, 1); !errors.Is(err, errDMA) {
		t.Fatal(err)
	}
	if len(irq.vectors) != 0 {
		t.Fatal("interrupt on unpublished completion")
	}
	m.failAt = 0
	if err := r.Write32(RegAdminDoorbell, 1); err != nil {
		t.Fatal(err)
	}
	if len(irq.vectors) != 0 {
		t.Fatal("masked interrupt")
	}
	if err := r.Write32(RegInterruptMask, 0); err != nil {
		t.Fatal(err)
	}
	if len(irq.vectors) != 1 || irq.vectors[0] != 0 {
		t.Fatalf("%v", irq.vectors)
	}
	c := m.data[0x2000:0x2040]
	if c[2] != 0 || c[3] != 1 || string(c[32:38]) != string([]byte{2, 0, 0, 0, 0, 7}) {
		t.Fatalf("%x", c)
	}
	if value, err := r.Read32(RegAdminCQTail); err != nil || value != 1 {
		t.Fatalf("%d %v", value, err)
	}
	if err := r.Write32(RegSQBaseLow, 0x3000); !errors.Is(err, ErrRegister) {
		t.Fatal("changed live SQ")
	}
}

func TestRegisterReadlessAndReset(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0x6000)}}
	r, _ := NewRegisters(m, [6]byte{2, 0, 0, 0, 0, 1}, nil)
	if err := r.Write32(RegReadResponseLow, 0x3000); err != nil {
		t.Fatal(err)
	}
	if err := r.Write32(RegReadRequest, RegCaps<<16|0x1234); err != nil {
		t.Fatal(err)
	}
	b := m.data[0x3000:0x3008]
	caps, _ := r.Read32(RegCaps)
	if binary.LittleEndian.Uint16(b[:2]) != 0x1234 || binary.LittleEndian.Uint16(b[2:4]) != RegCaps || binary.LittleEndian.Uint32(b[4:8]) != caps {
		t.Fatalf("%x", b)
	}
	if err := r.Write32(RegReadRequest, 3<<16|1); !errors.Is(err, ErrRegister) {
		t.Fatal(err)
	}
	r.txPumpNext = 7
	if err := r.Write32(RegControl, 1); err != nil {
		t.Fatal(err)
	}
	if r.txPumpNext != 0 {
		t.Fatal("guest reset retained scheduling cursor")
	}
	if s, _ := r.Read32(RegStatus); s&8 == 0 {
		t.Fatalf("status %x", s)
	}
	if err := r.Write32(RegSQBaseLow, 0x1000); !errors.Is(err, ErrRegister) {
		t.Fatal(err)
	}
	if err := r.Write32(RegReadResponseLow, 0x3000); err != nil {
		t.Fatal(err)
	}
	if err := r.Write32(RegReadRequest, RegStatus<<16|0x55); err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint16(m.data[0x3000:0x3002]) != 0x55 ||
		binary.LittleEndian.Uint32(m.data[0x3004:0x3008])&8 == 0 {
		t.Fatal("readless reset status")
	}
	if err := r.Write32(RegControl, 0); err != nil {
		t.Fatal(err)
	}
	if s, _ := r.Read32(RegStatus); s&8 != 0 || s&0x11 != 0x11 {
		t.Fatalf("status %x", s)
	}
	if v, _ := r.Read32(RegReadResponseLow); v != 0x3000 {
		t.Fatalf("reset response address %x", v)
	}
}

func TestRegisterRejectsInvalidQueueSetup(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0x6000)}}
	r, _ := NewRegisters(m, [6]byte{2, 0, 0, 0, 0, 1}, nil)
	for _, v := range [][2]uint32{{RegSQBaseLow, 0x1000}, {RegCQBaseLow, 0x1000}, {RegSQCaps, 64<<16 | 2}, {RegCQCaps, 64<<16 | 2}} {
		if err := r.Write32(v[0], v[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Write32(RegAdminDoorbell, 1); !errors.Is(err, ErrAdminQueue) {
		t.Fatal(err)
	}
	if r.admin != nil {
		t.Fatal("invalid queue activated")
	}
}

func TestRegisterManagedTransmitInterruptAndReset(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0xa000)}}
	irq := &interruptCapture{}
	r, _ := NewRegisters(m, [6]byte{2, 0, 0, 0, 0, 7}, irq)
	sender := &captureSender{}
	if err := r.EnableIO(sender, 2); err != nil {
		t.Fatal(err)
	}
	for _, v := range [][2]uint32{{RegSQBaseLow, 0x1000}, {RegCQBaseLow, 0x2000}, {RegSQCaps, 64<<16 | 8}, {RegCQCaps, 64<<16 | 8}} {
		if err := r.Write32(v[0], v[1]); err != nil {
			t.Fatal(err)
		}
	}
	cq := m.data[0x1000:0x1040]
	cq[2], cq[3], cq[4], cq[5] = 3, 1, 0x20, 2
	binary.LittleEndian.PutUint16(cq[6:8], 2)
	binary.LittleEndian.PutUint32(cq[8:12], 1)
	binary.LittleEndian.PutUint32(cq[12:16], 0x5000)
	if err := r.Write32(RegAdminDoorbell, 1); err != nil {
		t.Fatal(err)
	}
	if m.data[0x2002] != 0 {
		t.Fatalf("CQ status %d", m.data[0x2002])
	}
	sq := m.data[0x1040:0x1080]
	sq[2], sq[3], sq[4], sq[6], sq[7] = 1, 1, 0x20, 1, 1
	binary.LittleEndian.PutUint16(sq[10:12], 2)
	binary.LittleEndian.PutUint32(sq[12:16], 0x4000)
	if err := r.Write32(RegAdminDoorbell, 2); err != nil {
		t.Fatal(err)
	}
	if m.data[0x2042] != 0 {
		t.Fatalf("SQ status %d", m.data[0x2042])
	}
	copy(m.data[0x4000:], txDescriptor(0x6000, 14, 19, 1<<24|1<<26|1<<27|1<<28))
	copy(m.data[0x6000:], "frame-ethernet")
	if err := r.Write32(SQDoorbellBase, 1); err != nil {
		t.Fatal(err)
	}
	if len(sender.frames) != 1 || string(sender.frames[0]) != "frame-ethernet" {
		t.Fatal("TX failed")
	}
	if len(irq.vectors) != 0 {
		t.Fatal("unarmed CQ interrupted")
	}
	if err := r.Write32(CQUnmaskBase, 1<<30); err != nil {
		t.Fatal(err)
	}
	if len(irq.vectors) != 1 || irq.vectors[0] != 1 {
		t.Fatalf("irq: %v", irq.vectors)
	}
	if err := r.Write32(CQUnmaskBase, 1<<30); err != nil {
		t.Fatal(err)
	}
	if len(irq.vectors) != 1 {
		t.Fatal("duplicate notification")
	}
	if err := r.Write32(RegControl, 1); err != nil {
		t.Fatal(err)
	}
	if r.queues != nil {
		t.Fatal("reset retained manager")
	}
	if err := r.Write32(RegControl, 0); err != nil {
		t.Fatal(err)
	}
	if err := r.Write32(SQDoorbellBase, 1); !errors.Is(err, ErrRegister) {
		t.Fatal("reset retained queue")
	}
}

type oneFrameSender struct {
	busy   bool
	frames []string
}

func (s *oneFrameSender) SendPacket(p []byte) error {
	if s.busy {
		return errDMA // The transport has one pending frame.
	}
	s.busy = true
	s.frames = append(s.frames, string(p))
	return nil
}

func TestPumpTXRotatesQueuesWithOneFrameBackpressure(t *testing.T) {
	for _, firstCount := range []int{1, 3} {
		t.Run(fmt.Sprintf("first-queue-%d", firstCount), func(t *testing.T) {
			m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0x10000)}}
			r, err := NewRegisters(m, [6]byte{2, 0, 0, 0, 0, 7}, &interruptCapture{})
			if err != nil {
				t.Fatal(err)
			}
			sender := &oneFrameSender{}
			if err := r.EnableIO(sender, 3); err != nil {
				t.Fatal(err)
			}
			r.queues, _ = NewQueueManager(m)
			for id, count := range []int{firstCount, 3} {
				sqBase, cqBase := uint64(0x1000+id*0x2000), uint64(0x2000+id*0x2000)
				q, err := NewIOQueue(m, 8, sqBase, cqBase, 8, uint16(id), true)
				if err != nil {
					t.Fatal(err)
				}
				r.queues.sq[id] = &submissionQueue{config: QueueConfig{CompletionID: uint16(id)}, queue: q}
				r.queues.cq[id] = &completionQueue{}
				for n := 0; n < count; n++ {
					address := uint64(0x6000 + id*0x1000 + n*16)
					// 16 bytes: an Ethernet header's worth, filling the slot.
					copy(m.data[address:], fmt.Sprintf("%d-%d-padded-frame", id, n))
					copy(m.data[sqBase+uint64(n)*16:], txDescriptor(address, 16, uint16(n), 1<<24|1<<26|1<<27|1<<28))
				}
				if err := q.Doorbell(uint16(count)); err != nil {
					t.Fatal(err)
				}
			}
			for len(sender.frames) < firstCount+3 {
				sender.busy = false
				before := len(sender.frames)
				err := r.PumpTX()
				if err != nil && !errors.Is(err, errDMA) {
					t.Fatal(err)
				}
				if len(sender.frames) != before+1 {
					t.Fatalf("pump made no progress: %v %v", sender.frames, err)
				}
			}
			if sender.frames[0] != "0-0-padded-frame" || sender.frames[1] != "1-0-padded-frame" {
				t.Fatalf("queue starved: %v", sender.frames)
			}
			for id, count := range []int{firstCount, 3} {
				if got := r.queues.sq[id].queue.sq.head; got != uint16(count) {
					t.Fatalf("queue %d head %d, want %d", id, got, count)
				}
			}
			r.Reset()
			if r.txPumpNext != 0 {
				t.Fatal("reset retained scheduling cursor")
			}
		})
	}
}

func TestSharedVectorInterruptArm(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0x1000)}}
	irq := &interruptCapture{}
	r, err := NewRegisters(m, [6]byte{2, 0, 0, 0, 0, 7}, irq)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.EnableIO(&captureSender{}, 4); err != nil {
		t.Fatal(err)
	}
	r.queues, err = NewQueueManager(m)
	if err != nil {
		t.Fatal(err)
	}
	r.queues.cq[0] = &completionQueue{config: QueueConfig{Interrupt: true, Vector: 1}}
	r.queues.cq[1] = &completionQueue{config: QueueConfig{Interrupt: true, Vector: 1}}
	r.queues.cq[2] = &completionQueue{config: QueueConfig{Interrupt: true, Vector: 2}}
	r.syncCQs()
	// The guest unmasks one queue but the other produces a completion.
	if err := r.Write32(CQUnmaskBase, 1<<30); err != nil {
		t.Fatal(err)
	}
	r.ioPending[1] = true
	r.notifyIO(1)
	if len(irq.vectors) != 1 || irq.vectors[0] != 1 {
		t.Fatalf("vectors: %v", irq.vectors)
	}
	r.ioPending[0] = true
	r.notifyIO(0)
	if len(irq.vectors) != 1 {
		t.Fatal("shared vector did not consume arm")
	}
	if err := r.Write32(CQUnmaskBase+4, 1<<30); err != nil {
		t.Fatal(err)
	}
	if len(irq.vectors) != 2 || irq.vectors[1] != 1 {
		t.Fatalf("pending vector: %v", irq.vectors)
	}
	r.ioPending[2] = true
	r.notifyIO(2)
	if len(irq.vectors) != 2 {
		t.Fatal("unrelated vector was armed")
	}
	if err := r.Write32(CQUnmaskBase+8, 1<<30); err != nil {
		t.Fatal(err)
	}
	if len(irq.vectors) != 3 || irq.vectors[2] != 2 {
		t.Fatalf("unrelated vector: %v", irq.vectors)
	}
}

func TestLinkEventsOwnershipAndRetry(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0x4000)}, failAt: 0x1004}
	irq := &interruptCapture{}
	r, err := NewRegisters(m, [6]byte{2, 0, 0, 0, 0, 7}, irq)
	if err != nil {
		t.Fatal(err)
	}
	r.queues, err = NewQueueManager(m)
	if err != nil {
		t.Fatal(err)
	}
	r.queues.eventGroups = 1
	for _, w := range [][2]uint32{{RegEventBaseLow, 0x1000}, {RegEventCaps, 64<<16 | 2}} {
		if err := r.Write32(w[0], w[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Write32(RegEventHead, 3); !errors.Is(err, ErrRegister) {
		t.Fatal("invalid initial head accepted")
	}
	if err := r.Write32(RegEventHead, 2); !errors.Is(err, errDMA) {
		t.Fatalf("expected phase DMA fault, got %v", err)
	}
	if m.data[0x1004] != 0 || r.eventTail != 0 || len(irq.vectors) != 0 {
		t.Fatal("failed event was published")
	}
	m.failAt = 0
	if err := r.Write32(RegEventHead, 2); err != nil {
		t.Fatal(err)
	}
	if m.data[0x1004] != 1 || binary.LittleEndian.Uint32(m.data[0x1010:]) != 1 || r.eventTail != 1 {
		t.Fatal("missing link-up event")
	}
	if len(irq.vectors) != 0 {
		t.Fatal("masked event interrupted")
	}
	if err := r.Write32(RegInterruptMask, 0); err != nil {
		t.Fatal(err)
	}
	if len(irq.vectors) != 1 || irq.vectors[0] != 0 {
		t.Fatalf("event interrupt: %v", irq.vectors)
	}
	if err := r.SetLink(false); err != nil {
		t.Fatal(err)
	}
	if m.data[0x1044] != 1 || binary.LittleEndian.Uint32(m.data[0x1050:]) != 0 || r.eventTail != 2 {
		t.Fatal("missing link-down event")
	}
	if err := r.SetLink(true); err != nil {
		t.Fatal(err)
	}
	if r.eventTail != 2 {
		t.Fatal("full event ring was overwritten")
	}
	if err := r.Write32(RegEventHead, 5); !errors.Is(err, ErrRegister) {
		t.Fatal("unconsumed slots returned")
	}
	if err := r.Write32(RegEventHead, 3); err != nil {
		t.Fatal(err)
	}
	if m.data[0x1004] != 0 || binary.LittleEndian.Uint32(m.data[0x1010:]) != 1 || r.eventTail != 3 {
		t.Fatal("missing wrapped event")
	}
	if err := r.Write32(RegControl, 1); err != nil {
		t.Fatal(err)
	}
	if r.eventReady || r.eventBase != 0 || r.eventTail != 0 || !r.linkUp {
		t.Fatal("reset did not clear event queue or preserve link state")
	}
}

func TestKeepAliveEventRetryCoalescingAndReset(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0x4000)}}
	irq := &interruptCapture{}
	r, _ := NewRegisters(m, [6]byte{2, 0, 0, 0, 0, 7}, irq)
	r.queues, _ = NewQueueManager(m)
	for _, w := range [][2]uint32{{RegEventBaseLow, 0x1000}, {RegEventCaps, 64<<16 | 2}, {RegEventHead, 2}, {RegInterruptMask, 0}} {
		if err := r.Write32(w[0], w[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.KeepAliveTick(); err != nil || r.eventTail != 0 {
		t.Fatal("disabled keep-alive was published")
	}
	r.queues.eventGroups = 1 << 4
	r.queues.stats.rxDrops = 1<<32 + 2
	r.queues.stats.txDrops = 1<<32 + 3
	m.failAt = 0x1004
	if err := r.KeepAliveTick(); !errors.Is(err, errDMA) || !r.keepAlivePending || r.eventTail != 0 || len(irq.vectors) != 0 {
		t.Fatalf("event publication fault: %v", err)
	}
	m.failAt = 0
	if err := r.KeepAliveTick(); err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint16(m.data[0x1000:]) != 4 || m.data[0x1004] != 1 ||
		binary.LittleEndian.Uint64(m.data[0x1010:]) != 1<<32+2 || binary.LittleEndian.Uint64(m.data[0x1018:]) != 1<<32+3 ||
		r.eventTail != 1 || len(irq.vectors) != 1 {
		t.Fatal("keep-alive event or interrupt mismatch")
	}
	if err := r.KeepAliveTick(); err != nil || r.eventTail != 2 {
		t.Fatal("second keep-alive missing")
	}
	if err := r.KeepAliveTick(); err != nil || r.eventTail != 2 || !r.keepAlivePending {
		t.Fatal("full event ring did not coalesce keep-alive")
	}
	if err := r.Write32(RegEventHead, 3); err != nil || r.eventTail != 3 || r.keepAlivePending || m.data[0x1004] != 0 {
		t.Fatal("pending keep-alive not published across ring wrap")
	}
	if err := r.KeepAliveTick(); err != nil || !r.keepAlivePending {
		t.Fatal("missing pending keep-alive before reset")
	}
	r.Reset()
	if r.keepAlivePending || r.eventReady || r.eventTail != 0 {
		t.Fatal("reset retained keep-alive state")
	}
	if err := r.KeepAliveTick(); err != nil || r.keepAlivePending {
		t.Fatal("keep-alive tick survived reset")
	}
}

func TestEventQueueCannotOverlapAdminOrIO(t *testing.T) {
	m := &testAdminMemory{data: make([]byte, 0x8000)}
	r, _ := NewRegisters(m, [6]byte{2, 0, 0, 0, 0, 7}, &interruptCapture{})
	if err := r.EnableIO(&captureSender{}, 2); err != nil {
		t.Fatal(err)
	}
	for _, w := range [][2]uint32{{RegSQBaseLow, 0x1000}, {RegCQBaseLow, 0x2000},
		{RegSQCaps, 64<<16 | 8}, {RegCQCaps, 64<<16 | 8},
		{RegEventBaseLow, 0x1000}, {RegEventCaps, 64<<16 | 2}, {RegEventHead, 2}} {
		if err := r.Write32(w[0], w[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Write32(RegAdminDoorbell, 0); !errors.Is(err, ErrAdminQueue) {
		t.Fatal("overlapping admin queue accepted")
	}
	r.Reset()
	for _, w := range [][2]uint32{{RegSQBaseLow, 0x1000}, {RegCQBaseLow, 0x2000},
		{RegSQCaps, 64<<16 | 8}, {RegCQCaps, 64<<16 | 8}, {RegAdminDoorbell, 0},
		{RegEventBaseLow, 0x1000}, {RegEventCaps, 64<<16 | 2}} {
		if err := r.Write32(w[0], w[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Write32(RegEventHead, 2); !errors.Is(err, ErrRegister) {
		t.Fatal("overlapping event queue accepted")
	}
	if err := r.Write32(RegEventBaseLow, 0x3000); err != nil {
		t.Fatal(err)
	}
	if err := r.Write32(RegEventHead, 2); err != nil {
		t.Fatal(err)
	}
	if !r.queues.occupied(0x3000, 16) {
		t.Fatal("event ring missing from queue overlap checks")
	}
}

func TestRegisterReceiveFaultIsAcceptedOnce(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0xa000)}}
	irq := &interruptCapture{}
	r, _ := NewRegisters(m, [6]byte{2, 0, 0, 0, 0, 7}, irq)
	if err := r.EnableIO(&captureSender{}, 2); err != nil {
		t.Fatal(err)
	}
	for _, v := range [][2]uint32{{RegSQBaseLow, 0x1000}, {RegCQBaseLow, 0x2000}, {RegSQCaps, 64<<16 | 8}, {RegCQCaps, 64<<16 | 8}} {
		if err := r.Write32(v[0], v[1]); err != nil {
			t.Fatal(err)
		}
	}
	cq := m.data[0x1000:0x1040]
	cq[2], cq[3], cq[4], cq[5] = 3, 1, 0x20, 4
	binary.LittleEndian.PutUint16(cq[6:8], 2)
	binary.LittleEndian.PutUint32(cq[8:12], 1)
	binary.LittleEndian.PutUint32(cq[12:16], 0x5000)
	if err := r.Write32(RegAdminDoorbell, 1); err != nil {
		t.Fatal(err)
	}
	sq := m.data[0x1040:0x1080]
	sq[2], sq[3], sq[4], sq[6], sq[7] = 1, 1, 0x40, 1, 1
	binary.LittleEndian.PutUint16(sq[10:12], 2)
	binary.LittleEndian.PutUint32(sq[12:16], 0x4000)
	if err := r.Write32(RegAdminDoorbell, 2); err != nil {
		t.Fatal(err)
	}
	desc := m.data[0x4000:0x4010]
	binary.LittleEndian.PutUint16(desc[:2], 64)
	desc[3] = 0x1d
	binary.LittleEndian.PutUint16(desc[4:6], 9)
	binary.LittleEndian.PutUint32(desc[8:12], 0x6000)
	if err := r.Write32(SQDoorbellBase, 1); err != nil {
		t.Fatal(err)
	}
	if err := r.Write32(CQUnmaskBase, 1<<30); err != nil {
		t.Fatal(err)
	}
	m.failAt = 0x5003
	accepted, err := r.Receive(0, []byte("packet"))
	if !accepted || !errors.Is(err, errDMA) || len(irq.vectors) != 0 {
		t.Fatalf("%v %v %v", accepted, err, irq.vectors)
	}
	accepted, err = r.Receive(0, []byte("again"))
	if accepted || !errors.Is(err, ErrCompletionPending) {
		t.Fatalf("%v %v", accepted, err)
	}
	m.failAt = 0
	if err := r.RetryIO(0); err != nil {
		t.Fatal(err)
	}
	if len(irq.vectors) != 1 || irq.vectors[0] != 1 || string(m.data[0x6000:0x6006]) != "packet" {
		t.Fatalf("irq %v", irq.vectors)
	}
}

func TestPumpCompletionsContinuesPastBlockedQueue(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0x10000)}}
	r, _ := NewRegisters(m, [6]byte{2, 0, 0, 0, 0, 7}, &interruptCapture{})
	r.queues, _ = NewQueueManager(m)
	for id := uint16(0); id < 2; id++ {
		q, err := NewIOQueue(m, 2, 0x4000+uint64(id)*0x2000, 0x5000+uint64(id)*0x2000, 8, id, true)
		if err != nil {
			t.Fatal(err)
		}
		q.pending = &pendingCompletion{bytes: []byte{byte(id + 1), 0, 0, 1, 0, 0, 0, 0}}
		r.queues.sq[id] = &submissionQueue{queue: q, config: QueueConfig{CompletionID: id}}
	}
	m.failAt = 0x5003
	if err := r.PumpCompletions(); !errors.Is(err, errDMA) {
		t.Fatalf("expected blocked queue error, got %v", err)
	}
	if !r.IOPending(0) || r.IOPending(1) || m.data[0x7000] != 2 {
		t.Fatal("a blocked queue prevented an independent completion")
	}
	m.failAt = 0
	if err := r.PumpCompletions(); err != nil || r.IOPending(0) {
		t.Fatalf("blocked completion did not recover: %v", err)
	}
	r.queues.sq[0] = nil
	if err := r.PumpCompletions(); err != nil {
		t.Fatalf("destroyed queue remained scheduled: %v", err)
	}
}

func TestSQDoorbellQueueCoversEveryQueueID(t *testing.T) {
	for id := uint16(0); id < MaxIOQueues; id++ {
		if got, ok := SQDoorbellQueue(SQDoorbellBase + uint32(id)*4); !ok || got != id {
			t.Fatalf("doorbell for queue %d: %d %v", id, got, ok)
		}
	}
	for _, offset := range []uint32{SQDoorbellBase - 4, SQDoorbellBase + 2, SQDoorbellBase + MaxIOQueues*4, CQUnmaskBase} {
		if id, ok := SQDoorbellQueue(offset); ok {
			t.Fatalf("offset %#x decoded as queue %d", offset, id)
		}
	}
}

// A transport rejects frames shorter than an Ethernet header, so the device
// must not hand it one.
type runtRejectingSender struct{ captureSender }

func (s *runtRejectingSender) SendPacket(b []byte) error {
	if len(b) < 14 {
		return fmt.Errorf("runt frame of %d bytes reached the transport", len(b))
	}
	return s.captureSender.SendPacket(b)
}

func TestTransmitRuntChainCompletesAsDrop(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0x8000)}}
	r, _ := NewRegisters(m, [6]byte{2, 0, 0, 0, 0, 7}, &interruptCapture{})
	sender := &runtRejectingSender{}
	if err := r.EnableIO(sender, 2); err != nil {
		t.Fatal(err)
	}
	r.queues, _ = NewQueueManager(m)
	q, err := NewIOQueue(m, 8, 0x1000, 0x2000, 8, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	q.stats = &r.queues.stats
	r.queues.sq[0] = &submissionQueue{config: QueueConfig{CompletionID: 0}, queue: q}
	r.queues.cq[0] = &completionQueue{}
	copy(m.data[0x6000:], "0123456789abcdef")
	// One-byte and 13-byte chains are runts; 14 bytes is not. A zero-length
	// descriptor remains a malformed descriptor.
	for i, length := range []uint16{1, 13, 14} {
		copy(m.data[0x1000+i*16:], txDescriptor(0x6000, length, uint16(20+i), 1<<24|1<<26|1<<27|1<<28))
		if err := r.Write32(SQDoorbellBase, uint32(i+1)); err != nil {
			t.Fatalf("doorbell for %d-byte chain: %v", length, err)
		}
		cqe := m.data[0x2000+i*8 : 0x2008+i*8]
		if binary.LittleEndian.Uint16(cqe) != uint16(20+i) || cqe[3] != 1 || binary.LittleEndian.Uint16(cqe[6:]) != uint16(i+1) {
			t.Fatalf("completion for %d-byte chain: %x", length, cqe)
		}
	}
	if len(sender.frames) != 1 || string(sender.frames[0]) != "0123456789abcd" {
		t.Fatalf("frames %q", sender.frames)
	}
	if st := r.queues.stats; st.txDrops != 2 || st.txPackets != 1 || st.txBytes != 14 {
		t.Fatalf("stats %+v", st)
	}
	var resp [AdminCompletionSize]byte
	r.queues.basicStats(make([]byte, 64), &resp)
	if got := binary.LittleEndian.Uint64(resp[8+5*8:]); resp[2] != 0 || got != 2 {
		t.Fatalf("basic statistics TX drops: status %d count %d", resp[2], got)
	}
}
