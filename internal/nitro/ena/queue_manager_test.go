// SPDX-License-Identifier: MIT OR Apache-2.0

package ena

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestQueueLifecycleAndTransactionalPhase(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0xa000)}}
	d, _ := NewAdminDevice([6]byte{2, 0, 0, 0, 0, 1})
	a, err := NewAdminQueue(m, d, 8, 0x1000, 0x2000)
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := a.EnableQueues()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = a.EnableQueues(); !errors.Is(err, ErrAdminQueue) {
		t.Fatal("enabled twice")
	}
	run := func(idx int, req []byte) []byte {
		t.Helper()
		copy(m.data[0x1000+idx*64:], req)
		if err := a.Doorbell(uint16(idx + 1)); err != nil {
			t.Fatal(err)
		}
		if n, err := a.Process(1); n != 1 || err != nil {
			t.Fatalf("cmd %d: %d %v", idx, n, err)
		}
		return m.data[0x2000+idx*64 : 0x2040+idx*64]
	}
	cq := make([]byte, 64)
	cq[2], cq[3], cq[5] = 3, 1, 2
	binary.LittleEndian.PutUint16(cq[6:8], 2)
	binary.LittleEndian.PutUint32(cq[12:16], 0x5000)
	copy(m.data[0x1000:], cq)
	if err := a.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	m.failAt = 0x2003
	if n, err := a.Process(1); n != 0 || !errors.Is(err, errDMA) {
		t.Fatalf("phase failure: %d %v", n, err)
	}
	if _, ok := mgr.CompletionConfig(0); ok {
		t.Fatal("failed completion committed CQ")
	}
	if m.data[0x2003] != 0 {
		t.Fatal("phase became visible")
	}
	m.failAt = 0
	if n, err := a.Process(1); n != 1 || err != nil {
		t.Fatalf("retry: %d %v", n, err)
	}
	if _, ok := mgr.CompletionConfig(0); !ok {
		t.Fatal("CQ missing")
	}
	c := m.data[0x2000:0x2040]
	if c[2] != 0 || c[3] != 1 || binary.LittleEndian.Uint32(c[20:24]) != CQUnmaskBase {
		t.Fatalf("CQ response: %x", c[:24])
	}
	sq := make([]byte, 64)
	sq[2], sq[3], sq[4], sq[6], sq[7] = 1, 1, 0x20, 1, 1
	binary.LittleEndian.PutUint16(sq[10:12], 2)
	binary.LittleEndian.PutUint32(sq[12:16], 0x4000)
	c = run(1, sq)
	if c[2] != 0 || binary.LittleEndian.Uint32(c[12:16]) != SQDoorbellBase {
		t.Fatalf("SQ response: %x", c[:16])
	}
	io, ok := mgr.Queue(0)
	if !ok {
		t.Fatal("SQ missing")
	}
	copy(m.data[0x4000:], txDescriptor(0x6000, 14, 19, 1<<24|1<<26|1<<27|1<<28))
	copy(m.data[0x6000:], "frame-ethernet")
	if err := io.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	sender := &captureSender{}
	if sent, err := io.Transmit(sender, 1514); !sent || err != nil || len(sender.frames) != 1 || string(sender.frames[0]) != "frame-ethernet" {
		t.Fatalf("managed transmit: %v %v", sent, err)
	}
	if binary.LittleEndian.Uint16(m.data[0x5000:0x5002]) != 19 {
		t.Fatal("missing TX completion")
	}
	destroyCQ := make([]byte, 64)
	destroyCQ[2], destroyCQ[3] = 4, 1
	if c = run(2, destroyCQ); c[2] != AdminStatusBusy {
		t.Fatalf("destroy busy CQ: %d", c[2])
	}
	destroySQ := make([]byte, 64)
	destroySQ[2], destroySQ[3], destroySQ[6] = 2, 1, 0x20
	if err := io.Doorbell(2); err != nil {
		t.Fatal(err)
	}
	if c = run(3, destroySQ); c[2] != AdminStatusBusy {
		t.Fatalf("destroy active SQ: %d", c[2])
	}
	io.Reset()
	if c = run(4, destroySQ); c[2] != 0 {
		t.Fatalf("destroy SQ: %d", c[2])
	}
	if _, ok := mgr.Queue(0); ok {
		t.Fatal("SQ retained")
	}
	if c = run(5, destroyCQ); c[2] != 0 {
		t.Fatalf("destroy CQ: %d", c[2])
	}
	if _, ok := mgr.CompletionConfig(0); ok {
		t.Fatal("CQ retained")
	}
}

func TestQueueMemoryOverlapAndReset(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0xa000)}}
	d, _ := NewAdminDevice([6]byte{2, 0, 0, 0, 0, 1})
	a, _ := NewAdminQueue(m, d, 8, 0x1000, 0x2000)
	mgr, _ := a.EnableQueues()
	req := m.data[0x1000:0x1040]
	req[2], req[3], req[5] = 3, 1, 4
	binary.LittleEndian.PutUint16(req[6:8], 2)
	binary.LittleEndian.PutUint32(req[12:16], 0x2000)
	if err := a.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	if n, err := a.Process(1); n != 1 || err != nil {
		t.Fatalf("%d %v", n, err)
	}
	if m.data[0x2002] != AdminStatusIllegal {
		t.Fatalf("overlap status %d", m.data[0x2002])
	}
	a.Reset()
	if _, ok := mgr.CompletionConfig(0); ok {
		t.Fatal("reset retained CQ")
	}
}

func TestDestroyReceiveQueueWithPostedBuffers(t *testing.T) {
	m := &testAdminMemory{data: make([]byte, 0x5000)}
	mgr, _ := NewQueueManager(m)
	io, err := NewIOQueue(m, 2, 0x1000, 0x2000, 16, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := io.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	mgr.cq[0] = &completionQueue{owner: 0}
	mgr.sq[0] = &submissionQueue{config: QueueConfig{Direction: 2}, queue: io}
	req := make([]byte, 64)
	req[2], req[6] = 2, 0x40
	var reply [64]byte
	io.pending = &pendingCompletion{}
	mgr.prepare(req, &reply)
	if reply[2] != AdminStatusBusy {
		t.Fatal("accepted unpublished completion")
	}
	io.pending = nil
	commit, rollback := mgr.prepare(req, &reply)
	if reply[2] != 0 || commit == nil || rollback == nil {
		t.Fatal("posted buffers prevented teardown")
	}
	commit()
	if mgr.sq[0] != nil || mgr.cq[0].owner != -1 {
		t.Fatal("queue was not removed")
	}
	rollback()
	if mgr.sq[0] == nil || mgr.cq[0].owner != 0 || io.sq.tail != 1 {
		t.Fatal("failed teardown did not restore queue")
	}
}

func TestAdvertisedQueueLimitsRequireOptIn(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0x6000)}}
		d, _ := NewAdminDevice([6]byte{2, 0, 0, 0, 0, 1})
		a, _ := NewAdminQueue(m, d, 2, 0x1000, 0x2000)
		if enabled {
			if _, err := a.EnableQueues(); err != nil {
				t.Fatal(err)
			}
		}
		req := m.data[0x1000:0x1040]
		req[2], req[3], req[17] = 8, 1, 1
		if err := a.Doorbell(1); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Process(1); err != nil {
			t.Fatal(err)
		}
		features := binary.LittleEndian.Uint32(m.data[0x2010:0x2014])
		if (features&4 != 0) != enabled {
			t.Fatalf("enabled=%v features=%x", enabled, features)
		}
		req = m.data[0x1040:0x1080]
		req[2], req[3], req[17] = 8, 1, 2
		if err := a.Doorbell(2); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Process(1); err != nil {
			t.Fatal(err)
		}
		resp := m.data[0x2040:0x2080]
		if !enabled && resp[2] != AdminStatusUnsupported {
			t.Fatalf("status %d", resp[2])
		}
		if enabled && (resp[2] != 0 || binary.LittleEndian.Uint32(resp[8:12]) != maxIOQueues ||
			binary.LittleEndian.Uint32(resp[12:16]) != 4096 || binary.LittleEndian.Uint16(resp[36:38]) != 32 ||
			binary.LittleEndian.Uint16(resp[38:40]) != 32) {
			t.Fatalf("limits %x", resp)
		}
	}
}

func TestOffloadAndEventNegotiation(t *testing.T) {
	m := &testAdminMemory{data: make([]byte, 0x4000)}
	mgr, _ := NewQueueManager(m)
	for _, feature := range []byte{11, 26} {
		req := make([]byte, 64)
		req[2], req[17] = 8, feature
		var reply [64]byte
		reply[2] = AdminStatusUnsupported
		commit, _ := mgr.prepare(req, &reply)
		want := uint64(0xf000000ff)
		if feature == 26 {
			want = 1 | 1<<4
		}
		if commit != nil || reply[2] != 0 || binary.LittleEndian.Uint64(reply[8:16]) != want {
			t.Fatalf("feature %d: %x", feature, reply)
		}
		if feature == 11 && binary.LittleEndian.Uint32(reply[16:20]) != 15 {
			t.Fatal("RX checksum capabilities not enabled")
		}
	}
	req := make([]byte, 64)
	req[2], req[17] = 9, 26
	var reply [64]byte
	reply[2] = AdminStatusUnsupported
	mgr.prepare(req, &reply)
	if reply[2] != 0 {
		t.Fatal("empty event config rejected")
	}
	binary.LittleEndian.PutUint32(req[24:28], 1)
	reply[2] = AdminStatusUnsupported
	commit, rollback := mgr.prepare(req, &reply)
	if reply[2] != 0 || commit == nil || rollback == nil {
		t.Fatal("link event rejected")
	}
	commit()
	if mgr.eventGroups != 1 {
		t.Fatal("event configuration not committed")
	}
	rollback()
	if mgr.eventGroups != 0 {
		t.Fatal("event configuration not rolled back")
	}
	binary.LittleEndian.PutUint32(req[24:28], 2)
	reply[2] = AdminStatusUnsupported
	mgr.prepare(req, &reply)
	if reply[2] != AdminStatusIllegal {
		t.Fatal("unsupported event accepted")
	}
}

func TestLinkConfigurationFeature(t *testing.T) {
	m := &testAdminMemory{data: make([]byte, 0x4000)}
	mgr, _ := NewQueueManager(m)
	req := make([]byte, 64)
	req[2], req[17] = 8, 27
	var reply [64]byte
	reply[2] = AdminStatusUnsupported
	commit, rollback := mgr.prepare(req, &reply)
	if commit != nil || rollback != nil || reply[2] != 0 ||
		binary.LittleEndian.Uint32(reply[8:12]) != 10000 ||
		binary.LittleEndian.Uint32(reply[12:16]) != 1<<3 ||
		binary.LittleEndian.Uint32(reply[16:20]) != 1<<1 {
		t.Fatalf("invalid link configuration: %x", reply)
	}
	req[18] = 1
	reply = [64]byte{2: AdminStatusUnsupported}
	mgr.prepare(req, &reply)
	if reply[2] != AdminStatusUnsupported {
		t.Fatal("unsupported link feature version accepted")
	}
}

func TestHardwareHintsFeature(t *testing.T) {
	m := &testAdminMemory{data: make([]byte, 0x4000)}
	mgr, _ := NewQueueManager(m)
	req := make([]byte, 64)
	req[2], req[17] = 8, 3
	var reply [64]byte
	reply[2] = AdminStatusUnsupported
	commit, rollback := mgr.prepare(req, &reply)
	if commit != nil || rollback != nil || reply[2] != 0 {
		t.Fatalf("hardware hints failed: %x", reply)
	}
	for off := 8; off < 40; off += 2 {
		want := uint16(0)
		if off == 20 || off == 22 {
			want = 32
		}
		if got := binary.LittleEndian.Uint16(reply[off:]); got != want {
			t.Fatalf("hint at offset %d: got %d want %d", off, got, want)
		}
	}
	req[18] = 1
	reply = [64]byte{2: AdminStatusUnsupported}
	mgr.prepare(req, &reply)
	if reply[2] != AdminStatusUnsupported {
		t.Fatal("unsupported hardware hints version accepted")
	}
}

func TestExtendedQueueLimits(t *testing.T) {
	m := &testAdminMemory{data: make([]byte, 0x4000)}
	mgr, _ := NewQueueManager(m)
	req := make([]byte, 64)
	req[2], req[17], req[18] = 8, 7, 1
	var reply [64]byte
	reply[2] = AdminStatusUnsupported
	commit, rollback := mgr.prepare(req, &reply)
	if commit != nil || rollback != nil || reply[2] != 0 || reply[8] != 1 {
		t.Fatalf("extended queue discovery: %x", reply)
	}
	for off := 12; off < 28; off += 4 {
		if got := binary.LittleEndian.Uint32(reply[off:]); got != maxIOQueues/2 {
			t.Fatalf("queue count at %d: %d", off, got)
		}
	}
	for off := 28; off < 44; off += 4 {
		if got := binary.LittleEndian.Uint32(reply[off:]); got != 4096 {
			t.Fatalf("queue depth at %d: %d", off, got)
		}
	}
	if binary.LittleEndian.Uint32(reply[44:]) != 255 || binary.LittleEndian.Uint16(reply[48:]) != 32 || binary.LittleEndian.Uint16(reply[50:]) != 32 {
		t.Fatalf("extended header or descriptor limits: %x", reply)
	}
	req[18] = 0
	reply = [64]byte{2: AdminStatusUnsupported}
	mgr.prepare(req, &reply)
	if reply[2] != AdminStatusUnsupported {
		t.Fatal("accepted an unsupported version")
	}
	req[18] = 2
	reply = [64]byte{2: AdminStatusUnsupported}
	mgr.prepare(req, &reply)
	if reply[2] != 0 || reply[8] != 1 {
		t.Fatal("did not negotiate the supported version")
	}
}

func TestEightQueuePairsCanTransfer(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0x24000)}}
	mgr, _ := NewQueueManager(m)
	mgr.vectorCount = MaxQueuePairs + 1
	for id := 0; id < 2*MaxQueuePairs; id++ {
		cq := make([]byte, 64)
		cq[2], cq[3], cq[4], cq[5] = 3, 1, 0x20, 4
		binary.LittleEndian.PutUint16(cq[6:], 2)
		binary.LittleEndian.PutUint32(cq[8:], uint32(id/2+1))
		binary.LittleEndian.PutUint32(cq[12:], uint32(0x2000+id*0x2000))
		var response [64]byte
		commit, _ := mgr.prepare(cq, &response)
		if response[2] != 0 || commit == nil || binary.LittleEndian.Uint16(response[8:]) != uint16(id) {
			t.Fatalf("CQ %d: %x", id, response)
		}
		commit()
		sq := make([]byte, 64)
		sq[2], sq[3], sq[4], sq[6], sq[7] = 1, 1, 0x20, 1, 1
		if id%2 != 0 {
			sq[4] = 0x40
		}
		binary.LittleEndian.PutUint16(sq[8:], uint16(id))
		binary.LittleEndian.PutUint16(sq[10:], 2)
		binary.LittleEndian.PutUint32(sq[12:], uint32(0x1000+id*0x2000))
		response = [64]byte{}
		commit, _ = mgr.prepare(sq, &response)
		if response[2] != 0 || commit == nil || binary.LittleEndian.Uint16(response[8:]) != uint16(id) || binary.LittleEndian.Uint32(response[12:]) != SQDoorbellBase+uint32(id)*4 {
			t.Fatalf("SQ %d: %x", id, response)
		}
		commit()
	}
	tx, _ := mgr.Queue(2*MaxQueuePairs - 2)
	txBase := 0x1000 + (2*MaxQueuePairs-2)*0x2000
	copy(m.data[0x22000:], "frame-ethernet")
	copy(m.data[txBase:], txDescriptor(0x22000, 14, 19, 1<<24|1<<26|1<<27|1<<28))
	if err := tx.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	sender := &captureSender{}
	if sent, err := tx.Transmit(sender, 1514); !sent || err != nil || len(sender.frames) != 1 || string(sender.frames[0]) != "frame-ethernet" {
		t.Fatalf("last TX queue: sent=%v err=%v frames=%q", sent, err, sender.frames)
	}
	rx, _ := mgr.Queue(2*MaxQueuePairs - 1)
	rxBase := 0x1000 + (2*MaxQueuePairs-1)*0x2000
	d := m.data[rxBase : rxBase+16]
	binary.LittleEndian.PutUint16(d, 64)
	d[3] = 0x1d
	binary.LittleEndian.PutUint16(d[4:], 8)
	binary.LittleEndian.PutUint32(d[8:], 0x23000)
	if err := rx.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	if err := rx.Receive([]byte("packet")); err != nil || string(m.data[0x23000:0x23006]) != "packet" {
		t.Fatalf("last RX queue: %v", err)
	}
}

func TestSetMTU(t *testing.T) {
	m := &testAdminMemory{data: make([]byte, 0x4000)}
	mgr, _ := NewQueueManager(m)
	req := make([]byte, 64)
	req[2], req[17] = 9, 14
	binary.LittleEndian.PutUint32(req[20:24], MaxMTU)
	var reply [64]byte
	commit, rollback := mgr.prepare(req, &reply)
	if reply[2] != 0 || commit == nil || mgr.mtu != 1500 {
		t.Fatal("valid MTU not prepared transactionally")
	}
	commit()
	if mgr.mtu != MaxMTU {
		t.Fatal("MTU not committed")
	}
	rollback()
	if mgr.mtu != 1500 {
		t.Fatal("MTU not rolled back")
	}
	binary.LittleEndian.PutUint32(req[20:24], MaxMTU+1)
	reply[2] = AdminStatusUnsupported
	mgr.prepare(req, &reply)
	if reply[2] != AdminStatusIllegal {
		t.Fatal("unsupported MTU accepted")
	}
}

func TestManagedTXCompletionQueueAcrossPage(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0xa000)}}
	d, _ := NewAdminDevice([6]byte{2, 0, 0, 0, 0, 1})
	a, err := NewAdminQueue(m, d, 8, 0x1000, 0x2000)
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := a.EnableQueues()
	if err != nil {
		t.Fatal(err)
	}
	command := func(idx int, req []byte) {
		t.Helper()
		copy(m.data[0x1000+idx*64:], req)
		if err := a.Doorbell(uint16(idx + 1)); err != nil {
			t.Fatal(err)
		}
		if n, err := a.Process(1); n != 1 || err != nil || m.data[0x2002+idx*64] != 0 {
			t.Fatalf("admin %d: n=%d err=%v status=%d", idx, n, err, m.data[0x2002+idx*64])
		}
	}
	cq := make([]byte, 64)
	cq[2], cq[3], cq[5] = 3, 1, 2
	binary.LittleEndian.PutUint16(cq[6:8], 2)
	binary.LittleEndian.PutUint32(cq[12:16], 0x5ff8)
	command(0, cq)
	sq := make([]byte, 64)
	sq[2], sq[3], sq[4], sq[6], sq[7] = 1, 1, 0x20, 1, 1
	binary.LittleEndian.PutUint16(sq[10:12], 2)
	binary.LittleEndian.PutUint32(sq[12:16], 0x4000)
	command(1, sq)
	q, ok := mgr.Queue(0)
	if !ok {
		t.Fatal("missing queue")
	}
	copy(m.data[0x8000:], "first-ethernetsecond-ethernet")
	copy(m.data[0x4000:], txDescriptor(0x8000, 14, 17, 1<<24|1<<26|1<<27|1<<28))
	copy(m.data[0x4010:], txDescriptor(0x800e, 15, 18, 1<<24|1<<26|1<<27|1<<28))
	if err := q.Doorbell(2); err != nil {
		t.Fatal(err)
	}
	sender := &captureSender{}
	for i := 0; i < 2; i++ {
		if sent, err := q.Transmit(sender, 1514); !sent || err != nil {
			t.Fatalf("packet %d: %v %v", i, sent, err)
		}
	}
	if len(sender.frames) != 2 || string(sender.frames[0]) != "first-ethernet" || string(sender.frames[1]) != "second-ethernet" {
		t.Fatalf("frames %q", sender.frames)
	}
	for i, want := range []uint16{17, 18} {
		at := 0x5ff8 + i*8
		if id := binary.LittleEndian.Uint16(m.data[at : at+2]); id != want || m.data[at+3] != 1 {
			t.Fatalf("completion %d: %x", i, m.data[at:at+8])
		}
	}
}
