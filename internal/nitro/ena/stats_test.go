// SPDX-License-Identifier: MIT OR Apache-2.0

package ena

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestBasicStatsAdminAndReset(t *testing.T) {
	mem := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0x6000)}}
	device, _ := NewAdminDevice([6]byte{2, 0, 0, 0, 0, 1})
	queue, _ := NewAdminQueue(mem, device, 8, 0x1000, 0x2000)
	mgr, _ := queue.EnableQueues()
	mgr.stats = basicStats{txBytes: 1<<33 + 7, txPackets: 3, rxBytes: 42, rxPackets: 2, rxDrops: 1}
	req := mem.data[0x1000:0x1040]
	req[2], req[3] = 11, 1
	if err := queue.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	mem.failAt = 0x2003
	if n, err := queue.Process(1); n != 0 || !errors.Is(err, errDMA) {
		t.Fatalf("completion fault: %d %v", n, err)
	}
	mem.failAt = 0
	if n, err := queue.Process(1); n != 1 || err != nil {
		t.Fatalf("retry: %d %v", n, err)
	}
	reply := mem.data[0x2000:0x2040]
	if reply[2] != 0 {
		t.Fatalf("status %d", reply[2])
	}
	for i, want := range []uint64{1<<33 + 7, 3, 42, 2, 1, 0, 0} {
		if got := binary.LittleEndian.Uint64(reply[8+i*8:]); got != want {
			t.Fatalf("counter %d: %d != %d", i, got, want)
		}
	}
	bad := mem.data[0x1040:0x1080]
	bad[2], bad[3], bad[16] = 11, 1, 1
	if err := queue.Doorbell(2); err != nil {
		t.Fatal(err)
	}
	if n, err := queue.Process(1); n != 1 || err != nil || mem.data[0x2042] != AdminStatusUnsupported {
		t.Fatal("accepted unsupported statistics")
	}
	queue.Reset()
	if mgr.stats != (basicStats{}) {
		t.Fatal("reset retained counters")
	}
}

func TestBasicStatsOversizeDrop(t *testing.T) {
	mem := &testAdminMemory{data: make([]byte, 0x6000)}
	r, _ := NewRegisters(mem, [6]byte{2, 0, 0, 0, 0, 1}, nil)
	if r.DropOversize() {
		t.Fatal("accepted oversized frame before queue manager setup")
	}
	r.queues, _ = NewQueueManager(mem)
	if !r.DropOversize() {
		t.Fatal("did not consume oversized frame")
	}
	if ok, err := r.Receive(0, make([]byte, 1523)); !ok || err != nil {
		t.Fatalf("oversize: %v %v", ok, err)
	}
	if _, ok, err := r.ReceiveAuto(make([]byte, 1523)); !ok || err != nil {
		t.Fatalf("auto oversize: %v %v", ok, err)
	}
	if r.queues.stats.rxDrops != 3 || r.queues.stats.rxPackets != 0 {
		t.Fatalf("bad drop stats: %+v", r.queues.stats)
	}
}
