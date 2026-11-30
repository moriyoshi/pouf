// SPDX-License-Identifier: MIT OR Apache-2.0

package ena

import (
	"encoding/binary"
	"errors"
	"testing"
)

var errDMA = errors.New("DMA fault")

type testAdminMemory struct {
	data                []byte
	failRead, failWrite bool
}

func (m *testAdminMemory) ReadGuest(addr uint64, dst []byte) error {
	if m.failRead || addr > uint64(len(m.data)) || uint64(len(dst)) > uint64(len(m.data))-addr {
		return errDMA
	}
	copy(dst, m.data[int(addr):int(addr)+len(dst)])
	return nil
}
func (m *testAdminMemory) WriteGuest(addr uint64, src []byte) error {
	if m.failWrite || addr > uint64(len(m.data)) || uint64(len(src)) > uint64(len(m.data))-addr {
		return errDMA
	}
	copy(m.data[int(addr):int(addr)+len(src)], src)
	return nil
}

func TestAdminQueueProcessAndRetry(t *testing.T) {
	m := &testAdminMemory{data: make([]byte, 0x4000)}
	d, _ := NewAdminDevice([6]byte{2, 0, 0, 0, 0, 1})
	q, err := NewAdminQueue(m, d, 2, 0x1000, 0x2000)
	if err != nil {
		t.Fatal(err)
	}
	req := m.data[0x1000:0x1040]
	binary.LittleEndian.PutUint16(req, 23)
	req[2], req[3], req[17] = 8, 1, 1
	if err := q.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	m.failWrite = true
	if n, err := q.Process(2); n != 0 || !errors.Is(err, errDMA) {
		t.Fatalf("%d %v", n, err)
	}
	m.failWrite = false
	if n, err := q.Process(2); n != 1 || err != nil {
		t.Fatalf("%d %v", n, err)
	}
	cq := m.data[0x2000:0x2040]
	if binary.LittleEndian.Uint16(cq[:2]) != 23 || cq[2] != 0 || cq[3] != 1 || binary.LittleEndian.Uint16(cq[6:8]) != 1 {
		t.Fatalf("bad CQ: %x", cq[:8])
	}
	if n, err := q.Process(2); n != 0 || err != nil {
		t.Fatalf("replayed: %d %v", n, err)
	}
}

func TestAdminQueuePhaseAndWrap(t *testing.T) {
	m := &testAdminMemory{data: make([]byte, 0x4000)}
	d, _ := NewAdminDevice([6]byte{2, 0, 0, 0, 0, 1})
	q, _ := NewAdminQueue(m, d, 2, 0x1000, 0x2000)
	for i := 0; i < 6; i++ {
		entry := m.data[0x1000+(i%2)*64:]
		binary.LittleEndian.PutUint16(entry, uint16(i))
		entry[2], entry[3] = 0xff, byte(1-(i/2)%2)
		if err := q.Doorbell(uint16(i + 1)); err != nil {
			t.Fatal(err)
		}
		if n, err := q.Process(1); n != 1 || err != nil {
			t.Fatalf("entry %d: %d %v", i, n, err)
		}
		cq := m.data[0x2000+(i%2)*64:]
		if binary.LittleEndian.Uint16(cq) != uint16(i) || cq[2] != AdminStatusUnsupported || cq[3] != byte(1-(i/2)%2) {
			t.Fatalf("entry %d: %x", i, cq[:8])
		}
	}
	q.Reset()
	if err := q.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	m.data[0x1003] = 0
	if n, err := q.Process(1); n != 0 || err != nil {
		t.Fatalf("unowned: %d %v", n, err)
	}
	m.data[0x1003] = 1
	m.failRead = true
	if n, err := q.Process(1); n != 0 || !errors.Is(err, errDMA) {
		t.Fatalf("read fault: %d %v", n, err)
	}
	m.failRead = false
	if n, err := q.Process(1); n != 1 || err != nil {
		t.Fatalf("retry: %d %v", n, err)
	}
}

func TestAdminQueueInvalidRanges(t *testing.T) {
	m := &testAdminMemory{data: make([]byte, 0x4000)}
	d, _ := NewAdminDevice([6]byte{2, 0, 0, 0, 0, 1})
	for _, p := range [][2]uint64{{0, 0x2000}, {0x1001, 0x2000}, {0x1000, 0x1000}, {(1 << 48) - 4096, 0x2000}} {
		depth := uint16(2)
		if p[0] == (1<<48)-4096 {
			depth = 128
		}
		if _, err := NewAdminQueue(m, d, depth, p[0], p[1]); !errors.Is(err, ErrAdminQueue) {
			t.Fatalf("%x: %v", p, err)
		}
	}
}

func TestAdminQueuesCanSharePagesWithoutOverlapping(t *testing.T) {
	m := &testAdminMemory{data: make([]byte, 0x4000)}
	d, err := NewAdminDevice([6]byte{2, 0, 0, 0, 0, 1})
	if err != nil {
		t.Fatal(err)
	}
	// 32 entries per ring: both begin within a page and the SQ crosses a
	// page boundary. Adjacent rings are valid; overlapping ranges are not.
	q, err := NewAdminQueue(m, d, 32, 0x1c40, 0x2440)
	if err != nil {
		t.Fatal(err)
	}
	request := m.data[0x1c40:0x1c80]
	binary.LittleEndian.PutUint16(request, 17)
	request[2], request[3], request[17] = 8, 1, 1
	if err := q.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	if n, err := q.Process(1); err != nil || n != 1 {
		t.Fatalf("process: %d %v", n, err)
	}
	completion := m.data[0x2440:0x2480]
	if binary.LittleEndian.Uint16(completion) != 17 || completion[2] != 0 || completion[3] != 1 {
		t.Fatalf("completion: %x", completion[:8])
	}
	if _, err := NewAdminQueue(m, d, 32, 0x1c40, 0x2400); !errors.Is(err, ErrAdminQueue) {
		t.Fatalf("overlapping rings accepted: %v", err)
	}
	if _, err := NewAdminQueue(m, d, 32, 0x1c20, 0x2440); !errors.Is(err, ErrAdminQueue) {
		t.Fatalf("misaligned ring accepted: %v", err)
	}
}

func TestAdminQueuePartialBatchAndBudget(t *testing.T) {
	m := &testAdminMemory{data: make([]byte, 0x4000)}
	d, _ := NewAdminDevice([6]byte{2, 0, 0, 0, 0, 1})
	q, _ := NewAdminQueue(m, d, 2, 0x1000, 0x2000)
	m.data[0x1002], m.data[0x1003] = 0xff, 1
	m.data[0x1042], m.data[0x1043] = 0xff, 0
	if err := q.Doorbell(2); err != nil {
		t.Fatal(err)
	}
	if n, err := q.Process(3); n != 0 || !errors.Is(err, ErrAdminQueue) {
		t.Fatalf("budget: %d %v", n, err)
	}
	if n, err := q.Process(2); n != 1 || err != nil {
		t.Fatalf("partial: %d %v", n, err)
	}
	if n, err := q.Process(2); n != 0 || err != nil {
		t.Fatalf("unowned: %d %v", n, err)
	}
	m.data[0x1043] = 1
	if n, err := q.Process(2); n != 1 || err != nil {
		t.Fatalf("resume: %d %v", n, err)
	}
	if got := binary.LittleEndian.Uint16(m.data[0x2046:0x2048]); got != 2 {
		t.Fatalf("head = %d", got)
	}
}
