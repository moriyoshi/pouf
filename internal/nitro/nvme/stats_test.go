// SPDX-License-Identifier: MIT OR Apache-2.0

package nvme

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"testing"
	"time"
)

func TestEBSStatsRecordsCompletedIO(t *testing.T) {
	mem := make(ram, 0x10000)
	id := testIdentity()
	id.CapacityBytes = 1 << 20
	r, err := NewRegistersWithBackend(mem, id, newTestDisk(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	admin := func(op byte, d10, d11 uint32, ptr uint64) {
		t.Helper()
		cmd := make([]byte, 64)
		cmd[0] = op
		binary.LittleEndian.PutUint64(cmd[24:], ptr)
		binary.LittleEndian.PutUint32(cmd[40:], d10)
		binary.LittleEndian.PutUint32(cmd[44:], d11)
		status, _, handled, err := r.adminCommand(cmd)
		if !handled || status != 0 || err != nil {
			t.Fatalf("admin %x: status=%x handled=%t err=%v", op, status, handled, err)
		}
	}
	for qid := uint32(1); qid <= 2; qid++ {
		sq := uint64(0x3000 + (qid-1)*0x2000)
		admin(5, 3<<16|qid, 1, sq+0x1000)
		admin(1, 3<<16|qid, qid<<16|1, sq)
	}
	copy(mem[0x7000:0x7400], bytes.Repeat([]byte{0x37}, 1024))
	q1, q2 := r.io[1].queue, r.io[2].queue
	copy(mem[q1.sqBase:], ioCommand(1, 1, 2, 2, 0x7000, 0))
	copy(mem[q2.sqBase:], ioCommand(2, 2, 2, 2, 0x8000, 0))
	for _, q := range []*AdminQueue{q1, q2} {
		if n, err := q.Submit(1, 1); n != 1 || err != nil {
			t.Fatalf("submit: %d %v", n, err)
		}
	}
	if !bytes.Equal(mem[0x7000:0x7400], mem[0x8000:0x8400]) {
		t.Fatal("read data differs")
	}
	// An error completion must not change successful-I/O counters.
	copy(mem[q1.sqBase+64:], ioCommand(2, 3, 2048, 1, 0x9000, 0))
	if n, err := q1.Submit(2, 1); n != 1 || err != nil {
		t.Fatalf("error completion: %d %v", n, err)
	}
	// An unprocessed request is reflected in the current queue length.
	copy(mem[q2.sqBase+64:], ioCommand(1, 4, 8, 1, 0x7000, 0))
	if n, err := q2.Submit(2, 0); n != 0 || err != nil {
		t.Fatalf("queue request: %d %v", n, err)
	}
	cmd := make([]byte, 64)
	cmd[0] = 2
	binary.LittleEndian.PutUint32(cmd[4:], 1)
	binary.LittleEndian.PutUint64(cmd[24:], 0xa000)
	// Match the AWS utility's 1024 zero-based dwords; only the 4096-byte page
	// may be written, even though the request asks for one extra dword.
	binary.LittleEndian.PutUint32(cmd[40:], ebsStatsLogID|1024<<16)
	copy(mem[0xb000:0xb004], []byte{1, 2, 3, 4})
	status, _, handled, err := r.adminCommand(cmd)
	if !handled || status != 0 || err != nil {
		t.Fatalf("statistics: %x %t %v", status, handled, err)
	}
	page := mem[0xa000:0xb000]
	if binary.LittleEndian.Uint32(page) != ebsStatsMagic ||
		binary.LittleEndian.Uint64(page[8:]) != 1 || binary.LittleEndian.Uint64(page[16:]) != 1 ||
		binary.LittleEndian.Uint64(page[24:]) != 1024 || binary.LittleEndian.Uint64(page[32:]) != 1024 ||
		binary.LittleEndian.Uint64(page[88:]) != 1 || !bytes.Equal(mem[0xb000:0xb004], []byte{1, 2, 3, 4}) {
		t.Fatalf("unexpected statistics: %x", page[:96])
	}
	for _, off := range []int{512, 2056} {
		if binary.LittleEndian.Uint64(page[off:]) != ebsLatencyBins {
			t.Fatal("missing latency bins")
		}
		var sum uint32
		for i := 0; i < ebsLatencyBins; i++ {
			sum += binary.LittleEndian.Uint32(page[off+8+i*24+16:])
		}
		if sum != 1 {
			t.Fatalf("histogram total=%d", sum)
		}
	}
	short := bytes.Clone(cmd)
	binary.LittleEndian.PutUint32(short[40:], ebsStatsLogID)
	copy(mem[0xa004:0xa008], []byte{5, 6, 7, 8})
	if status, _, handled, err := r.adminCommand(short); !handled || status != 0 || err != nil || !bytes.Equal(mem[0xa004:0xa008], []byte{5, 6, 7, 8}) {
		t.Fatalf("short statistics transfer: %x %t %v", status, handled, err)
	}
	r.Reset()
	if r.stats.readOps != 1 || r.stats.writeOps != 1 {
		t.Fatal("controller reset lost attachment statistics")
	}
	for _, change := range []func([]byte){
		func(c []byte) { binary.LittleEndian.PutUint32(c[4:], 2) },
		func(c []byte) { c[48] = 4 },
		func(c []byte) { c[24] = 1 },
	} {
		bad := bytes.Clone(cmd)
		change(bad)
		if s, _, handled, err := r.adminCommand(bad); !handled || s != statusInvalidField || err != nil {
			t.Fatalf("invalid request: %x %t %v", s, handled, err)
		}
	}
}

func TestEBSStatsSaturationAndCompletionFailure(t *testing.T) {
	stats := ebsStats{readOps: math.MaxUint64, readBytes: math.MaxUint64 - 1, readUS: math.MaxUint64 - 1}
	stats.readBins[0] = math.MaxUint32
	cmd := ioCommand(2, 1, 0, 1, 0x3000, 0)
	binary.LittleEndian.PutUint16(cmd[48:50], math.MaxUint16)
	stats.record(cmd, 0, 512, 0)
	if stats.readOps != math.MaxUint64 || stats.readBytes != math.MaxUint64 || stats.readBins[0] != math.MaxUint32 {
		t.Fatalf("statistics wrapped: %+v", stats)
	}
	stats.record(cmd, 0, 512, 3*time.Microsecond)
	if stats.readUS != math.MaxUint64 || stats.readBins[2] != 1 {
		t.Fatal("elapsed time or histogram incorrect")
	}
	mem := failingMemory{ram: make(ram, 0x8000), failWrite: 0x200e}
	id := testIdentity()
	id.CapacityBytes = 1 << 20
	ex, err := NewIOExecutor(mem, newTestDisk(t), 4096, id)
	if err != nil {
		t.Fatal(err)
	}
	q, err := NewIOQueue(ex, 1, 0x1000, 0x2000, 2, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	var uncommitted ebsStats
	q.stats = &uncommitted
	copy(mem.ram[0x1000:], ioCommand(2, 1, 0, 1, 0x3000, 0))
	if _, err := q.Submit(1, 2); !errors.Is(err, errMissing) || uncommitted.readOps != 0 {
		t.Fatalf("unpublished completion counted: %+v %v", uncommitted, err)
	}
}
