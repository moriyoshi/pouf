// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"encoding/binary"
	"errors"
	"testing"

	"pouf/internal/nitro/ena"
)

var errTestDMA = errors.New("test DMA fault")

type testMemory struct {
	data   []byte
	failAt uint64
}

func (m *testMemory) ReadGuest(addr uint64, data []byte) error {
	if addr > uint64(len(m.data)) || uint64(len(data)) > uint64(len(m.data))-addr {
		return errTestDMA
	}
	copy(data, m.data[addr:])
	return nil
}

func (m *testMemory) WriteGuest(addr uint64, data []byte) error {
	if m.failAt != 0 && addr == m.failAt {
		return errTestDMA
	}
	if addr > uint64(len(m.data)) || uint64(len(data)) > uint64(len(m.data))-addr {
		return errTestDMA
	}
	copy(m.data[addr:], data)
	return nil
}

type testSender struct{ frames int }

func (s *testSender) SendPacket([]byte) error { s.frames++; return nil }

type testIRQ struct{}

func (testIRQ) Notify(uint16) {}

// Every implemented SQ doorbell, not only the first eight queue IDs, must
// report a pending TX completion so the QEMU shim arms its retry timer.
func TestWriteStatusReportsPendingCompletionOnEveryQueueID(t *testing.T) {
	mem := &testMemory{data: make([]byte, 0x40000)}
	regs, err := ena.NewRegisters(mem, [6]byte{2, 0, 0, 0, 0, 7}, testIRQ{})
	if err != nil {
		t.Fatal(err)
	}
	sender := &testSender{}
	if err := regs.EnableIO(sender, ena.MaxQueuePairs+1); err != nil {
		t.Fatal(err)
	}
	write := func(offset, value uint32) {
		t.Helper()
		if err := regs.Write32(offset, value); err != nil {
			t.Fatalf("register %#x: %v", offset, err)
		}
	}
	write(ena.RegSQBaseLow, 0x1000)
	write(ena.RegCQBaseLow, 0x2000)
	write(ena.RegSQCaps, 64<<16|32)
	write(ena.RegCQCaps, 64<<16|32)
	slot := 0
	admin := func(cmd []byte) []byte {
		t.Helper()
		cmd[3] |= 1
		copy(mem.data[0x1000+slot*64:], cmd)
		slot++
		write(ena.RegAdminDoorbell, uint32(slot))
		reply := mem.data[0x2000+(slot-1)*64 : 0x2000+slot*64]
		if reply[2] != 0 || reply[3]&1 != 1 {
			t.Fatalf("admin command %d: %x", slot-1, reply[:16])
		}
		return reply
	}
	// Create TX queues on every implemented ID; IDs are allocated in order.
	last := uint16(ena.MaxIOQueues - 1)
	cqBase := func(id uint16) uint64 { return 0x10000 + uint64(id)*0x1000 }
	sqBase := func(id uint16) uint64 { return 0x20000 + uint64(id)*0x1000 }
	for id := uint16(0); id <= last; id++ {
		cq := make([]byte, 64)
		cq[2], cq[4], cq[5] = 3, 0x20, 2
		binary.LittleEndian.PutUint16(cq[6:], 8)
		binary.LittleEndian.PutUint32(cq[8:], 1)
		binary.LittleEndian.PutUint32(cq[12:], uint32(cqBase(id)))
		if got := binary.LittleEndian.Uint16(admin(cq)[8:]); got != id {
			t.Fatalf("CQ ID %d, want %d", got, id)
		}
		sq := make([]byte, 64)
		sq[2], sq[4], sq[6], sq[7] = 1, 0x20, 1, 1
		binary.LittleEndian.PutUint16(sq[8:], id)
		binary.LittleEndian.PutUint16(sq[10:], 8)
		binary.LittleEndian.PutUint32(sq[12:], uint32(sqBase(id)))
		if got := binary.LittleEndian.Uint16(admin(sq)[8:]); got != id {
			t.Fatalf("SQ ID %d, want %d", got, id)
		}
	}
	for _, id := range []uint16{0, ena.MaxQueuePairs, last} {
		desc := mem.data[sqBase(id):]
		binary.LittleEndian.PutUint32(desc, 60|1<<24|1<<26|1<<27|1<<28)
		binary.LittleEndian.PutUint32(desc[4:], 19<<22)
		binary.LittleEndian.PutUint32(desc[8:], 0x38000)
		mem.failAt = cqBase(id) + 3
		offset := ena.SQDoorbellBase + uint32(id)*4
		before := sender.frames
		if got := writeStatus(regs, offset, regs.Write32(offset, 1)); got != -2 || sender.frames != before+1 {
			t.Fatalf("queue %d doorbell status %d, frames %d", id, got, sender.frames-before)
		}
		mem.failAt = 0
		if err := regs.PumpCompletions(); err != nil || regs.IOPending(id) {
			t.Fatalf("queue %d completion retry: %v", id, err)
		}
	}
	if got := writeStatus(regs, ena.SQDoorbellBase+ena.MaxIOQueues*4, ena.ErrRegister); got != -1 {
		t.Fatalf("out-of-range doorbell status %d", got)
	}
	if got := writeStatus(regs, ena.RegControl, errSendRejected); got != -3 {
		t.Fatalf("rejected send status %d", got)
	}
}
