// SPDX-License-Identifier: MIT OR Apache-2.0

package ena

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestReceiveJumboRetriesPayloadAndCompletions(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0xc000)}}
	q, err := NewIOQueue(m, 4, 0x1000, 0x2000, 16, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	q.rxOffloads = 8
	for i, address := range []uint32{0x5000, 0x7000, 0x9000} {
		desc := m.data[0x1000+i*16:]
		desc[3] = 0x1d
		binary.LittleEndian.PutUint16(desc, 4096)
		binary.LittleEndian.PutUint16(desc[4:], uint16(i+10))
		binary.LittleEndian.PutUint32(desc[8:], address)
	}
	if err := q.Doorbell(3); err != nil {
		t.Fatal(err)
	}
	packet := make([]byte, 9022)
	for i := range packet {
		packet[i] = byte(i)
	}
	snapshot := append([]byte(nil), packet...)
	m.failAt = 0x7000
	if err := q.receiveWithHash(packet, 0x12345678); !errors.Is(err, errDMA) || q.pending == nil || q.sq.head != 0 {
		t.Fatal("payload failure not retained")
	}
	clear(packet)
	m.failAt = 0x2013
	if err := q.Flush(); !errors.Is(err, errDMA) || q.sq.head != 1 || q.completed != 1 {
		t.Fatal("partial completion not retained")
	}
	m.failAt = 0
	if err := q.Flush(); err != nil || q.pending != nil || q.sq.head != 3 {
		t.Fatalf("completion retry: %v", err)
	}
	assembled := append(append(append([]byte(nil), m.data[0x5000:0x6000]...), m.data[0x7000:0x8000]...), m.data[0x9000:0x933e]...)
	if !bytes.Equal(assembled, snapshot) {
		t.Fatal("payload snapshot changed")
	}
	for i, wantLen := range []uint16{4096, 4096, 830} {
		cqe := m.data[0x2000+i*16:]
		status := binary.LittleEndian.Uint32(cqe)
		if binary.LittleEndian.Uint16(cqe[4:]) != wantLen || binary.LittleEndian.Uint16(cqe[6:]) != uint16(i+10) || status&(1<<24) == 0 || status&(1<<30) == 0 {
			t.Fatalf("completion %d: %x", i, cqe[:16])
		}
		if (status&(1<<26) != 0) != (i == 0) || (status&(1<<27) != 0) != (i == 2) {
			t.Fatal("first/last flags")
		}
		if i == 2 && binary.LittleEndian.Uint32(cqe[8:]) != 0x12345678 {
			t.Fatal("last completion missing hash")
		}
	}
}

func TestReceiveJumboRequiresEnoughDistinctBuffers(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0x8000)}}
	q, _ := NewIOQueue(m, 4, 0x1000, 0x2000, 16, 1, false)
	for i := 0; i < 2; i++ {
		d := m.data[0x1000+i*16:]
		d[3] = 0x1d
		binary.LittleEndian.PutUint16(d, 100)
		binary.LittleEndian.PutUint32(d[8:], 0x5000)
	}
	if err := q.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	if err := q.Receive(make([]byte, 150)); !errors.Is(err, ErrNoReceiveBuffer) || q.pending != nil {
		t.Fatal("accepted incomplete RX chain")
	}
	if err := q.Doorbell(2); err != nil {
		t.Fatal(err)
	}
	if err := q.Receive(make([]byte, 150)); !errors.Is(err, ErrPacketDescriptor) || q.pending != nil {
		t.Fatal("accepted overlapping RX buffers")
	}
}

func TestReceiveJumboAcrossRingPhaseWrap(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0x8000)}}
	q, _ := NewIOQueue(m, 4, 0x1000, 0x2000, 16, 1, false)
	q.sq.head, q.sq.tail, q.completed = 3, 3, 3
	for _, part := range []struct {
		slot    int
		flags   byte
		address uint32
	}{{3, 0x1d, 0x5000}, {0, 0x1c, 0x6000}} {
		d := m.data[0x1000+part.slot*16:]
		d[3] = part.flags
		binary.LittleEndian.PutUint16(d, 100)
		binary.LittleEndian.PutUint32(d[8:], part.address)
	}
	if err := q.Doorbell(5); err != nil {
		t.Fatal(err)
	}
	if err := q.Receive(make([]byte, 150)); err != nil {
		t.Fatal(err)
	}
	first := binary.LittleEndian.Uint32(m.data[0x2030:])
	last := binary.LittleEndian.Uint32(m.data[0x2000:])
	if first&(1<<24|1<<26|1<<27) != 1<<24|1<<26 || last&(1<<24|1<<26|1<<27) != 1<<27 || q.completed != 5 {
		t.Fatalf("wrapped completion flags: %08x %08x", first, last)
	}
}
