// SPDX-License-Identifier: MIT OR Apache-2.0

package ena

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

type queueMemory struct {
	testAdminMemory
	failAt uint64
}

func (m *queueMemory) WriteGuest(addr uint64, src []byte) error {
	if addr == m.failAt {
		return errDMA
	}
	return m.testAdminMemory.WriteGuest(addr, src)
}

type captureSender struct {
	frames [][]byte
	fail   bool
}

func (s *captureSender) SendPacket(b []byte) error {
	if s.fail {
		return errDMA
	}
	s.frames = append(s.frames, append([]byte(nil), b...))
	return nil
}

func TestTXQueueRetriesCompletionWithoutResending(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0x6000)}, failAt: 0x2000}
	q, err := NewIOQueue(m, 2, 0x1000, 0x2000, 8, 5, true)
	if err != nil {
		t.Fatal(err)
	}
	q.stats = &basicStats{}
	copy(m.data[0x1000:], txDescriptor(0x3000, 5, 123, 1<<24|1<<26|1<<28))
	copy(m.data[0x1010:], txDescriptor(0x4000, 16, 0, 1<<24|1<<27))
	copy(m.data[0x3000:], "hello")
	copy(m.data[0x4000:], " world, Ethernet")
	s := &captureSender{}
	if err := q.Doorbell(2); err != nil {
		t.Fatal(err)
	}
	sent, err := q.Transmit(s, 1514)
	if !sent || !errors.Is(err, errDMA) || len(s.frames) != 1 || string(s.frames[0]) != "hello world, Ethernet" {
		t.Fatalf("%v %v %q", sent, err, s.frames)
	}
	if _, err := q.Transmit(s, 1514); !errors.Is(err, ErrCompletionPending) {
		t.Fatal(err)
	}
	m.failAt = 0
	if err := q.Flush(); err != nil {
		t.Fatal(err)
	}
	if len(s.frames) != 1 {
		t.Fatal("frame sent twice")
	}
	if q.stats.txPackets != 1 || q.stats.txBytes != 21 {
		t.Fatalf("TX retry double-counted: %+v", q.stats)
	}
	got := m.data[0x2000:0x2008]
	if !bytes.Equal(got, []byte{123, 0, 0, 1, 5, 0, 2, 0}) {
		t.Fatalf("%x", got)
	}
	if sent, err = q.Transmit(s, 1514); sent || err != nil {
		t.Fatalf("%v %v", sent, err)
	}
}

func TestRXQueueCompletionRetryAndReset(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0x6000)}, failAt: 0x2000}
	q, err := NewIOQueue(m, 2, 0x1000, 0x2000, 16, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	q.stats = &basicStats{}
	d := m.data[0x1000:0x1010]
	binary.LittleEndian.PutUint16(d[:2], 64)
	d[3] = 0x1d
	binary.LittleEndian.PutUint16(d[4:6], 8)
	binary.LittleEndian.PutUint32(d[8:12], 0x3000)
	if err := q.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	if err := q.Receive([]byte("packet")); !errors.Is(err, errDMA) {
		t.Fatal(err)
	}
	if string(m.data[0x3000:0x3006]) != "packet" {
		t.Fatal("packet not written")
	}
	if err := q.Receive([]byte("again")); !errors.Is(err, ErrCompletionPending) {
		t.Fatal(err)
	}
	m.failAt = 0
	if err := q.Flush(); err != nil {
		t.Fatal(err)
	}
	if q.stats.rxPackets != 1 || q.stats.rxBytes != 6 {
		t.Fatalf("RX retry double-counted: %+v", q.stats)
	}
	c := m.data[0x2000:0x2010]
	if binary.LittleEndian.Uint16(c[4:6]) != 6 || binary.LittleEndian.Uint16(c[6:8]) != 8 || binary.LittleEndian.Uint32(c[:4]) != 0x4d000000 {
		t.Fatalf("%x", c)
	}
	q.Reset()
	if err := q.Receive([]byte("packet")); !errors.Is(err, ErrNoReceiveBuffer) {
		t.Fatal(err)
	}
}

func TestIOQueueInvalidAndUnready(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0x6000)}}
	if _, err := NewIOQueue(m, 2, 0x1000, 0x1000, 8, 0, true); !errors.Is(err, ErrQueueConfig) {
		t.Fatal(err)
	}
	q, _ := NewIOQueue(m, 2, 0x1000, 0x2000, 8, 0, true)
	s := &captureSender{}
	copy(m.data[0x1000:], txDescriptor(0x3000, 7, 1, 1<<24|1<<26|1<<28))
	if err := q.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	if sent, err := q.Transmit(s, 1500); sent || err != nil {
		t.Fatalf("incomplete: %v %v", sent, err)
	}
	copy(m.data[0x1010:], txDescriptor(0x3000, 7, 0, 1<<24|1<<27))
	if err := q.Doorbell(2); err != nil {
		t.Fatal(err)
	}
	s.fail = true
	if sent, err := q.Transmit(s, 1500); sent || !errors.Is(err, errDMA) {
		t.Fatalf("%v %v", sent, err)
	}
	s.fail = false
	if sent, err := q.Transmit(s, 1500); !sent || err != nil || len(s.frames) != 1 {
		t.Fatalf("%v %v", sent, err)
	}
}

func TestCompletionPhasePublishedLast(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0x6000)}, failAt: 0x2003}
	q, _ := NewIOQueue(m, 2, 0x1000, 0x2000, 8, 5, true)
	copy(m.data[0x1000:], txDescriptor(0x3000, 16, 123, 1<<24|1<<26|1<<27|1<<28))
	copy(m.data[0x3000:], "hello, Ethernet!")
	if err := q.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	s := &captureSender{}
	sent, err := q.Transmit(s, 1514)
	if !sent || !errors.Is(err, errDMA) || m.data[0x2003] != 0 {
		t.Fatalf("%v %v phase=%d", sent, err, m.data[0x2003])
	}
	m.failAt = 0
	if err := q.Flush(); err != nil {
		t.Fatal(err)
	}
	if m.data[0x2003] != 1 || len(s.frames) != 1 {
		t.Fatal("completion retry or transmit duplication")
	}
}

type loopbackSender struct{ receive *IOQueue }

func (s *loopbackSender) SendPacket(frame []byte) error { return s.receive.Receive(frame) }

func TestQueuePairLoopback(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0x9000)}}
	tx, err := NewIOQueue(m, 2, 0x1000, 0x2000, 8, 1, true)
	if err != nil {
		t.Fatal(err)
	}
	rx, err := NewIOQueue(m, 2, 0x4000, 0x5000, 16, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	rxdesc := m.data[0x4000:0x4010]
	binary.LittleEndian.PutUint16(rxdesc[:2], 64)
	rxdesc[3] = 0x1d
	binary.LittleEndian.PutUint16(rxdesc[4:6], 19)
	binary.LittleEndian.PutUint32(rxdesc[8:12], 0x7000)
	if err := rx.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	frame := []byte("example Ethernet frame")
	copy(m.data[0x3000:], frame)
	copy(m.data[0x1000:], txDescriptor(0x3000, uint16(len(frame)), 17, 1<<24|1<<26|1<<27|1<<28))
	if err := tx.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	sent, err := tx.Transmit(&loopbackSender{receive: rx}, 1514)
	if err != nil || !sent {
		t.Fatalf("%v %v", sent, err)
	}
	if !bytes.Equal(m.data[0x7000:0x7000+len(frame)], frame) {
		t.Fatal("loopback payload mismatch")
	}
	if binary.LittleEndian.Uint16(m.data[0x5004:0x5006]) != uint16(len(frame)) || binary.LittleEndian.Uint16(m.data[0x5006:0x5008]) != 19 {
		t.Fatal("RX completion mismatch")
	}
	if binary.LittleEndian.Uint16(m.data[0x2000:0x2002]) != 17 || m.data[0x2003] != 1 {
		t.Fatal("TX completion mismatch")
	}
}

func TestReceiveCompletionQueueAcrossPage(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0x8000)}}
	q, err := NewIOQueue(m, 2, 0x1000, 0x3ff0, 16, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		at := 0x1000 + i*16
		d := m.data[at : at+16]
		binary.LittleEndian.PutUint16(d[:2], 64)
		d[3] = 0x1d
		binary.LittleEndian.PutUint16(d[4:6], uint16(20+i))
		binary.LittleEndian.PutUint32(d[8:12], uint32(0x5000+i*0x1000))
	}
	if err := q.Doorbell(2); err != nil {
		t.Fatal(err)
	}
	for _, packet := range [][]byte{[]byte("first"), []byte("second")} {
		if err := q.Receive(packet); err != nil {
			t.Fatal(err)
		}
	}
	for i, want := range []uint16{20, 21} {
		at := 0x3ff0 + i*16
		if got := binary.LittleEndian.Uint16(m.data[at+6 : at+8]); got != want || m.data[at+3]&1 == 0 {
			t.Fatalf("completion %d: %x", i, m.data[at:at+16])
		}
	}
	if string(m.data[0x5000:0x5005]) != "first" || string(m.data[0x6000:0x6006]) != "second" {
		t.Fatal("receive data corrupted")
	}
}
