// SPDX-License-Identifier: MIT OR Apache-2.0

package gvnic

import (
	"encoding/binary"
	"errors"
	"testing"
)

type txCapture struct {
	frames [][]byte
	fail   bool
}

type receiveSender struct{ rx *GQIRxQueue }

func (s receiveSender) SendPacket(frame []byte) error {
	accepted, err := s.rx.Receive(frame)
	if !accepted {
		return err
	}
	return err
}

func (s *txCapture) SendPacket(frame []byte) error {
	if s.fail {
		return fault
	}
	s.frames = append(s.frames, append([]byte(nil), frame...))
	return nil
}

func TestGQITxScatterCompletionRetryAndPageLifetime(t *testing.T) {
	m := &adminMemory{memory: memory{bytes: make([]byte, 0x8000)}}
	p, _ := NewPageLists(4)
	binary.BigEndian.PutUint64(m.bytes[0x3000:], 0x4000)
	binary.BigEndian.PutUint64(m.bytes[0x3008:], 0x6000)
	if err := p.Register(m, 7, 2, 0x3000); err != nil {
		t.Fatal(err)
	}
	q, err := NewGQITxQueue(m, p, 7, 0x1000, 0x2000, 4)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Unregister(7); !errors.Is(err, ErrPageListBusy) {
		t.Fatal("active QPL unregistered")
	}
	first := m.bytes[0x1000:0x1010]
	first[3] = 2
	binary.BigEndian.PutUint16(first[4:], 10)
	binary.BigEndian.PutUint16(first[6:], 8)
	binary.BigEndian.PutUint64(first[8:], 4092)
	seg := m.bytes[0x1010:0x1020]
	seg[0] = 0x20
	copy(seg[1:6], []byte{3, 17, 2, 0, 84}) // inactive TSO fields from a reused descriptor
	binary.BigEndian.PutUint16(seg[6:], 2)
	binary.BigEndian.PutUint64(seg[8:], 4104)
	copy(m.bytes[0x4ffc:], "abcd")
	copy(m.bytes[0x6000:], "efgh")
	copy(m.bytes[0x6008:], "ij")
	if err := q.Doorbell(2); err != nil {
		t.Fatal(err)
	}
	s := &txCapture{fail: true}
	if sent, err := q.Transmit(s, 1522); sent || !errors.Is(err, fault) {
		t.Fatalf("backend failure: %v %v", sent, err)
	}
	s.fail = false
	m.failAddr = 0x2000
	if sent, err := q.Transmit(s, 1522); !sent || !errors.Is(err, fault) {
		t.Fatalf("completion failure: %v %v", sent, err)
	}
	if len(s.frames) != 1 || string(s.frames[0]) != "abcdefghij" {
		t.Fatalf("frame %q", s.frames)
	}
	if err := q.Close(); !errors.Is(err, ErrCompletionPending) {
		t.Fatal("closed with unpublished completion")
	}
	if sent, err := q.Transmit(s, 1522); sent || !errors.Is(err, ErrCompletionPending) {
		t.Fatal("resent pending packet")
	}
	m.failAddr = 0
	if err := q.Flush(); err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint32(m.bytes[0x2000:]) != 2 || len(s.frames) != 1 {
		t.Fatal("incorrect completion")
	}
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}
	if err := p.Unregister(7); err != nil {
		t.Fatal(err)
	}
}

func TestGQITxRejectsMalformedAndInvalidatedQueues(t *testing.T) {
	m := &adminMemory{memory: memory{bytes: make([]byte, 0x7000)}}
	p, _ := NewPageLists(2)
	binary.BigEndian.PutUint64(m.bytes[0x3000:], 0x4000)
	if err := p.Register(m, 3, 1, 0x3000); err != nil {
		t.Fatal(err)
	}
	if _, err := NewGQITxQueue(m, p, 3, 0x1000, 0x1000, 4); !errors.Is(err, ErrQueue) {
		t.Fatal("overlapping counter")
	}
	q, err := NewGQITxQueue(m, p, 3, 0x1000, 0x2000, 4)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Doorbell(4); !errors.Is(err, ErrQueue) {
		t.Fatal("overfull ring accepted")
	}
	if err := q.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	desc := m.bytes[0x1000:0x1010]
	desc[0], desc[3] = 2, 1 // unsupported descriptor flag
	binary.BigEndian.PutUint16(desc[4:], 4)
	binary.BigEndian.PutUint16(desc[6:], 4)
	s := &txCapture{}
	if sent, err := q.Transmit(s, 1522); sent || !errors.Is(err, ErrDescriptor) || len(s.frames) != 0 {
		t.Fatal("unsupported offload accepted")
	}
	desc[0] = 0
	binary.BigEndian.PutUint64(desc[8:], 4094)
	if sent, err := q.Transmit(s, 1522); sent || !errors.Is(err, ErrPageList) {
		t.Fatal("out-of-range QPL read accepted")
	}
	p.Reset()
	if err := p.Register(m, 3, 1, 0x3000); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Transmit(s, 1522); !errors.Is(err, ErrQueue) {
		t.Fatal("old queue survived reset")
	}
	if err := p.Unregister(3); err != nil {
		t.Fatal("old reference pinned replacement list")
	}
}

func TestGQITxChecksumAndPathMetadata(t *testing.T) {
	m := &adminMemory{memory: memory{bytes: make([]byte, 0x7000)}}
	p, _ := NewPageLists(2)
	binary.BigEndian.PutUint64(m.bytes[0x3000:], 0x4000)
	if err := p.Register(m, 3, 1, 0x3000); err != nil {
		t.Fatal(err)
	}
	q, err := NewGQITxQueue(m, p, 3, 0x1000, 0x2000, 4)
	if err != nil {
		t.Fatal(err)
	}
	desc := m.bytes[0x1000:0x1010]
	desc[0], desc[1], desc[3] = 1, 1, 2
	binary.BigEndian.PutUint16(desc[4:], 5)
	binary.BigEndian.PutUint16(desc[6:], 5)
	metadata := m.bytes[0x1010:0x1020]
	metadata[0], metadata[1] = 0x30, 0x10
	binary.BigEndian.PutUint32(metadata[4:], 0x12345678)
	copy(m.bytes[0x4000:], []byte{1, 2, 0, 3, 4})
	if err := q.Doorbell(2); err != nil {
		t.Fatal(err)
	}
	s := &txCapture{}
	if sent, err := q.Transmit(s, 1522); !sent || err != nil {
		t.Fatalf("send %v %v", sent, err)
	}
	if len(s.frames) != 1 || string(s.frames[0]) != string([]byte{1, 2, 0xfa, 0xfa, 4}) {
		t.Fatalf("checksum %x", s.frames)
	}
	if binary.BigEndian.Uint32(m.bytes[0x2000:]) != 2 {
		t.Fatal("metadata descriptor not completed")
	}
	copy(m.bytes[0x1020:0x1030], desc)
	m.bytes[0x1023] = 1
	m.bytes[0x1021] = 255
	if err := q.Doorbell(3); err != nil {
		t.Fatal(err)
	}
	if sent, err := q.Transmit(s, 1522); sent || !errors.Is(err, ErrDescriptor) {
		t.Fatal("invalid checksum offset accepted")
	}
}

func TestGQIPacketLoopbackAcrossCounterWrap(t *testing.T) {
	m := &adminMemory{memory: memory{bytes: make([]byte, 0xa000)}}
	p, _ := NewPageLists(4)
	binary.BigEndian.PutUint64(m.bytes[0x5000:], 0x6000)
	binary.BigEndian.PutUint64(m.bytes[0x5008:], 0x8000)
	if err := p.Register(m, 1, 1, 0x5000); err != nil {
		t.Fatal(err)
	}
	if err := p.Register(m, 2, 1, 0x5008); err != nil {
		t.Fatal(err)
	}
	tx, err := NewGQITxQueue(m, p, 1, 0x1000, 0x2000, 4)
	if err != nil {
		t.Fatal(err)
	}
	rx, err := NewGQIRxQueue(m, p, 2, 0x3000, 0x4000, 4, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if err := rx.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	tx.head, tx.tail = ^uint32(1), ^uint32(1)
	first := m.bytes[0x1020:0x1030]
	first[3] = 2
	binary.BigEndian.PutUint16(first[4:], 5)
	binary.BigEndian.PutUint16(first[6:], 2)
	seg := m.bytes[0x1030:0x1040]
	seg[0] = 0x20
	binary.BigEndian.PutUint16(seg[6:], 3)
	binary.BigEndian.PutUint64(seg[8:], 2)
	copy(m.bytes[0x6000:], "frame")
	if err := tx.Doorbell(0); err != nil {
		t.Fatal(err)
	}
	if sent, err := tx.Transmit(receiveSender{rx}, 1522); !sent || err != nil {
		t.Fatalf("loopback %v %v", sent, err)
	}
	if binary.BigEndian.Uint32(m.bytes[0x2000:]) != 0 || tx.head != 0 {
		t.Fatal("TX counter did not wrap")
	}
	if string(m.bytes[0x8002:0x8007]) != "frame" || binary.BigEndian.Uint16(m.bytes[0x303c:]) != 7 || binary.BigEndian.Uint16(m.bytes[0x303e:]) != 1 {
		t.Fatal("RX loopback completion mismatch")
	}
}

func TestGQITxWaitsForCompleteDescriptorChain(t *testing.T) {
	m := &adminMemory{memory: memory{bytes: make([]byte, 0x8000)}}
	pages, _ := NewPageLists(1)
	binary.BigEndian.PutUint64(m.bytes[0x3000:], 0x4000)
	if err := pages.Register(m, 7, 1, 0x3000); err != nil {
		t.Fatal(err)
	}
	q, err := NewGQITxQueue(m, pages, 7, 0x1000, 0x2000, 4)
	if err != nil {
		t.Fatal(err)
	}
	first, second := m.bytes[0x1000:0x1010], m.bytes[0x1010:0x1020]
	first[3] = 2
	binary.BigEndian.PutUint16(first[4:], 10)
	binary.BigEndian.PutUint16(first[6:], 5)
	second[0] = 0x20
	binary.BigEndian.PutUint16(second[6:], 5)
	binary.BigEndian.PutUint64(second[8:], 5)
	copy(m.bytes[0x4000:], "helloworld")
	if err := q.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	sender := &txCapture{}
	for i := 0; i < 2; i++ {
		if sent, err := q.Transmit(sender, 1522); sent || err != nil || q.head != 0 || binary.BigEndian.Uint32(m.bytes[0x2000:]) != 0 || len(sender.frames) != 0 {
			t.Fatalf("incomplete chain changed state: sent=%v err=%v head=%d", sent, err, q.head)
		}
	}
	if err := q.Doorbell(2); err != nil {
		t.Fatal(err)
	}
	if sent, err := q.Transmit(sender, 1522); !sent || err != nil || len(sender.frames) != 1 || string(sender.frames[0]) != "helloworld" || binary.BigEndian.Uint32(m.bytes[0x2000:]) != 2 {
		t.Fatalf("completed chain: sent=%v err=%v frames=%q", sent, err, sender.frames)
	}
	first[3] = 4 // A four-entry chain can never fit in a four-entry ring.
	copy(m.bytes[0x1020:0x1030], first)
	if err := q.Doorbell(3); err != nil {
		t.Fatal(err)
	}
	if sent, err := q.Transmit(sender, 1522); sent || !errors.Is(err, ErrDescriptor) || len(sender.frames) != 1 {
		t.Fatalf("impossible chain: sent=%v err=%v", sent, err)
	}
}
