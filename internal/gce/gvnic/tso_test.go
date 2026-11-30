// SPDX-License-Identifier: MIT OR Apache-2.0

package gvnic

import (
	"encoding/binary"
	"errors"
	"testing"
)

type gatedSender struct {
	frames        [][]byte
	calls, failAt int
}

func (s *gatedSender) SendPacket(frame []byte) error {
	s.calls++
	if s.calls == s.failAt {
		return fault
	}
	s.frames = append(s.frames, append([]byte(nil), frame...))
	return nil
}

func ipv4TSOFrame(payload int) []byte {
	f := make([]byte, 14+20+20+payload)
	f[14] = 0x45
	f[14+8], f[14+9] = 64, 6
	binary.BigEndian.PutUint16(f[14+4:], 9)
	copy(f[14+12:], []byte{192, 0, 2, 1, 192, 0, 2, 2})
	binary.BigEndian.PutUint32(f[34+4:], 1000)
	f[34+12], f[34+13] = 0x50, 0x99 // ACK, PSH, FIN and CWR
	for i := 54; i < len(f); i++ {
		f[i] = byte(i)
	}
	return f
}

func checkTCPv4(t *testing.T, frame []byte) {
	t.Helper()
	if checksumResult(checksumSum(0, frame[14:34])) != 0 {
		t.Fatal("bad IPv4 checksum")
	}
	sum := checksumSum(0, frame[26:34]) + uint32(len(frame)-34) + 6
	if checksumResult(checksumSum(sum, frame[34:])) != 0 {
		t.Fatal("bad TCP checksum")
	}
}

func TestGQITSOBackpressureAndCompletionRetry(t *testing.T) {
	m := &adminMemory{memory: memory{bytes: make([]byte, 0x8000)}}
	p, _ := NewPageLists(2)
	binary.BigEndian.PutUint64(m.bytes[0x3000:], 0x4000)
	if err := p.Register(m, 3, 1, 0x3000); err != nil {
		t.Fatal(err)
	}
	q, err := NewGQITxQueue(m, p, 3, 0x1000, 0x2000, 4)
	if err != nil {
		t.Fatal(err)
	}
	frame := ipv4TSOFrame(3000)
	copy(m.bytes[0x4000:], frame)
	first := m.bytes[0x1000:0x1010]
	first[0], first[1], first[2], first[3] = 0x11, 8, 17, 2
	binary.BigEndian.PutUint16(first[4:], uint16(len(frame)))
	binary.BigEndian.PutUint16(first[6:], 54)
	seg := m.bytes[0x1010:0x1020]
	seg[0], seg[1] = 0x20, 7
	binary.BigEndian.PutUint16(seg[4:], 1000)
	binary.BigEndian.PutUint16(seg[6:], 3000)
	binary.BigEndian.PutUint64(seg[8:], 54)
	if err := q.Doorbell(2); err != nil {
		t.Fatal(err)
	}
	sender := &gatedSender{failAt: 2}
	if sent, err := q.Transmit(sender, 1522); sent || !errors.Is(err, fault) {
		t.Fatalf("backpressure %v %v", sent, err)
	}
	if len(sender.frames) != 1 || q.tso == nil || q.tso.cursor != 1000 {
		t.Fatal("partial TSO progress not retained")
	}
	if err := q.Close(); !errors.Is(err, ErrCompletionPending) {
		t.Fatal("closed during partial TSO")
	}
	// Changing guest memory after acceptance must not change later segments.
	for i := range m.bytes[0x4000 : 0x4000+len(frame)] {
		m.bytes[0x4000+i] = 0
	}
	m.failAddr = 0x2000
	if sent, err := q.Transmit(sender, 1522); !sent || !errors.Is(err, fault) {
		t.Fatalf("counter failure %v %v", sent, err)
	}
	if len(sender.frames) != 3 || q.tso != nil || q.pending != 2 {
		t.Fatal("missing segmented frames or pending completion")
	}
	for i, packet := range sender.frames {
		if len(packet) != 1054 || binary.BigEndian.Uint16(packet[16:]) != 1040 || binary.BigEndian.Uint16(packet[18:]) != uint16(9+i) ||
			binary.BigEndian.Uint32(packet[38:]) != uint32(1000+i*1000) {
			t.Fatalf("segment %d headers", i)
		}
		wantFlags := byte(0x10)
		if i == 0 {
			wantFlags |= 0x80
		}
		if i == 2 {
			wantFlags |= 0x09
		}
		if packet[47] != wantFlags || string(packet[54:]) != string(frame[54+i*1000:54+(i+1)*1000]) {
			t.Fatalf("segment %d payload/flags", i)
		}
		checkTCPv4(t, packet)
	}
	m.failAddr = 0
	if err := q.Flush(); err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint32(m.bytes[0x2000:]) != 2 || len(sender.frames) != 3 {
		t.Fatal("completion replayed segments")
	}
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestGQITSOIPv6AndValidation(t *testing.T) {
	f := make([]byte, 14+40+20+5)
	f[14], f[20], f[21] = 0x60, 6, 64
	for i := 22; i < 54; i++ {
		f[i] = byte(i)
	}
	binary.BigEndian.PutUint32(f[58:], 0xfffffffd)
	f[66], f[67] = 0x50, 0x19
	copy(f[74:], "hello")
	w, err := newTSOWork(f, 2, 14, 54, 16, 3, true, 1522)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		packet, n := w.segment()
		if binary.BigEndian.Uint16(packet[18:]) != uint16(len(packet)-54) {
			t.Fatal("IPv6 payload length")
		}
		sum := checksumSum(0, packet[22:54]) + uint32(len(packet)-54) + 6
		if checksumResult(checksumSum(sum, packet[54:])) != 0 {
			t.Fatal("bad IPv6 TCP checksum")
		}
		if binary.BigEndian.Uint32(packet[58:]) != uint32(0xfffffffd+uint32(w.cursor)) {
			t.Fatal("IPv6 sequence")
		}
		w.cursor += n
	}
	if _, err := newTSOWork(f, 2, 14, 54, 6, 3, true, 1522); !errors.Is(err, ErrDescriptor) {
		t.Fatal("bad checksum field accepted")
	}
	if _, err := newTSOWork(f, 2, 14, 54, 16, 0, true, 1522); !errors.Is(err, ErrDescriptor) {
		t.Fatal("zero MSS accepted")
	}
	f[20] = 17
	if _, err := newTSOWork(f, 2, 14, 54, 16, 3, true, 1522); !errors.Is(err, ErrDescriptor) {
		t.Fatal("non-TCP accepted")
	}
}

func TestGQITSORejectsMalformedBeforeSending(t *testing.T) {
	f := ipv4TSOFrame(100)
	if _, err := newTSOWork(f, 2, 14, 34, 16, 100, false, 100); !errors.Is(err, ErrDescriptor) {
		t.Fatal("oversize segments accepted")
	}
	binary.BigEndian.PutUint16(f[20:], 0x2000)
	if _, err := newTSOWork(f, 2, 14, 34, 16, 100, false, 1522); !errors.Is(err, ErrDescriptor) {
		t.Fatal("fragmented IPv4 accepted")
	}
	binary.BigEndian.PutUint16(f[20:], 0)
	f[47] |= 0x02
	if _, err := newTSOWork(f, 2, 14, 34, 16, 100, false, 1522); !errors.Is(err, ErrDescriptor) {
		t.Fatal("SYN segmentation accepted")
	}
	f[47] &^= 0x02
	if _, err := newTSOWork(f, 2, 14, 34, 16, 1, false, 1522); err != nil {
		t.Fatal(err)
	}
	large := ipv4TSOFrame(1025)
	if _, err := newTSOWork(large, 2, 14, 34, 16, 1, false, 1522); !errors.Is(err, ErrDescriptor) {
		t.Fatal("unbounded segment count accepted")
	}
}

func TestGQIIPv6TSOExtensionHeaders(t *testing.T) {
	// Hop-by-Hop followed by Destination Options and TCP.
	f := make([]byte, 14+40+16+20+5)
	f[14], f[20], f[21] = 0x60, 0, 64
	for i := 22; i < 54; i++ {
		f[i] = byte(i)
	}
	f[54], f[62] = 60, 6
	binary.BigEndian.PutUint32(f[74:], 900)
	f[82], f[83] = 0x50, 0x19
	copy(f[90:], "hello")
	w, err := newTSOWork(f, 2, 14, 70, 16, 3, true, 1522)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"hel", "lo"} {
		segment, n := w.segment()
		if string(segment[90:]) != want || binary.BigEndian.Uint16(segment[18:]) != uint16(len(segment)-54) {
			t.Fatal("payload or IPv6 length")
		}
		if string(segment[54:70]) != string(f[54:70]) {
			t.Fatal("extension changed")
		}
		sum := checksumSum(0, segment[22:54]) + uint32(len(segment)-70) + 6
		if checksumResult(checksumSum(sum, segment[70:])) != 0 {
			t.Fatal("TCP checksum includes extension headers")
		}
		if binary.BigEndian.Uint32(segment[74:]) != uint32(900+w.cursor) {
			t.Fatal("sequence mismatch")
		}
		w.cursor += n
	}
	bad := func(name string, mutate func([]byte), l4 int) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			copyFrame := append([]byte(nil), f...)
			mutate(copyFrame)
			if _, err := newTSOWork(copyFrame, 2, 14, l4, 16, 3, true, 1522); !errors.Is(err, ErrDescriptor) {
				t.Fatalf("accepted malformed chain: %v", err)
			}
		})
	}
	bad("fragment", func(f []byte) { f[20] = 44 }, 70)
	bad("authentication", func(f []byte) { f[20] = 51 }, 70)
	bad("late hop by hop", func(f []byte) { f[54] = 0 }, 70)
	bad("truncated extension", func(f []byte) { f[55] = 2 }, 70)
	bad("malformed option", func(f []byte) { f[56], f[57] = 1, 7 }, 70)
	bad("jumbo option", func(f []byte) { f[56], f[57] = 0xc2, 4 }, 70)
	bad("active routing", func(f []byte) { f[20], f[57] = 43, 1 }, 70)
	bad("offset mismatch", func(f []byte) {}, 62)
	routed := append([]byte(nil), f...)
	routed[20], routed[57] = 43, 0
	if _, err := newTSOWork(routed, 2, 14, 70, 16, 3, true, 1522); err != nil {
		t.Fatalf("completed routing header: %v", err)
	}
}

func TestTSORejectsAddressChangingOptions(t *testing.T) {
	v4 := ipv4TSOFrame(5)
	v4 = append(append(append([]byte(nil), v4[:34]...), []byte{0x83, 3, 4, 0}...), v4[34:]...)
	v4[14] = 0x46
	if _, err := newTSOWork(v4, 2, 14, 38, 16, 3, false, 1522); !errors.Is(err, ErrDescriptor) {
		t.Fatal("source-route TSO accepted")
	}
	v4[34], v4[35], v4[36], v4[37] = 1, 0, 0, 0
	if _, err := newTSOWork(v4, 2, 14, 38, 16, 3, false, 1522); err != nil {
		t.Fatalf("non-routing IPv4 options rejected: %v", err)
	}
	v6 := make([]byte, 14+40+24+20+5)
	v6[14], v6[20], v6[54], v6[55] = 0x60, 60, 6, 2
	v6[56], v6[57], v6[90] = 0xc9, 16, 0x50
	if _, err := newTSOWork(v6, 2, 14, 78, 16, 3, true, 1522); !errors.Is(err, ErrDescriptor) {
		t.Fatal("home-address TSO accepted")
	}
	v6[56] = 1
	if _, err := newTSOWork(v6, 2, 14, 78, 16, 3, true, 1522); err != nil {
		t.Fatalf("non-address-changing IPv6 options rejected: %v", err)
	}
}
