// SPDX-License-Identifier: MIT OR Apache-2.0

package ena

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

type tsoSender struct {
	frames        [][]byte
	calls, failAt int
}

func (s *tsoSender) SendPacket(frame []byte) error {
	s.calls++
	if s.calls == s.failAt {
		return errDMA
	}
	s.frames = append(s.frames, append([]byte(nil), frame...))
	return nil
}

func TestENATSOBackpressureAndCompletionRetry(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0x9000)}}
	q, err := NewIOQueue(m, 8, 0x1000, 0x2000, 8, 3, true)
	if err != nil {
		t.Fatal(err)
	}
	q.stats = &basicStats{}
	frame := make([]byte, 54+3000)
	frame[14], frame[15], frame[22], frame[23] = 0x45, 0x02, 64, 6
	binary.BigEndian.PutUint16(frame[18:], 9)
	copy(frame[26:34], []byte{192, 0, 2, 1, 192, 0, 2, 2})
	binary.BigEndian.PutUint32(frame[38:], 1000)
	frame[46], frame[47] = 0x50, 0xd9
	for i := 54; i < len(frame); i++ {
		frame[i] = byte(i)
	}
	copy(m.data[0x4000:], frame)
	meta := txMetaDescriptor(14, 20, 5)
	binary.LittleEndian.PutUint32(meta[8:], binary.LittleEndian.Uint32(meta[8:])|1000<<22)
	copy(m.data[0x1000:], meta)
	desc := txDescriptor(0x4000, uint16(len(frame)), 9, 1<<24|1<<27|1<<28)
	binary.LittleEndian.PutUint32(desc[4:], binary.LittleEndian.Uint32(desc[4:])|8|12<<8|1<<7|1<<13|1<<14)
	copy(m.data[0x1010:], desc)
	if err := q.Doorbell(2); err != nil {
		t.Fatal(err)
	}
	sender := &tsoSender{failAt: 2}
	if sent, err := q.Transmit(sender, 1522); sent || !errors.Is(err, errDMA) {
		t.Fatalf("partial send %v %v", sent, err)
	}
	if q.stats.txPackets != 1 || q.stats.txBytes != 1054 {
		t.Fatalf("partial TSO counters: %+v", q.stats)
	}
	if q.tso == nil || q.tso.cursor != 1000 || q.txMetaValid || len(sender.frames) != 1 {
		t.Fatal("partial TSO state")
	}
	for i := range frame {
		m.data[0x4000+i] = 0
	}
	m.failAt = 0x2003
	if sent, err := q.Transmit(sender, 1522); !sent || !errors.Is(err, errDMA) {
		t.Fatalf("completion fault %v %v", sent, err)
	}
	if q.tso != nil || q.pending == nil || !q.txMetaValid || len(sender.frames) != 3 {
		t.Fatal("completion or metadata state")
	}
	for i, packet := range sender.frames {
		if len(packet) != 1054 || binary.BigEndian.Uint16(packet[16:]) != 1040 || binary.BigEndian.Uint16(packet[18:]) != uint16(9+i) || binary.BigEndian.Uint32(packet[38:]) != uint32(1000+i*1000) {
			t.Fatalf("segment %d header", i)
		}
		want := byte(0x50)
		if i == 0 {
			want |= 0x80
		}
		if i == 2 {
			want |= 0x09
		}
		if packet[15] != 0x02 || packet[47] != want || !bytes.Equal(packet[54:], frame[54+i*1000:54+(i+1)*1000]) {
			t.Fatalf("segment %d payload/flags", i)
		}
		if checksumFold(checksumWords(0, packet[14:34])) != 0 {
			t.Fatal("IPv4 checksum")
		}
		sum := checksumWords(0, packet[26:34]) + uint32(len(packet)-34) + 6
		if checksumFold(checksumWords(sum, packet[34:])) != 0 {
			t.Fatal("TCP checksum")
		}
	}
	m.failAt = 0
	if err := q.Flush(); err != nil {
		t.Fatal(err)
	}
	if q.stats.txPackets != 3 || q.stats.txBytes != 3162 {
		t.Fatalf("TSO retry counters: %+v", q.stats)
	}
	if len(sender.frames) != 3 || binary.LittleEndian.Uint16(m.data[0x2006:]) != 2 {
		t.Fatal("replayed segments or bad completion")
	}
}

func TestENAIPv6TSOPartialWithExtension(t *testing.T) {
	p := make([]byte, 14+40+8+20+5)
	p[14], p[15], p[20], p[21] = 0x60, 0x20, 43, 64
	for i := 22; i < 54; i++ {
		p[i] = byte(i)
	}
	p[54], p[55] = 6, 0 // eight-byte routing header
	l4 := 62
	binary.BigEndian.PutUint32(p[l4+4:], 100)
	p[l4+12], p[l4+13] = 0x50, 0xd9
	seed := checksumWords(0, p[22:54]) + 6
	for seed>>16 != 0 {
		seed = (seed & 0xffff) + (seed >> 16)
	}
	binary.BigEndian.PutUint16(p[l4+16:], uint16(seed))
	copy(p[l4+20:], "hello")
	d := TransmitDescriptor{L3Protocol: 11, L4Protocol: 12, L4Checksum: true, PartialChecksum: true, TSO: true}
	meta := txMetadata{l3Offset: 14, l3Length: 48, l4Length: 20, mss: 3}
	w, err := newTXTSO(p, d, meta, false, 4, 2, 1522)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		segment, n := w.segment()
		wantFlags := byte(0x50)
		if i == 0 {
			wantFlags |= 0x80
		} else {
			wantFlags |= 0x09
		}
		if segment[15] != 0x20 || segment[l4+13] != wantFlags {
			t.Fatalf("IPv6 segment %d ECN flags: traffic=%x tcp=%x", i, segment[15], segment[l4+13])
		}
		if binary.BigEndian.Uint16(segment[18:]) != uint16(len(segment)-54) {
			t.Fatal("IPv6 payload length")
		}
		sum := checksumWords(0, segment[22:54]) + uint32(len(segment)-l4) + 6
		if checksumFold(checksumWords(sum, segment[l4:])) != 0 {
			t.Fatal("IPv6 TCP checksum")
		}
		w.cursor += n
	}
	d.PartialChecksum = false
	w, err = newTXTSO(p, d, meta, false, 4, 2, 1522)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		segment, n := w.segment()
		sum := checksumWords(0, segment[22:54]) + uint32(len(segment)-l4) + 6
		if checksumFold(checksumWords(sum, segment[l4:])) != 0 {
			t.Fatal("full IPv6 TCP checksum")
		}
		w.cursor += n
	}
	activeRoute := append([]byte(nil), p...)
	activeRoute[57] = 1
	if _, err := newTXTSO(activeRoute, d, meta, false, 4, 2, 1522); !errors.Is(err, ErrPacketUnsupported) {
		t.Fatal("full checksum with active routing accepted")
	}
	meta.mss = 0
	if _, err := newTXTSO(p, d, meta, false, 4, 2, 1522); !errors.Is(err, ErrPacketDescriptor) {
		t.Fatal("zero MSS accepted")
	}
}

func TestENAMetadataMSSHighBits(t *testing.T) {
	raw := txMetaDescriptor(14, 20, 5)
	binary.LittleEndian.PutUint32(raw, binary.LittleEndian.Uint32(raw)|10<<16)
	binary.LittleEndian.PutUint32(raw[8:], binary.LittleEndian.Uint32(raw[8:])|0x155<<22)
	meta, err := parseTXMetadata(raw, true)
	if err != nil || meta.mss != 10<<10|0x155 {
		t.Fatalf("MSS %d, %v", meta.mss, err)
	}
}

func TestENATSOIPv4SourceRouteRequiresPartialChecksum(t *testing.T) {
	p := make([]byte, 14+24+20+5)
	p[14], p[23] = 0x46, 6
	copy(p[34:38], []byte{0x83, 3, 4, 0})
	p[50], p[51] = 0x50, 0x10
	d := TransmitDescriptor{L3Protocol: 8, L4Protocol: 12, L4Checksum: true, TSO: true}
	meta := txMetadata{l3Offset: 14, l3Length: 24, l4Length: 20, mss: 3}
	if _, err := newTXTSO(p, d, meta, false, 1, 2, 1522); !errors.Is(err, ErrPacketUnsupported) {
		t.Fatal("source route accepted for full TSO checksum")
	}
	d.PartialChecksum = true
	if _, err := newTXTSO(p, d, meta, false, 1, 2, 1522); err != nil {
		t.Fatalf("source route with a guest-provided partial checksum: %v", err)
	}
}
