// SPDX-License-Identifier: MIT OR Apache-2.0

package vmbus

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"
)

func goldenPacket(t testing.TB) []byte {
	t.Helper()
	// Linux vmpacket_descriptor: type=6, offset8=2, len8=3, flags=0,
	// transaction ID=0x1122334455667788, payload="hello" padded to 8 bytes.
	raw, err := hex.DecodeString("0600020003000000887766554433221168656c6c6f0000000000000000000000")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func TestRingReadsLinuxPacketAndSendsGoldenResponse(t *testing.T) {
	b, m := fixture(t, 1)
	createOpen(t, b)
	raw := goldenPacket(t)
	if err := m.Write(8*4096, raw); err != nil {
		t.Fatal(err)
	}
	m.Store32(4*4096, 32)
	p, event, err := b.Receive(1)
	if err != nil || event != nil || p.Type != 6 || p.TransactionID != 0x1122334455667788 || !bytes.Equal(p.Data, []byte{'h', 'e', 'l', 'l', 'o', 0, 0, 0}) {
		t.Fatalf("receive: %+v %+v %v", p, event, err)
	}
	if read, _ := m.Load32(4*4096 + 4); read != 32 {
		t.Fatal("consumer not committed")
	}
	if _, _, err = b.Receive(1); !errors.Is(err, ErrEmpty) {
		t.Fatal(err)
	}
	event, err = b.Send(1, Packet{Type: 6, TransactionID: p.TransactionID, Data: []byte("hello")})
	if err != nil || event == nil || event.VP != 1 || event.SINT != 2 || event.Flag != 1 {
		t.Fatal(event, err)
	}
	got := make([]byte, 32)
	m.Read(10*4096, got)
	if !bytes.Equal(got, raw) {
		t.Fatalf("host wire differs: %x != %x", got, raw)
	}
	if write, _ := m.Load32(6 * 4096); write != 32 {
		t.Fatal("producer not committed")
	}
	// Additional writes into a nonempty ring do not request another edge interrupt.
	event, err = b.Send(1, Packet{Type: 11, TransactionID: 4})
	if err != nil || event != nil {
		t.Fatal(event, err)
	}
}
func TestRingWrapAcrossNoncontiguousPages(t *testing.T) {
	_, m := fixture(t, 0)
	r, err := newRing(m, []uint64{4096, 4 * 4096, 9 * 4096})
	if err != nil {
		t.Fatal(err)
	}
	// Start at the end of the last page. Packet wraps into the first data page.
	m.Store32(4096, 8192-8)
	m.Store32(4096+4, 8192-8)
	packet := Packet{Type: 6, TransactionID: 9, Data: bytes.Repeat([]byte{0xa5}, 5000)}
	notify, err := r.write(packet)
	if err != nil || !notify {
		t.Fatal(notify, err)
	}
	var footer [8]byte
	r.copyData((8192-8+uint32(16+5000))%8192, footer[:], false)
	if binary.LittleEndian.Uint64(footer[:]) != uint64(8192-8)<<32 {
		t.Fatalf("wrong previous-index footer: %x", footer)
	}
	got, notify, err := r.read()
	if err != nil || notify || !bytes.Equal(got.Data, packet.Data) || got.TransactionID != 9 {
		t.Fatal("wrapped packet failed", err)
	}
	// A new packet after consuming the previous one transitions empty -> nonempty.
	notify, err = r.write(Packet{Type: 6, Data: []byte("again")})
	if err != nil || !notify {
		t.Fatal(notify, err)
	}
}
func TestRingInterruptMaskAndPendingSendTransition(t *testing.T) {
	b, m := fixture(t, 1)
	createOpen(t, b)
	m.Store32(6*4096+8, 1)
	if event, err := b.Send(1, Packet{Type: 6}); err != nil || event != nil {
		t.Fatal("masked ring interrupted", event, err)
	}
	// One large guest packet leaves 16 free bytes; consuming it crosses the
	// pending_send_sz threshold and wakes the blocked guest producer.
	p := make([]byte, 4080)
	binary.LittleEndian.PutUint16(p, 6)
	binary.LittleEndian.PutUint16(p[2:], 2)
	binary.LittleEndian.PutUint16(p[4:], 509) // 4072 packet bytes + 8-byte trailer.
	m.Write(8*4096, p)
	m.Store32(4*4096, 4080)
	m.Store32(4*4096+64, 1)
	m.Store32(4*4096+12, 32)
	_, event, err := b.Receive(1)
	if err != nil || event == nil || event.VP != 1 || event.Flag != 1 {
		t.Fatal("blocked producer not woken", event, err)
	}
	// Already enough space: no redundant flow-control interrupt.
	m.Write(8*4096+4080, goldenPacket(t)[:16])
	m.Write(8*4096, goldenPacket(t)[16:])
	m.Store32(4*4096, 16)
	_, event, err = b.Receive(1)
	if err != nil || event != nil {
		t.Fatal("spurious flow-control interrupt", event, err)
	}
}
func TestRingFullAndFailuresDoNotPublish(t *testing.T) {
	b, m := fixture(t, 1)
	createOpen(t, b)
	// Exactly filling the ring would make producer==consumer and is rejected.
	if _, err := b.Send(1, Packet{Type: 6, Data: make([]byte, 4072)}); !errors.Is(err, ErrFull) {
		t.Fatal(err)
	}
	if w, _ := m.Load32(6 * 4096); w != 0 {
		t.Fatal("full write published")
	}
	for _, packet := range []Packet{{Type: 9}, {Type: 6, Flags: 2}, {Type: 6, Data: make([]byte, MaxPacketSize)}} {
		if _, err := b.Send(1, packet); err == nil {
			t.Fatal("unsupported/malformed packet accepted")
		}
	}
	m.failWrite = true
	if _, err := b.Send(1, Packet{Type: 6}); err == nil {
		t.Fatal("RAM failure ignored")
	}
	m.failWrite = false
	if w, _ := m.Load32(6 * 4096); w != 0 {
		t.Fatal("failed write published")
	}
	// Open refuses corrupt initial indices, without changing channel state.
	post(t, b, control(7, 1))
	m.Store32(6*4096, 4096)
	out := post(t, b, open(1, 100, 0, 2))
	if binary.LittleEndian.Uint32(out[0].Payload[16:]) == 0 || b.Snapshot().OpenChannels != 0 {
		t.Fatal("invalid ring opened")
	}
}
func TestRingRejectsGuestControlledDescriptors(t *testing.T) {
	cases := []struct {
		name   string
		change func(*ram, []byte)
	}{
		{"bad-offset", func(_ *ram, p []byte) { binary.LittleEndian.PutUint16(p[2:], 1) }},
		{"bad-length", func(_ *ram, p []byte) { binary.LittleEndian.PutUint16(p[4:], 1) }},
		{"length-exceeds-published", func(_ *ram, p []byte) { binary.LittleEndian.PutUint16(p[4:], 100) }},
		{"unsupported-type", func(_ *ram, p []byte) { binary.LittleEndian.PutUint16(p, 9) }},
		{"unknown-flags", func(_ *ram, p []byte) { binary.LittleEndian.PutUint16(p[6:], 4) }},
		{"changed-during-copy", func(m *ram, _ []byte) { m.mutate = true }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, m := fixture(t, 1)
			createOpen(t, b)
			raw := goldenPacket(t)
			tc.change(m, raw)
			m.Write(8*4096, raw)
			m.Store32(4*4096, 32)
			if _, _, err := b.Receive(1); err == nil {
				t.Fatal("invalid shared descriptor consumed")
			}
			if read, _ := m.Load32(4*4096 + 4); read != 0 {
				t.Fatal("invalid descriptor advanced consumer")
			}
		})
	}
	for _, index := range []uint32{4096, 3, ^uint32(0)} {
		b, m := fixture(t, 1)
		createOpen(t, b)
		m.Store32(4*4096, index)
		if _, _, err := b.Receive(1); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("index %d: %v", index, err)
		}
	}
}
func FuzzControlSequence(f *testing.F) {
	f.Add(call(1, contact(3<<16, 0)))
	f.Add(call(1, gpadl(1, 100, []uint64{4, 5, 6, 7}, 4)))
	f.Add(call(1, open(1, 100, 1, 2)))
	f.Add(call(1, control(9, 0, 100, 6, 0)))
	f.Fuzz(func(t *testing.T, data []byte) {
		m := &ram{data: make([]byte, 64*1024)}
		typ, _ := ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
		b, err := New(Config{Memory: m, VPCount: 2, Offers: []Offer{{Type: typ, Instance: typ}}})
		if err != nil {
			t.Fatal(err)
		}
		connect(t, b)
		// Bound fuzz work independently of the input generator.
		for offset := 0; offset < len(data) && offset < 16384; offset += 256 {
			end := min(offset+256, len(data))
			b.PostMessage(data[offset:end])
			b.SignalEvent(uint64(offset))
			b.Snapshot()
		}
		s := b.Snapshot()
		if s.GPADLs > MaxGPADLs || s.ReservedPages > MaxTotalPages || s.OpenChannels > MaxChannels {
			t.Fatal("resource limits exceeded")
		}
		b.Reset()
		if s = b.Snapshot(); s.GPADLs != 0 || s.ReservedPages != 0 || s.Connected {
			t.Fatal("reset left guest resources")
		}
	})
}
func FuzzRingRead(f *testing.F) {
	raw, _ := hex.DecodeString("0600020003000000887766554433221168656c6c6f0000000000000000000000")
	f.Add(raw, uint32(32), uint32(0))
	f.Add(directFixture(), uint32(96), uint32(0))
	f.Add([]byte{}, uint32(4096), uint32(0))
	f.Fuzz(func(t *testing.T, data []byte, write, read uint32) {
		m := &ram{data: make([]byte, 3*4096)}
		r, err := newRing(m, []uint64{4096, 8192})
		if err != nil {
			t.Fatal(err)
		}
		if len(data) > 4096 {
			data = data[:4096]
		}
		m.Write(8192, data)
		m.Store32(4096, write)
		m.Store32(4100, read)
		_, _, err = r.read()
		after, _ := m.Load32(4100)
		if err != nil && after != read {
			t.Fatal("rejected packet advanced index")
		}
		if err == nil && (after >= 4096 || after%8 != 0) {
			t.Fatal("invalid consumer index")
		}
	})
}
