// SPDX-License-Identifier: MIT OR Apache-2.0

package vmbus

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"testing"
)

// Two guest ranges: the first crosses noncontiguous guest pages.
func directFixture() []byte {
	p := make([]byte, 96)
	le.PutUint16(p, PacketGPADirect)
	le.PutUint16(p[2:], 8)
	le.PutUint16(p[4:], 11)
	le.PutUint16(p[6:], CompletionRequested)
	le.PutUint64(p[8:], 0x1122334455667788)
	le.PutUint32(p[20:], 2)
	le.PutUint32(p[24:], 4)
	le.PutUint32(p[28:], 4094)
	le.PutUint64(p[32:], 20)
	le.PutUint64(p[40:], 30)
	le.PutUint32(p[48:], 3)
	le.PutUint32(p[52:], 16)
	le.PutUint64(p[56:], 40)
	copy(p[64:], []byte("network command"))
	return p
}
func TestGPADirectSnapshotAndNoncontiguousPages(t *testing.T) {
	b, m := fixture(t, 1)
	createOpen(t, b)
	p := directFixture()
	m.Write(8*PageSize, p)
	m.Store32(4*PageSize, uint32(len(p)))
	m.Write(20*PageSize+4094, []byte("ab"))
	m.Write(30*PageSize, []byte("cd"))
	m.Write(40*PageSize+16, []byte("xyz"))
	got, _, err := b.Receive(1)
	if err != nil {
		t.Fatal(err)
	}
	if got.Type != PacketGPADirect || got.Flags != CompletionRequested || got.TransactionID != 0x1122334455667788 || !bytes.Equal(got.DirectData, []byte("abcdxyz")) || !bytes.HasPrefix(got.Data, []byte("network command")) {
		t.Fatalf("unexpected snapshot %+v", got)
	}
	m.Write(20*PageSize+4094, []byte("!!"))
	if string(got.DirectData) != "abcdxyz" {
		t.Fatal("snapshot aliases guest memory")
	}
	if read, _ := m.Load32(4*PageSize + 4); read != uint32(len(p)) {
		t.Fatalf("consumer index %d", read)
	}
}
func TestGPADirectRejectsMalformedWithoutConsuming(t *testing.T) {
	tests := []struct {
		name   string
		change func([]byte)
	}{
		{"reserved", func(p []byte) { le.PutUint32(p[16:], 1) }},
		{"zero-count", func(p []byte) { le.PutUint32(p[20:], 0) }},
		{"excess-count", func(p []byte) { le.PutUint32(p[20:], 257) }},
		{"truncated-header", func(p []byte) { le.PutUint16(p[2:], 7) }},
		{"offset-out-of-page", func(p []byte) { le.PutUint32(p[28:], 4096) }},
		{"oversized-range", func(p []byte) { le.PutUint32(p[24:], MaxDirectData+1) }},
		{"pfn-overflow", func(p []byte) { le.PutUint64(p[32:], ^uint64(0)) }},
		{"not-guest-ram", func(p []byte) { le.PutUint64(p[32:], 999999) }},
		{"extra-descriptor", func(p []byte) { le.PutUint32(p[20:], 1) }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b, m := fixture(t, 1)
			createOpen(t, b)
			p := directFixture()
			tc.change(p)
			m.Write(8*PageSize, p)
			m.Store32(4*PageSize, uint32(len(p)))
			if _, _, err := b.Receive(1); err == nil {
				t.Fatal("accepted malformed descriptor")
			}
			if index, _ := m.Load32(4*PageSize + 4); index != 0 {
				t.Fatal("consumed malformed descriptor")
			}
		})
	}
}
func TestTransferPageWireEncoding(t *testing.T) {
	b, m := fixture(t, 1)
	createOpen(t, b)
	msg := make([]byte, 32)
	le.PutUint32(msg, 107)
	le.PutUint32(msg[8:], ^uint32(0))
	p := Packet{Type: PacketTransferPage, Flags: CompletionRequested, TransactionID: 0x1122334455667788, TransferPageID: 0xcafe, TransferRanges: []TransferRange{{Offset: 0x1000, Length: 60}}, Data: msg}
	if _, err := b.Send(1, p); err != nil {
		t.Fatal(err)
	}
	want, _ := hex.DecodeString("07000400080001008877665544332211feca0000010000003c000000001000006b00000000000000ffffffff00000000000000000000000000000000000000000000000000000000")
	got := make([]byte, len(want))
	if err := m.Read(10*PageSize, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("transfer wire: got %x want %x", got, want)
	}
	if idx, _ := m.Load32(6 * PageSize); idx != uint32(len(want)) {
		t.Fatalf("producer index %d", idx)
	}
	bad := p
	bad.TransferRanges = []TransferRange{{Offset: ^uint32(0), Length: 2}}
	if _, err := b.Send(1, bad); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("overflowing transfer: %v", err)
	}
	if idx, _ := m.Load32(6 * PageSize); idx != uint32(len(want)) {
		t.Fatal("invalid transfer published")
	}
}
func TestGPADirectRejectsMutatedHeader(t *testing.T) {
	b, m := fixture(t, 1)
	createOpen(t, b)
	p := directFixture()
	m.Write(8*PageSize, p)
	m.Store32(4*PageSize, uint32(len(p)))
	m.mutate = true
	if _, _, err := b.Receive(1); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("mutated descriptor: %v", err)
	}
	if read, _ := m.Load32(4*PageSize + 4); read != 0 {
		t.Fatal("consumer advanced")
	}
}

func TestDirectBufferWritebackAndLifetime(t *testing.T) {
	b, m := fixture(t, 1)
	createOpen(t, b)
	p := directFixture()
	m.Write(8*PageSize, p)
	m.Store32(4*PageSize, uint32(len(p)))
	m.Write(20*PageSize+4094, []byte("ab"))
	m.Write(30*PageSize, []byte("cd"))
	m.Write(40*PageSize+16, []byte("xyz"))
	packet, _, err := b.Receive(1)
	if err != nil || packet.Direct == nil {
		t.Fatal(err)
	}
	if packet.Direct.Len() != 7 {
		t.Fatal("incorrect DMA size")
	}
	if n, err := packet.Direct.WriteAt([]byte("01234"), 1); err != nil || n != 5 {
		t.Fatalf("writeback: %d %v", n, err)
	}
	if m.data[20*PageSize+4095] != '0' || string(m.data[30*PageSize:30*PageSize+2]) != "12" || string(m.data[40*PageSize+16:40*PageSize+18]) != "34" {
		t.Fatal("scatter writeback mismatch")
	}
	got := make([]byte, 7)
	if n, err := packet.Direct.ReadAt(got, 0); err != nil || n != 7 || string(got) != "a01234z" {
		t.Fatalf("snapshot %q %d %v", got, n, err)
	}
	if _, err := packet.Direct.WriteAt([]byte{1, 2}, 6); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("range accepted: %v", err)
	}
	post(t, b, control(CloseChannel, 1))
	if _, err := packet.Direct.WriteAt([]byte{9}, 0); !errors.Is(err, ErrClosed) {
		t.Fatalf("stale DMA accepted: %v", err)
	}
	if err := packet.Direct.Close(); err != nil {
		t.Fatal(err)
	}
}

func guardedDirectFixture(t *testing.T, allowed func(uint64) bool) (*Bus, *ram) {
	t.Helper()
	b, m := fixture(t, 1)
	b.directPageAllowed = allowed
	b.directBuffers = make(map[*DirectBuffer]struct{})
	createOpen(t, b)
	return b, m
}

func TestGuardedDirectBufferChecksAndReleasesPages(t *testing.T) {
	blocked := true
	b, m := guardedDirectFixture(t, func(gpa uint64) bool { return !blocked || gpa != 30*PageSize })
	p := directFixture()
	if err := m.Write(8*PageSize, append(append([]byte(nil), p...), p...)); err != nil {
		t.Fatal(err)
	}
	if err := m.Store32(4*PageSize, uint32(2*len(p))); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.Receive(1); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("overlapping direct descriptor accepted: %v", err)
	}
	if index, _ := m.Load32(4*PageSize + 4); index != 0 {
		t.Fatal("conflicting direct descriptor consumed")
	}
	blocked = false
	first, _, err := b.Receive(1)
	if err != nil || first.Direct == nil {
		t.Fatal(err)
	}
	second, _, err := b.Receive(1)
	if err != nil || second.Direct == nil {
		t.Fatal(err)
	}
	for _, page := range []uint64{20, 30, 40} {
		if !b.HasProtectedPage(page * PageSize) {
			t.Fatalf("direct page %d not protected", page)
		}
	}
	if err := first.Direct.Close(); err != nil {
		t.Fatal(err)
	}
	if !b.HasProtectedPage(30 * PageSize) {
		t.Fatal("closing one of two buffers released their shared page")
	}
	if err := second.Direct.Close(); err != nil {
		t.Fatal(err)
	}
	if b.HasProtectedPage(30 * PageSize) {
		t.Fatal("closed direct-buffer page remained protected")
	}
}

func TestGuardedDirectBufferInvalidationReleasesPages(t *testing.T) {
	for _, kind := range []string{"close", "rescind", "reset"} {
		t.Run(kind, func(t *testing.T) {
			b, m := guardedDirectFixture(t, func(uint64) bool { return true })
			p := directFixture()
			m.Write(8*PageSize, p)
			m.Store32(4*PageSize, uint32(len(p)))
			packet, _, err := b.Receive(1)
			if err != nil || packet.Direct == nil || !b.HasProtectedPage(20*PageSize) {
				t.Fatalf("direct buffer: %v", err)
			}
			switch kind {
			case "close":
				post(t, b, control(CloseChannel, 1))
			case "rescind":
				if _, err := b.Rescind(1); err != nil {
					t.Fatal(err)
				}
			case "reset":
				b.Reset()
			}
			if b.HasProtectedPage(20 * PageSize) {
				t.Fatal("invalidated direct page remained protected")
			}
			if _, err := packet.Direct.WriteAt([]byte{1}, 0); !errors.Is(err, ErrClosed) {
				t.Fatalf("invalidated direct buffer accepted write: %v", err)
			}
			if err := packet.Direct.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestGuardedDirectBufferLimitDoesNotConsumePacket(t *testing.T) {
	b, m := guardedDirectFixture(t, func(uint64) bool { return true })
	for i := 0; i < maxTrackedDirectBuffers; i++ {
		b.directBuffers[&DirectBuffer{bus: b}] = struct{}{}
	}
	p := directFixture()
	m.Write(8*PageSize, p)
	m.Store32(4*PageSize, uint32(len(p)))
	if _, _, err := b.Receive(1); !errors.Is(err, ErrBackpressure) {
		t.Fatalf("expected outstanding-buffer limit: %v", err)
	}
	if index, _ := m.Load32(4*PageSize + 4); index != 0 {
		t.Fatal("packet consumed at outstanding-buffer limit")
	}
}

func TestGuardedDirectBufferTracksPageZero(t *testing.T) {
	b, m := guardedDirectFixture(t, func(uint64) bool { return true })
	p := directFixture()
	le.PutUint64(p[32:], 0)
	m.Write(8*PageSize, p)
	m.Store32(4*PageSize, uint32(len(p)))
	packet, _, err := b.Receive(1)
	if err != nil || packet.Direct == nil || !b.HasProtectedPage(0) {
		t.Fatalf("page-zero direct buffer: %v", err)
	}
	if err := packet.Direct.Close(); err != nil || b.HasProtectedPage(0) {
		t.Fatalf("page-zero buffer release: %v", err)
	}
}
func TestGPADirectSupportsMaximumStorageTransfer(t *testing.T) {
	b, m := fixture(t, 1)
	createOpen(t, b)
	const pages = MaxDirectData / PageSize
	header := 24 + 8 + pages*8
	length := header + 8
	p := make([]byte, length+8)
	le.PutUint16(p, PacketGPADirect)
	le.PutUint16(p[2:], uint16(header/8))
	le.PutUint16(p[4:], uint16(length/8))
	le.PutUint16(p[6:], CompletionRequested)
	le.PutUint32(p[20:], 1)
	le.PutUint32(p[24:], MaxDirectData)
	for i := 0; i < pages; i++ {
		le.PutUint64(p[32+i*8:], uint64(100+i))
	}
	copy(p[header:], []byte("storage"))
	m.Write(8*PageSize, p)
	m.Store32(4*PageSize, uint32(len(p)))
	packet, _, err := b.Receive(1)
	if err != nil || packet.Direct == nil || packet.Direct.Len() != MaxDirectData {
		t.Fatalf("maximum transfer: %v", err)
	}
	if err := packet.Direct.Close(); err != nil {
		t.Fatal(err)
	}
}
