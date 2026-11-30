// SPDX-License-Identifier: MIT OR Apache-2.0

package vmbus

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestGPADLPageConstraintDoesNotApplyToContactPages(t *testing.T) {
	typ, _ := ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	instance, _ := ParseGUID("11111111-2222-3333-4444-555555555555")
	checks := 0
	b, err := New(Config{Memory: &ram{data: make([]byte, 128*1024)}, VPCount: 1,
		Offers: []Offer{{Type: typ, Instance: instance}}, GPADLPageAllowed: func(uint64) bool { checks++; return false }})
	if err != nil {
		t.Fatal(err)
	}
	connect(t, b)
	if checks != 0 {
		t.Fatalf("contact pages unexpectedly used GPADL predicate %d times", checks)
	}
	if _, status := b.PostMessage(call(1, gpadl(1, 100, []uint64{8}, 1))); status != InvalidParameter || checks != 1 {
		t.Fatalf("GPADL constraint not applied: status=%v checks=%d", status, checks)
	}
}

func TestGPADLPinLifecycleAndNoncontiguousIO(t *testing.T) {
	b, m := fixture(t, 1)
	createOpen(t, b)
	info, err := b.Channel(1)
	if err != nil {
		t.Fatal(err)
	}
	post(t, b, gpadl(1, 101, []uint64{20, 30}, 2))
	if _, err = b.PinGPADL(1, 100, info.Generation); !errors.Is(err, ErrClosed) {
		t.Fatalf("ring mapping exposed: %v", err)
	}
	if _, err = b.PinGPADL(1, 101, info.Generation+1); !errors.Is(err, ErrClosed) {
		t.Fatalf("wrong generation accepted: %v", err)
	}
	g, err := b.PinGPADL(1, 101, info.Generation)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte{1, 2, 3, 4, 5, 6}
	if n, err := g.WriteAt(payload, PageSize-3); err != nil || n != len(payload) {
		t.Fatalf("write: %d %v", n, err)
	}
	if !bytes.Equal(m.data[20*PageSize+PageSize-3:21*PageSize], payload[:3]) || !bytes.Equal(m.data[30*PageSize:30*PageSize+3], payload[3:]) {
		t.Fatal("not written to noncontiguous pages")
	}
	out := make([]byte, len(payload))
	if n, err := g.ReadAt(out, PageSize-3); err != nil || n != len(out) || !bytes.Equal(out, payload) {
		t.Fatalf("read: %x %d %v", out, n, err)
	}
	if _, err := g.WriteAt(payload, int64(g.Size())-1); !errors.Is(err, io.EOF) {
		t.Fatalf("bounds: %v", err)
	}
	if out, status := b.PostMessage(call(1, control(GPADLTeardown, 1, 101))); status != Success || len(out) != 0 {
		t.Fatal("pinned teardown was not deferred")
	}
	if _, err := b.PinGPADL(1, 101, info.Generation); !errors.Is(err, ErrClosed) {
		t.Fatalf("new pin accepted after teardown: %v", err)
	}
	if out := b.CompleteTeardowns(1); len(out) != 0 || b.Snapshot().GPADLs != 2 {
		t.Fatal("mapping released before pin closed")
	}
	post(t, b, control(CloseChannel, 1))
	if _, err := g.ReadAt(out, 0); !errors.Is(err, ErrClosed) {
		t.Fatalf("read after channel close: %v", err)
	}
	if _, status := b.PostMessage(call(1, control(GPADLTeardown, 1, 101))); status != InvalidParameter {
		t.Fatal("closed channel lost active pin")
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	if err := g.Close(); !errors.Is(err, ErrClosed) {
		t.Fatalf("double close: %v", err)
	}
	if out := b.CompleteTeardowns(1); len(out) != 1 || le.Uint32(out[0].Payload) != GPADLTorndown || le.Uint32(out[0].Payload[8:]) != 101 {
		t.Fatalf("missing deferred teardown completion: %+v", out)
	}
	post(t, b, open(1, 100, 1, 2))
	if _, err := b.PinGPADL(1, 101, info.Generation); !errors.Is(err, ErrClosed) {
		t.Fatalf("stale generation: %v", err)
	}
}

func TestUnalignedGPADLBoundsAndFragmentation(t *testing.T) {
	b, m := fixture(t, 1)
	createOpen(t, b)
	header := gpadl(1, 101, []uint64{20}, 2)
	le.PutUint32(header[20:], 10)
	le.PutUint32(header[24:], PageSize-3)
	if out := post(t, b, header); len(out) != 0 {
		t.Fatal("incomplete mapping was published")
	}
	body := control(GPADLBody, 0, 101, 30, 0)
	if out := post(t, b, body); len(out) != 1 {
		t.Fatal("fragmented mapping was not completed")
	}
	info, _ := b.Channel(1)
	g, err := b.PinGPADL(1, 101, info.Generation)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if g.Size() != 10 {
		t.Fatalf("size = %d", g.Size())
	}
	payload := []byte("0123456789")
	if n, err := g.WriteAt(payload, 0); err != nil || n != len(payload) {
		t.Fatalf("write: %d %v", n, err)
	}
	if !bytes.Equal(m.data[21*PageSize-3:21*PageSize], payload[:3]) || !bytes.Equal(m.data[30*PageSize:30*PageSize+7], payload[3:]) || m.data[21*PageSize-4] != 0 || m.data[30*PageSize+7] != 0 {
		t.Fatal("write escaped the shared range or used the wrong page")
	}
	got := make([]byte, len(payload))
	if n, err := g.ReadAt(got, 0); err != nil || n != len(got) || !bytes.Equal(got, payload) {
		t.Fatalf("read: %q %d %v", got, n, err)
	}
	if _, err := g.WriteAt([]byte{1, 2}, 9); !errors.Is(err, io.EOF) {
		t.Fatalf("out-of-range write: %v", err)
	}
}

func TestUnalignedGPADLCannotBackChannelRing(t *testing.T) {
	for _, offset := range []uint32{0, 1} {
		b, _ := fixture(t, 1)
		connect(t, b)
		header := gpadl(1, 100, []uint64{4, 5, 6, 7}, 4)
		le.PutUint32(header[20:], 4*PageSize-1)
		le.PutUint32(header[24:], offset)
		post(t, b, header)
		out := post(t, b, open(1, 100, 0, 2))
		if len(out) != 1 || le.Uint32(out[0].Payload[16:]) == 0 || b.Snapshot().OpenChannels != 0 {
			t.Fatalf("partial channel ring accepted (offset=%d)", offset)
		}
	}
}

func TestMultiRangeGPADLFragmentedAndPinnedSeparately(t *testing.T) {
	b, m := fixture(t, 1)
	createOpen(t, b)
	info, _ := b.Channel(1)
	// Two ranges; the first spans two noncontiguous pages. The second range
	// header and PFN arrive in a later body message.
	header := make([]byte, 44)
	le.PutUint32(header, GPADLHeader)
	le.PutUint32(header[8:], 1)
	le.PutUint32(header[12:], 101)
	le.PutUint16(header[16:], 40)
	le.PutUint16(header[18:], 2)
	le.PutUint32(header[20:], 6)
	le.PutUint32(header[24:], PageSize-3)
	le.PutUint64(header[28:], 20)
	le.PutUint64(header[36:], 30)
	if out := post(t, b, header); len(out) != 0 || b.Snapshot().ReservedPages != 7 {
		t.Fatal("multi-range header did not reserve all pages")
	}
	if _, err := b.PinGPADLRange(1, 101, info.Generation, 0); !errors.Is(err, ErrClosed) {
		t.Fatalf("partial mapping exposed: %v", err)
	}
	body := make([]byte, 32)
	le.PutUint32(body, GPADLBody)
	le.PutUint32(body[12:], 101)
	le.PutUint32(body[16:], 3)
	le.PutUint32(body[20:], 7)
	le.PutUint64(body[24:], 0x100000) // invalid RAM is rejected transactionally
	if _, status := b.PostMessage(call(1, body)); status != InvalidParameter {
		t.Fatalf("invalid page accepted: %d", status)
	}
	le.PutUint64(body[24:], 40)
	if out := post(t, b, body); len(out) != 1 {
		t.Fatal("multi-range mapping did not complete")
	}
	if _, err := b.PinGPADL(1, 101, info.Generation); !errors.Is(err, ErrClosed) {
		t.Fatalf("multi-range mapping exposed as a single buffer: %v", err)
	}
	first, err := b.PinGPADLRange(1, 101, info.Generation, 0)
	if err != nil {
		t.Fatal(err)
	}
	second, err := b.PinGPADLRange(1, 101, info.Generation, 1)
	if err != nil {
		t.Fatal(err)
	}
	if first.RangeCount() != 2 || second.Size() != 3 || first.Size() != 6 {
		t.Fatal("wrong range metadata")
	}
	if _, err := first.WriteAt([]byte("abcdef"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := second.WriteAt([]byte("xyz"), 0); err != nil {
		t.Fatal(err)
	}
	if string(m.data[21*PageSize-3:21*PageSize]) != "abc" || string(m.data[30*PageSize:30*PageSize+3]) != "def" || string(m.data[40*PageSize+7:40*PageSize+10]) != "xyz" {
		t.Fatal("range writes reached incorrect memory")
	}
	readback := make([]byte, 6)
	if n, err := first.ReadAt(readback, 0); err != nil || n != len(readback) || string(readback) != "abcdef" {
		t.Fatalf("fragmented range read: %q, %d, %v", readback, n, err)
	}
	if _, err := second.WriteAt([]byte("xx"), 2); !errors.Is(err, io.EOF) {
		t.Fatalf("range bounds: %v", err)
	}
	if out, status := b.PostMessage(call(1, control(GPADLTeardown, 1, 101))); status != Success || len(out) != 0 {
		t.Fatal("pinned multi-range teardown was not deferred")
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if out := b.CompleteTeardowns(1); len(out) != 0 {
		t.Fatal("mapping released while second range was pinned")
	}
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	if out := b.CompleteTeardowns(0); len(out) != 0 || b.Snapshot().ReservedPages == 4 {
		t.Fatal("mapping released without reply capacity")
	}
	if out := b.CompleteTeardowns(1); len(out) != 1 || le.Uint32(out[0].Payload[8:]) != 101 {
		t.Fatalf("missing multi-range teardown completion: %+v", out)
	}
	if b.Snapshot().ReservedPages != 4 {
		t.Fatal("multi-range reservation not released")
	}
}

func TestMultiRangeGPADLCannotBackChannelRing(t *testing.T) {
	b, _ := fixture(t, 1)
	connect(t, b)
	header := make([]byte, 68)
	le.PutUint32(header, GPADLHeader)
	le.PutUint32(header[8:], 1)
	le.PutUint32(header[12:], 100)
	le.PutUint16(header[16:], 48)
	le.PutUint16(header[18:], 2)
	for i, start := range []int{20, 44} {
		le.PutUint32(header[start:], 2*PageSize)
		le.PutUint64(header[start+8:], uint64(4+i*2))
		le.PutUint64(header[start+16:], uint64(5+i*2))
	}
	if out := post(t, b, header); len(out) != 1 {
		t.Fatal("multi-range mapping not created")
	}
	out := post(t, b, open(1, 100, 0, 2))
	if len(out) != 1 || le.Uint32(out[0].Payload[16:]) == 0 || b.Snapshot().OpenChannels != 0 {
		t.Fatal("multi-range channel ring accepted")
	}
	post(t, b, control(GPADLTeardown, 1, 100))
	if b.Snapshot().ReservedPages != 0 {
		t.Fatal("multi-range channel mapping leaked")
	}
}

func TestMultiRangeGPADLAllowsSharedPageAcrossRanges(t *testing.T) {
	b, m := fixture(t, 1)
	createOpen(t, b)
	header := make([]byte, 52)
	le.PutUint32(header, GPADLHeader)
	le.PutUint32(header[8:], 1)
	le.PutUint32(header[12:], 101)
	le.PutUint16(header[16:], 32)
	le.PutUint16(header[18:], 2)
	for i, start := range []int{20, 36} {
		le.PutUint32(header[start:], 4)
		le.PutUint32(header[start+4:], uint32(i*8))
		le.PutUint64(header[start+8:], 20)
	}
	post(t, b, header)
	info, _ := b.Channel(1)
	for i, want := range []string{"abcd", "wxyz"} {
		pin, err := b.PinGPADLRange(1, 101, info.Generation, i)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pin.WriteAt([]byte(want), 0); err != nil {
			t.Fatal(err)
		}
		if err := pin.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if string(m.data[20*PageSize:20*PageSize+4]) != "abcd" || string(m.data[20*PageSize+8:20*PageSize+12]) != "wxyz" {
		t.Fatal("shared page range writes reached the wrong offsets")
	}
}

func TestMultiRangeGPADLRejectsRepeatedPageWithinRange(t *testing.T) {
	b, _ := fixture(t, 1)
	connect(t, b)
	header := make([]byte, 60)
	le.PutUint32(header, GPADLHeader)
	le.PutUint32(header[8:], 1)
	le.PutUint32(header[12:], 101)
	le.PutUint16(header[16:], 40)
	le.PutUint16(header[18:], 2)
	le.PutUint32(header[20:], 2*PageSize)
	le.PutUint64(header[28:], 20)
	le.PutUint64(header[36:], 20)
	le.PutUint32(header[44:], 1)
	le.PutUint64(header[52:], 30)
	if _, status := b.PostMessage(call(1, header)); status != InvalidParameter || b.Snapshot().ReservedPages != 0 {
		t.Fatal("repeated page accepted or reservation leaked")
	}
}

func TestMultiRangeGPADLHeaderEndsAtRangeBoundary(t *testing.T) {
	b, m := fixture(t, 1)
	createOpen(t, b)
	info, _ := b.Channel(1)
	// A maximum-size header carries the next range header as its last whole
	// word; its PFN arrives in the body. The four trailing bytes are padding.
	header := make([]byte, MaxPayload)
	le.PutUint32(header, GPADLHeader)
	le.PutUint32(header[8:], 1)
	le.PutUint32(header[12:], 101)
	le.PutUint16(header[16:], 28*8)
	le.PutUint16(header[18:], 2)
	le.PutUint32(header[20:], 25*PageSize)
	for i := 0; i < 25; i++ {
		le.PutUint64(header[28+i*8:], uint64(40+i))
	}
	le.PutUint32(header[228:], 1)
	le.PutUint32(header[232:], 17)
	copy(header[236:], []byte{0xde, 0xad, 0xbe, 0xef})
	if out := post(t, b, header); len(out) != 0 || b.Snapshot().ReservedPages != 30 {
		t.Fatal("incomplete padded header published or miscounted")
	}
	body := make([]byte, 24)
	le.PutUint32(body, GPADLBody)
	le.PutUint32(body[12:], 101)
	le.PutUint64(body[16:], 80)
	if out := post(t, b, body); len(out) != 1 {
		t.Fatal("mapping did not complete after final PFN")
	}
	last, err := b.PinGPADLRange(1, 101, info.Generation, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := last.WriteAt([]byte{0x5a}, 0); err != nil || m.data[80*PageSize+17] != 0x5a {
		t.Fatalf("final range write: %v", err)
	}
	if err := last.Close(); err != nil {
		t.Fatal(err)
	}
	post(t, b, control(GPADLTeardown, 1, 101))
}
func TestGPADLPinResetAndChannelIsolation(t *testing.T) {
	b, _ := fixture(t, 2)
	createOpen(t, b)
	info, _ := b.Channel(1)
	post(t, b, gpadl(1, 101, []uint64{20}, 1))
	if _, err := b.PinGPADL(2, 101, info.Generation); !errors.Is(err, ErrClosed) {
		t.Fatalf("cross-channel mapping: %v", err)
	}
	g, err := b.PinGPADL(1, 101, info.Generation)
	if err != nil {
		t.Fatal(err)
	}
	b.Reset()
	if _, err = g.ReadAt(make([]byte, 1), 0); !errors.Is(err, ErrClosed) {
		t.Fatalf("pin survived reset: %v", err)
	}
	if err = g.Close(); err != nil {
		t.Fatalf("release after reset: %v", err)
	}
}
func TestLargeFragmentedGPADL(t *testing.T) {
	b, m := fixture(t, 1)
	m.data = make([]byte, 20*1024*1024)
	createOpen(t, b)
	const pages = 3840 // 15 MiB receive buffer
	pfns := make([]uint64, pages)
	for i := range pfns {
		pfns[i] = uint64(32 + i)
	}
	if out := post(t, b, gpadl(1, 101, pfns[:26], pages)); len(out) != 0 {
		t.Fatal("premature GPADL completion")
	}
	for i := 26; i < len(pfns); {
		end := min(i+28, len(pfns))
		p := control(GPADLBody, 0, 101)
		for _, pfn := range pfns[i:end] {
			p = append(p, make([]byte, 8)...)
			le.PutUint64(p[len(p)-8:], pfn)
		}
		out := post(t, b, p)
		if end < len(pfns) && len(out) != 0 {
			t.Fatal("premature body completion")
		}
		if end == len(pfns) && len(out) != 1 {
			t.Fatal("missing GPADL completion")
		}
		i = end
	}
	info, _ := b.Channel(1)
	g, err := b.PinGPADL(1, 101, info.Generation)
	if err != nil {
		t.Fatal(err)
	}
	if g.Size() != pages*PageSize {
		t.Fatalf("size %d", g.Size())
	}
	if n, err := g.WriteAt([]byte{7}, int64(g.Size()-1)); err != nil || n != 1 {
		t.Fatalf("last byte: %d %v", n, err)
	}
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	post(t, b, control(GPADLTeardown, 1, 101))
}

// A GPADL whose teardown was accepted but deferred by a device pin must not
// become a ring: the deferred completion would report GPADLTorndown and drop
// the page reservation while the open ring still used those pages.
func TestOpenRejectsGPADLWithPendingTeardown(t *testing.T) {
	b, _ := fixture(t, 1)
	createOpen(t, b)
	info, _ := b.Channel(1)
	post(t, b, gpadl(1, 200, []uint64{20, 21, 22, 23}, 4))
	pin, err := b.PinGPADL(1, 200, info.Generation)
	if err != nil {
		t.Fatal(err)
	}
	post(t, b, control(GPADLTeardown, 1, 200)) // Deferred by the pin.
	post(t, b, control(CloseChannel, 1))
	out := post(t, b, open(1, 200, 1, 2))
	if len(out) != 1 || le.Uint32(out[0].Payload[16:]) != openFailed {
		t.Fatalf("open on teardown-pending GPADL: %v", out)
	}
	if info, _ := b.Channel(1); info.Open {
		t.Fatal("channel opened on teardown-pending GPADL")
	}
	if err := pin.Close(); err != nil {
		t.Fatal(err)
	}
	if torn := b.CompleteTeardowns(8); len(torn) != 1 || le.Uint32(torn[0].Payload[8:]) != 200 {
		t.Fatalf("deferred teardown completion: %v", torn)
	}
	// The original ring GPADL remains usable for a reopen.
	out = post(t, b, open(1, 100, 1, 2))
	if len(out) != 1 || le.Uint32(out[0].Payload[16:]) != 0 {
		t.Fatal("reopen on intact ring GPADL failed")
	}
	if s := b.Snapshot(); s.GPADLs != 1 || s.ReservedPages != 4 || s.OpenChannels != 1 {
		t.Fatalf("snapshot after completion: %+v", s)
	}
}

// A pin left over from a previous open keeps referring to its mapping; that
// mapping cannot be reused as the next open's ring until the pin closes.
func TestOpenRejectsPinnedGPADL(t *testing.T) {
	b, _ := fixture(t, 1)
	createOpen(t, b)
	info, _ := b.Channel(1)
	post(t, b, gpadl(1, 200, []uint64{20, 21, 22, 23}, 4))
	pin, err := b.PinGPADL(1, 200, info.Generation)
	if err != nil {
		t.Fatal(err)
	}
	post(t, b, control(CloseChannel, 1))
	out := post(t, b, open(1, 200, 1, 2))
	if len(out) != 1 || le.Uint32(out[0].Payload[16:]) != openFailed {
		t.Fatalf("open on pinned GPADL: %v", out)
	}
	if err := pin.Close(); err != nil {
		t.Fatal(err)
	}
	out = post(t, b, open(1, 200, 1, 2))
	if len(out) != 1 || le.Uint32(out[0].Payload[16:]) != 0 {
		t.Fatal("open after pin close failed")
	}
}
