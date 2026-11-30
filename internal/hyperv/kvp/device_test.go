// SPDX-License-Identifier: MIT OR Apache-2.0

package kvp

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"pouf/internal/hyperv/vmbus"
)

type mockTransport struct {
	info    vmbus.ChannelInfo
	full    bool
	sent    []vmbus.Packet
	replies []vmbus.Packet
}

func (m *mockTransport) Channel(uint32) (vmbus.ChannelInfo, error) { return m.info, nil }
func (m *mockTransport) Send(_ uint32, p vmbus.Packet) (*vmbus.Event, error) {
	if m.full {
		return nil, vmbus.ErrFull
	}
	m.sent = append(m.sent, p)
	return &vmbus.Event{Flag: 4}, nil
}
func (m *mockTransport) Receive(uint32) (vmbus.Packet, *vmbus.Event, error) {
	if len(m.replies) == 0 {
		return vmbus.Packet{}, nil, vmbus.ErrEmpty
	}
	p := m.replies[0]
	m.replies = m.replies[1:]
	return p, &vmbus.Event{Flag: 4}, nil
}

func reply() vmbus.Packet {
	d := make([]byte, 48)
	le.PutUint32(d[4:], 36)
	le.PutUint16(d[18:], 16)
	d[24], d[25] = 1, 5
	le.PutUint16(d[28:], 1)
	le.PutUint16(d[30:], 1)
	le.PutUint16(d[36:], 3)
	le.PutUint16(d[40:], 4)
	return vmbus.Packet{Type: vmbus.PacketInband, TransactionID: 1, Data: d}
}

func TestNegotiationBackpressureAndReset(t *testing.T) {
	d := NewDevice()
	m := &mockTransport{info: vmbus.ChannelInfo{Open: true, Generation: 7}, full: true}
	s := &session{device: d, bus: m, channel: 4, generation: 7}
	if events, err := s.Step(); err != nil || len(events) != 0 || s.sent {
		t.Fatal(events, err)
	}
	m.full = false
	if events, err := s.Step(); err != nil || len(events) != 1 || len(m.sent) != 1 {
		t.Fatal(events, err)
	}
	request := m.sent[0]
	if len(request.Data) != 56 || le.Uint16(request.Data[28:]) != 2 || le.Uint16(request.Data[30:]) != 3 || le.Uint16(request.Data[52:]) != 5 {
		t.Fatal("bad negotiation offer")
	}
	m.replies = []vmbus.Packet{reply()}
	if events, err := s.Step(); err != nil || len(events) != 1 {
		t.Fatal(events, err)
	}
	if got := d.Snapshot(); !got.Active || got.Negotiations != 1 || got.FrameworkVersion != 3 || got.MessageVersion != 4 {
		t.Fatalf("snapshot: %+v", got)
	}
	if err := s.Reset(); err != nil || d.Snapshot().Active {
		t.Fatal("reset failed")
	}
	if _, err := s.Step(); !errors.Is(err, vmbus.ErrClosed) {
		t.Fatal(err)
	}
}

func TestNegotiationRejectsInvalidResponses(t *testing.T) {
	for _, mutate := range []func(*vmbus.Packet){
		func(p *vmbus.Packet) { p.TransactionID++ },
		func(p *vmbus.Packet) { p.Data[25] = 3 },
		func(p *vmbus.Packet) { p.Data[8] = 1 },
		func(p *vmbus.Packet) { le.PutUint16(p.Data[40:], 99) },
		func(p *vmbus.Packet) { p.Data[47] = 1 },
	} {
		p := reply()
		mutate(&p)
		if _, _, err := response(p); err == nil {
			t.Fatal("invalid response accepted")
		}
	}
}

func TestNegotiationAcceptsRetainedOfferBytes(t *testing.T) {
	p := reply()
	p.Data = append(p.Data, make([]byte, 8)...)
	le.PutUint32(p.Data[4:], 48)
	le.PutUint16(p.Data[44:], 3)
	le.PutUint16(p.Data[48:], 4)
	le.PutUint16(p.Data[52:], 5)
	if framework, version, err := response(p); err != nil || framework != 3 || version != 4 {
		t.Fatalf("retained negotiation bytes: %d %d %v", framework, version, err)
	}
}

func TestExchangeSetDeleteAndReset(t *testing.T) {
	d := NewDevice()
	m := &mockTransport{info: vmbus.ChannelInfo{Open: true, Generation: 7}}
	s := &session{device: d, bus: m, channel: 4, generation: 7, sent: true, ready: true, framework: 3, version: 4}
	for _, op := range []byte{1, 2} {
		key, _ := encodeString("hello", 512)
		value, _ := encodeString("world", 2048)
		r := &request{ctx: context.Background(), op: op, key: key, value: value, result: make(chan result, 1)}
		d.queue <- r
		m.full = true
		if _, err := s.Step(); err != nil || len(m.sent) != 0 {
			t.Fatalf("backpressure: %v", err)
		}
		m.full = false
		if _, err := s.Step(); err != nil || len(m.sent) != 1 {
			t.Fatalf("send: %v", err)
		}
		p := m.sent[0]
		m.sent = nil
		if p.Data[28] != op || le.Uint32(p.Data[4:]) != 2600 || le.Uint16(p.Data[18:]) != 2580 {
			t.Fatal("wrong request framing")
		}
		if op == 1 && (le.Uint32(p.Data[32:]) != 1 || le.Uint32(p.Data[36:]) != uint32(len(key)) || !bytes.Equal(p.Data[44:44+len(key)], key) || !bytes.Equal(p.Data[556:556+len(value)], value)) {
			t.Fatal("wrong set payload")
		}
		if op == 2 && (le.Uint32(p.Data[32:]) != uint32(len(key)) || !bytes.Equal(p.Data[36:36+len(key)], key)) {
			t.Fatal("wrong delete payload")
		}
		p.Data[25] = 5
		m.replies = []vmbus.Packet{p}
		if _, err := s.Step(); err != nil {
			t.Fatal(err)
		}
		if err := (<-r.result).err; err != nil {
			t.Fatal(err)
		}
	}
	if snap := d.Snapshot(); snap.Requests != 2 || snap.Replies != 2 {
		t.Fatalf("snapshot: %+v", snap)
	}
	r := &request{ctx: context.Background(), result: make(chan result, 1)}
	d.queue <- r
	if err := s.Reset(); err != nil {
		t.Fatal(err)
	}
	if err := (<-r.result).err; !errors.Is(err, vmbus.ErrClosed) {
		t.Fatal(err)
	}
}

func TestExchangeValidationAndResponseMatching(t *testing.T) {
	d := NewDevice()
	if err := d.Set(context.Background(), "", "value"); err == nil {
		t.Fatal("empty key accepted")
	}
	if err := d.Set(context.Background(), "key", strings.Repeat("a", 1024)); err == nil {
		t.Fatal("oversized value accepted")
	}
	if err := d.Delete(context.Background(), "x\x00y"); err == nil {
		t.Fatal("NUL accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := d.Set(ctx, "key", "value"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	key, _ := encodeString("key", 512)
	r := &request{op: 2, key: key}
	p := exchangePacket(r, 42, 3, 4)
	p.Data[25] = 5
	p.TransactionID++
	if _, err := exchangeResponse(p, r, 42, 3, 4); err == nil {
		t.Fatal("mismatched transaction accepted")
	}
	p.TransactionID--
	le.PutUint32(p.Data[20:], 0x80004005)
	if status, err := exchangeResponse(p, r, 42, 3, 4); err != nil || status == nil {
		t.Fatalf("guest rejection: %v %v", status, err)
	}
}

func TestExchangeCancellationDoesNotConfuseNextReply(t *testing.T) {
	d := NewDevice()
	m := &mockTransport{info: vmbus.ChannelInfo{Open: true, Generation: 1}}
	s := &session{device: d, bus: m, channel: 1, generation: 1, sent: true, ready: true, framework: 3, version: 4}
	key, _ := encodeString("key", 512)
	ctx, cancel := context.WithCancel(context.Background())
	first := &request{ctx: ctx, op: 2, key: key, result: make(chan result, 1)}
	d.queue <- first
	if _, err := s.Step(); err != nil {
		t.Fatal(err)
	}
	cancel() // A reply already queued when the caller leaves is still consumed first.
	second := &request{ctx: context.Background(), op: 2, key: key, result: make(chan result, 1)}
	d.queue <- second
	p := m.sent[0]
	p.Data[25] = 5
	m.replies = []vmbus.Packet{p}
	if _, err := s.Step(); err != nil || len(m.sent) != 1 {
		t.Fatal("sent next request before first reply", err)
	}
	if snap := d.Snapshot(); snap.Replies != 1 || snap.Abandoned != 0 {
		t.Fatalf("queued reply after cancel: %+v", snap)
	}
	if _, err := s.Step(); err != nil || len(m.sent) != 2 || m.sent[1].TransactionID == p.TransactionID {
		t.Fatal("next transaction not sent", err)
	}
	if err := s.Reset(); err != nil {
		t.Fatal(err)
	}
	if err := (<-second.result).err; !errors.Is(err, vmbus.ErrClosed) {
		t.Fatal(err)
	}
}

func TestEnumerateGuestValues(t *testing.T) {
	d := NewDevice()
	m := &mockTransport{info: vmbus.ChannelInfo{Open: true, Generation: 1}}
	s := &session{device: d, bus: m, channel: 1, generation: 1, sent: true, ready: true, framework: 3, version: 4}
	r := &request{ctx: context.Background(), op: 3, pool: 2, index: 5, result: make(chan result, 1)}
	d.queue <- r
	if _, err := s.Step(); err != nil {
		t.Fatal(err)
	}
	p := m.sent[0]
	if p.Data[28] != 3 || p.Data[29] != 2 || le.Uint32(p.Data[32:]) != 5 {
		t.Fatal("wrong enumeration request")
	}
	p.Data[25] = 5
	key, _ := encodeString("guest.😃", 512)
	value, _ := encodeString("value", 2048)
	le.PutUint32(p.Data[36:], 1)
	le.PutUint32(p.Data[40:], uint32(len(key)))
	le.PutUint32(p.Data[44:], uint32(len(value)))
	copy(p.Data[48:560], key)
	copy(p.Data[560:], value)
	m.replies = []vmbus.Packet{p}
	if _, err := s.Step(); err != nil {
		t.Fatal(err)
	}
	got := <-r.result
	if got.err != nil || got.entry.Key != "guest.😃" || got.entry.String != "value" || got.entry.Type != 1 {
		t.Fatalf("response: %+v", got)
	}
	for _, mutate := range []func([]byte){
		func(b []byte) { le.PutUint32(b[40:], 513) },
		func(b []byte) { le.PutUint32(b[44:], 2049) },
		func(b []byte) { le.PutUint32(b[36:], 99) },
		func(b []byte) { le.PutUint16(b[48:], 0xdc00) },
	} {
		data := append([]byte(nil), p.Data...)
		mutate(data)
		if _, err := enumerateResponse(vmbus.Packet{Data: data}); err == nil {
			t.Fatal("malformed enumeration accepted")
		}
	}
	le.PutUint32(p.Data[36:], 4)
	le.PutUint32(p.Data[44:], 4)
	le.PutUint32(p.Data[560:], 0xdeadbeef)
	e, err := enumerateResponse(p)
	if err != nil || e.Integer != 0xdeadbeef {
		t.Fatalf("DWORD: %+v %v", e, err)
	}
	le.PutUint32(p.Data[36:], 11)
	le.PutUint32(p.Data[44:], 8)
	le.PutUint64(p.Data[560:], 0x123456789abcdef0)
	e, err = enumerateResponse(p)
	if err != nil || e.Integer != 0x123456789abcdef0 {
		t.Fatalf("QWORD: %+v %v", e, err)
	}
	if _, err := d.Enumerate(context.Background(), 4, 0); err == nil {
		t.Fatal("invalid pool accepted")
	}
}

func TestGetGuestValueAndStatus(t *testing.T) {
	d := NewDevice()
	m := &mockTransport{info: vmbus.ChannelInfo{Open: true, Generation: 1}}
	s := &session{device: d, bus: m, channel: 1, generation: 1, sent: true, ready: true, framework: 3, version: 4}
	key, _ := encodeString("guest.😃", 512)
	r := &request{ctx: context.Background(), op: 0, pool: 2, key: key, result: make(chan result, 1)}
	d.queue <- r
	if _, err := s.Step(); err != nil {
		t.Fatal(err)
	}
	p := m.sent[0]
	if p.Data[28] != 0 || p.Data[29] != 2 || le.Uint32(p.Data[36:]) != uint32(len(key)) || le.Uint32(p.Data[40:]) != 0 || !bytes.Equal(p.Data[44:44+len(key)], key) {
		t.Fatal("wrong get request")
	}
	p.Data[25] = 5
	value, _ := encodeString("answer", 2048)
	le.PutUint32(p.Data[40:], uint32(len(value)))
	copy(p.Data[556:], value)
	m.replies = []vmbus.Packet{p}
	if _, err := s.Step(); err != nil {
		t.Fatal(err)
	}
	if got := <-r.result; got.err != nil || got.entry.Key != "guest.😃" || got.entry.String != "answer" {
		t.Fatalf("response: %+v", got)
	}
	statusRequest := &request{ctx: context.Background(), op: 0, pool: 2, key: key, result: make(chan result, 1)}
	d.queue <- statusRequest
	if _, err := s.Step(); err != nil {
		t.Fatal(err)
	}
	statusReply := m.sent[1]
	statusReply.Data[25] = 5
	le.PutUint32(statusReply.Data[20:], 0x80004005)
	m.replies = []vmbus.Packet{statusReply}
	if _, err := s.Step(); err != nil {
		t.Fatal(err)
	}
	var status *StatusError
	if err := (<-statusRequest.result).err; !errors.As(err, &status) || status.Status != 0x80004005 {
		t.Fatalf("guest status: %v", err)
	}
	wrongKey := &request{ctx: context.Background(), op: 0, pool: 2, key: key, result: make(chan result, 1)}
	d.queue <- wrongKey
	if _, err := s.Step(); err != nil {
		t.Fatal(err)
	}
	wrongReply := m.sent[2]
	wrongReply.Data[25] = 5
	other, _ := encodeString("other", 512)
	le.PutUint32(wrongReply.Data[36:], uint32(len(other)))
	le.PutUint32(wrongReply.Data[40:], uint32(len(value)))
	copy(wrongReply.Data[44:], other)
	copy(wrongReply.Data[556:], value)
	m.replies = []vmbus.Packet{wrongReply}
	if _, err := s.Step(); err == nil {
		t.Fatal("wrong get response key accepted")
	}
	if got := <-wrongKey.result; got.err == nil {
		t.Fatal("wrong get response key delivered")
	}
	for _, mutate := range []func([]byte){
		func(b []byte) { le.PutUint32(b[36:], 513) },
		func(b []byte) { le.PutUint32(b[40:], 2049) },
		func(b []byte) { le.PutUint32(b[32:], 99) },
	} {
		data := append([]byte(nil), p.Data...)
		mutate(data)
		if _, err := valueResponse(vmbus.Packet{Data: data}, 32); err == nil {
			t.Fatal("malformed get response accepted")
		}
	}
	if _, err := d.Get(context.Background(), 4, "key"); err == nil {
		t.Fatal("invalid pool accepted")
	}
	if _, err := d.Get(context.Background(), 0, ""); err == nil {
		t.Fatal("empty key accepted")
	}
	if _, err := d.Get(context.Background(), 0, "x\x00y"); err == nil {
		t.Fatal("NUL accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.Get(ctx, 0, "key"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled get: %v", err)
	}
}

func TestLookupEnumerationAndLimit(t *testing.T) {
	entries := []Entry{{Key: "first", String: "one"}, {Key: "second", String: "two"}}
	enumerate := func(_ context.Context, pool uint8, index uint32) (Entry, error) {
		if pool != 2 {
			t.Fatalf("wrong pool %d", pool)
		}
		if int(index) >= len(entries) {
			return Entry{}, &StatusError{Status: 0x80070103}
		}
		return entries[index], nil
	}
	if got, err := lookup(context.Background(), 2, "second", 2, enumerate); err != nil || got.String != "two" {
		t.Fatalf("lookup: %+v, %v", got, err)
	}
	if _, err := lookup(context.Background(), 2, "missing", 3, enumerate); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("missing key: %v", err)
	}
	if _, err := lookup(context.Background(), 2, "missing", 2, enumerate); !errors.Is(err, ErrLookupLimit) {
		t.Fatalf("limit must not imply absence: %v", err)
	}
	other := errors.New("transport failure")
	if _, err := lookup(context.Background(), 2, "missing", 2, func(context.Context, uint8, uint32) (Entry, error) { return Entry{}, other }); !errors.Is(err, other) {
		t.Fatalf("transport error: %v", err)
	}
	d := NewDevice()
	for _, test := range []struct {
		pool  uint8
		key   string
		limit uint32
	}{{4, "key", 1}, {0, "", 1}, {0, "x\x00y", 1}, {0, "key", 0}, {0, "key", 4097}} {
		if _, err := d.Lookup(context.Background(), test.pool, test.key, test.limit); err == nil {
			t.Fatalf("accepted invalid lookup: %+v", test)
		}
	}
}

// completed returns a request result without blocking: the session completes
// requests synchronously within Step.
func completed(t *testing.T, r *request) error {
	t.Helper()
	select {
	case res := <-r.result:
		return res.err
	default:
		t.Fatal("request not completed")
		return nil
	}
}

func deleteRequest(t *testing.T, ctx context.Context) *request {
	t.Helper()
	key, err := encodeString("key", 512)
	if err != nil {
		t.Fatal(err)
	}
	return &request{ctx: ctx, op: 2, key: key, result: make(chan result, 1)}
}

// A sent request whose caller gave up must not wedge later requests until the
// channel reopens. Its late reply is validated by transaction ID and retired.
func TestAbandonedRequestDoesNotWedgeLaterRequests(t *testing.T) {
	d := NewDevice()
	m := &mockTransport{info: vmbus.ChannelInfo{Open: true, Generation: 1}}
	s := &session{device: d, bus: m, channel: 1, generation: 1, sent: true, ready: true, framework: 3, version: 4}
	ctx, cancel := context.WithCancel(context.Background())
	first := deleteRequest(t, ctx)
	d.queue <- first
	if _, err := s.Step(); err != nil || len(m.sent) != 1 {
		t.Fatal("first request not sent", err)
	}
	if _, err := s.Step(); err != nil || len(m.sent) != 1 {
		t.Fatal("request abandoned while its caller waits", err)
	}
	cancel()
	second := deleteRequest(t, context.Background())
	d.queue <- second
	if _, err := s.Step(); err != nil {
		t.Fatal(err)
	}
	if err := completed(t, first); !errors.Is(err, context.Canceled) {
		t.Fatalf("abandoned result: %v", err)
	}
	if _, err := s.Step(); err != nil || len(m.sent) != 2 || m.sent[1].TransactionID == m.sent[0].TransactionID {
		t.Fatal("later request wedged behind unanswered request", err)
	}
	late, fresh := m.sent[0], m.sent[1]
	late.Data[25], fresh.Data[25] = 5, 5
	m.replies = []vmbus.Packet{late, fresh}
	if _, err := s.Step(); err != nil {
		t.Fatal(err)
	}
	if snap := d.Snapshot(); snap.Abandoned != 1 || snap.LateReplies != 1 || snap.Replies != 0 {
		t.Fatalf("late reply: %+v", snap)
	}
	if _, err := s.Step(); err != nil {
		t.Fatal(err)
	}
	if err := completed(t, second); err != nil {
		t.Fatal(err)
	}
	if snap := d.Snapshot(); snap.Replies != 1 || snap.Requests != 2 {
		t.Fatalf("fresh reply: %+v", snap)
	}
	// The retired transaction is no longer recognized.
	m.replies = []vmbus.Packet{late}
	if _, err := s.Step(); err == nil {
		t.Fatal("duplicate late reply accepted")
	}
}

// Abandoned transactions are bounded, and a malformed late reply remains a
// protocol failure.
func TestAbandonedRequestsAreBoundedAndValidated(t *testing.T) {
	d := NewDevice()
	m := &mockTransport{info: vmbus.ChannelInfo{Open: true, Generation: 1}}
	s := &session{device: d, bus: m, channel: 1, generation: 1, sent: true, ready: true, framework: 3, version: 4}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for i := 0; i < abandonedLimit; i++ {
		s.pending, s.pendingID, s.requestSent = deleteRequest(t, ctx), uint64(100+i), true
		if _, err := s.Step(); err != nil || s.pending != nil {
			t.Fatal("request not abandoned", err)
		}
	}
	next := deleteRequest(t, context.Background())
	d.queue <- next
	if _, err := s.Step(); err != nil || len(m.sent) != 0 || s.pending != nil {
		t.Fatal("request sent beyond the abandoned limit", err)
	}
	r := deleteRequest(t, ctx)
	bad := exchangePacket(r, 100, 3, 4)
	bad.Data[25] = 5
	bad.Data[28] = 1 // Wrong operation for the abandoned delete.
	m.replies = []vmbus.Packet{bad}
	if _, err := s.Step(); err == nil {
		t.Fatal("malformed late reply accepted")
	}
}
