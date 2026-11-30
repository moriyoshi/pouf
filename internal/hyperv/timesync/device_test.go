// SPDX-License-Identifier: MIT OR Apache-2.0

package timesync

import (
	"errors"
	"testing"
	"time"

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
	return &vmbus.Event{Flag: 2}, nil
}
func (m *mockTransport) Receive(uint32) (vmbus.Packet, *vmbus.Event, error) {
	if len(m.replies) == 0 {
		return vmbus.Packet{}, nil, vmbus.ErrEmpty
	}
	p := m.replies[0]
	m.replies = m.replies[1:]
	return p, &vmbus.Event{Flag: 2}, nil
}

func reply(p vmbus.Packet, framework, version uint16) vmbus.Packet {
	data := append([]byte(nil), p.Data...)
	data[25] = 5
	if le.Uint16(data[12:]) == 0 {
		le.PutUint16(data[18:], 16)
		le.PutUint16(data[28:], 1)
		le.PutUint16(data[30:], 1)
		le.PutUint16(data[36:], framework)
		le.PutUint16(data[40:], version)
	}
	for len(data)%8 != 0 {
		data = append(data, 0)
	}
	p.Data = data
	return p
}

func TestNegotiationSamplesBackpressureAndReopen(t *testing.T) {
	now := time.Unix(1700000000, 123456700)
	reference := uint64(1234567)
	d, err := NewDevice(func() (time.Time, uint64, error) { return now, reference, nil })
	if err != nil {
		t.Fatal(err)
	}
	m := &mockTransport{info: vmbus.ChannelInfo{Open: true, Generation: 7}, full: true}
	s := &session{device: d, bus: m, channel: 2, generation: 7}
	if _, err := s.Step(); err != nil || len(m.sent) != 0 || s.pendingID != 0 {
		t.Fatalf("full negotiation committed: %v", err)
	}
	staged := s.stagedID
	if _, err := s.Step(); err != nil || s.stagedID != staged || d.nextID != staged+1 {
		t.Fatalf("backpressure consumed another transaction: %v", err)
	}
	m.full = false
	if _, err := s.Step(); err != nil || len(m.sent) != 1 {
		t.Fatalf("negotiation: %v", err)
	}
	m.replies = []vmbus.Packet{reply(m.sent[0], 3, 4)}
	if _, err := s.Step(); err != nil || !d.Snapshot().Active {
		t.Fatalf("negotiation response: %v %+v", err, d.Snapshot())
	}
	if _, err := s.Step(); err != nil || len(m.sent) != 2 {
		t.Fatalf("initial sample: %v", err)
	}
	p := m.sent[1]
	if le.Uint16(p.Data[12:]) != 4 || le.Uint16(p.Data[14:]) != 4 || le.Uint16(p.Data[18:]) != 24 || le.Uint64(p.Data[28:]) != 133444736001234567 || le.Uint64(p.Data[36:]) != reference || p.Data[44] != 1 {
		t.Fatalf("incorrect initial sample: %x", p.Data)
	}
	m.replies = []vmbus.Packet{reply(p, 0, 0)}
	if _, err := s.Step(); err != nil || d.Snapshot().Replies != 1 {
		t.Fatalf("sample reply: %v %+v", err, d.Snapshot())
	}
	now = now.Add(interval - time.Nanosecond)
	if _, err := s.Step(); err != nil || len(m.sent) != 2 {
		t.Fatalf("sample sent too early: %v", err)
	}
	now = now.Add(time.Nanosecond)
	if _, err := s.Step(); err != nil || len(m.sent) != 3 || m.sent[2].Data[44] != 2 {
		t.Fatalf("periodic sample: %v", err)
	}
	oldID := m.sent[2].TransactionID
	if err := s.Reset(); err != nil || d.Snapshot().Active {
		t.Fatal("reset did not close service")
	}
	if _, err := s.Step(); !errors.Is(err, vmbus.ErrClosed) {
		t.Fatalf("closed session accepted: %v", err)
	}
	s = &session{device: d, bus: m, channel: 2, generation: 7}
	if _, err := s.Step(); err != nil || m.sent[3].TransactionID <= oldID {
		t.Fatalf("reopen reused transaction: %v", err)
	}
}

func TestV3WireAndMalformedResponses(t *testing.T) {
	request, err := sample(5, 1, 3, time.Unix(0, 0), 999, true)
	if err != nil || len(request.Data) != 56 || le.Uint64(request.Data[28:]) != 116444736000000000 || request.Data[52] != 1 {
		t.Fatalf("version 3 sample %x: %v", request.Data, err)
	}
	p := reply(request, 0, 0)
	if _, _, err := response(p, 5, 4, 1, 3); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*vmbus.Packet){
		func(p *vmbus.Packet) { p.TransactionID++ },
		func(p *vmbus.Packet) { p.Data[25] = 3 },
		func(p *vmbus.Packet) { p.Data[20] = 1 },
		func(p *vmbus.Packet) { le.PutUint16(p.Data[18:], 24) },
	} {
		bad := reply(request, 0, 0)
		mutate(&bad)
		if _, _, err := response(bad, 5, 4, 1, 3); err == nil {
			t.Fatal("malformed response accepted")
		}
	}
	if _, err := filetime(time.Unix(-epochOffset-1, 0)); err == nil {
		t.Fatal("pre-epoch timestamp accepted")
	}
}

func TestTimeoutAndClockFailure(t *testing.T) {
	now := time.Unix(1700000000, 0)
	d, _ := NewDevice(func() (time.Time, uint64, error) { return now, 0, nil })
	m := &mockTransport{info: vmbus.ChannelInfo{Open: true, Generation: 1}}
	s := &session{device: d, bus: m, channel: 2, generation: 1}
	if _, err := s.Step(); err != nil {
		t.Fatal(err)
	}
	now = now.Add(timeout)
	if _, err := s.Step(); err != nil || d.Snapshot().Timeouts != 1 {
		t.Fatalf("missing response: %v %+v", err, d.Snapshot())
	}
	now = now.Add(-2 * timeout)
	if _, err := s.Step(); err == nil {
		t.Fatal("backward clock accepted")
	}
}

func TestReferenceClockMustNotMoveBackwards(t *testing.T) {
	now := time.Unix(1700000000, 0)
	reference := uint64(10)
	d, _ := NewDevice(func() (time.Time, uint64, error) { return now, reference, nil })
	m := &mockTransport{info: vmbus.ChannelInfo{Open: true, Generation: 1}}
	s := &session{device: d, bus: m, channel: 2, generation: 1}
	if _, err := s.Step(); err != nil {
		t.Fatal(err)
	}
	reference--
	if _, err := s.Step(); err == nil {
		t.Fatal("backward reference counter accepted")
	}
}

// A reply already queued when the host steps after the deadline (VM pause,
// sparse ticks, a busy adapter) must be drained and accepted, not reported as
// a timeout.
func TestQueuedReplyIsDrainedBeforeDeadline(t *testing.T) {
	now := time.Unix(1700000000, 0)
	d, _ := NewDevice(func() (time.Time, uint64, error) { return now, 0, nil })
	m := &mockTransport{info: vmbus.ChannelInfo{Open: true, Generation: 1}}
	s := &session{device: d, bus: m, channel: 2, generation: 1}
	if _, err := s.Step(); err != nil || len(m.sent) != 1 {
		t.Fatalf("negotiate: %v", err)
	}
	m.replies = []vmbus.Packet{reply(m.sent[0], 3, 4)}
	now = now.Add(timeout)
	if events, err := s.Step(); err != nil || len(events) != 1 || len(m.replies) != 0 {
		t.Fatalf("queued negotiation reply after deadline: %v %v", events, err)
	}
	if snap := d.Snapshot(); !snap.Active || snap.Negotiations != 1 || snap.Timeouts != 0 || snap.TimedOut {
		t.Fatalf("snapshot: %+v", snap)
	}
	if _, err := s.Step(); err != nil || len(m.sent) != 2 {
		t.Fatalf("initial sample: %v", err)
	}
	m.replies = []vmbus.Packet{reply(m.sent[1], 0, 0)}
	now = now.Add(2 * timeout)
	if _, err := s.Step(); err != nil || d.Snapshot().Replies != 1 || d.Snapshot().Timeouts != 0 {
		t.Fatalf("queued sample reply after deadline: %v %+v", err, d.Snapshot())
	}
}

// A genuine timeout marks the optional service unhealthy without returning an
// error (which would fail the whole VMBus adapter). The late reply is
// validated and retired; only a fresh reply clears the unhealthy state.
func TestTimeoutIsNonFatalAndLateReplyRetires(t *testing.T) {
	now := time.Unix(1700000000, 0)
	d, _ := NewDevice(func() (time.Time, uint64, error) { return now, 0, nil })
	m := &mockTransport{info: vmbus.ChannelInfo{Open: true, Generation: 1}}
	s := &session{device: d, bus: m, channel: 2, generation: 1}
	if _, err := s.Step(); err != nil {
		t.Fatal(err)
	}
	m.replies = []vmbus.Packet{reply(m.sent[0], 3, 4)}
	if _, err := s.Step(); err != nil || !d.Snapshot().Active {
		t.Fatalf("negotiation: %v", err)
	}
	if _, err := s.Step(); err != nil || len(m.sent) != 2 {
		t.Fatalf("sample: %v", err)
	}
	late := m.sent[1]
	now = now.Add(timeout)
	if _, err := s.Step(); err != nil {
		t.Fatalf("timeout failed the session: %v", err)
	}
	snap := d.Snapshot()
	if snap.Timeouts != 1 || !snap.TimedOut || !snap.Active || snap.Replies != 0 || len(m.sent) != 3 || m.sent[2].TransactionID <= late.TransactionID {
		t.Fatalf("after timeout: %+v sent=%d", snap, len(m.sent))
	}
	fresh := m.sent[2]
	m.replies = []vmbus.Packet{reply(late, 0, 0)}
	if _, err := s.Step(); err != nil {
		t.Fatalf("late reply: %v", err)
	}
	if snap := d.Snapshot(); snap.LateReplies != 1 || snap.Replies != 0 || !snap.TimedOut {
		t.Fatalf("late reply counted as fresh: %+v", snap)
	}
	m.replies = []vmbus.Packet{reply(fresh, 0, 0)}
	if _, err := s.Step(); err != nil {
		t.Fatalf("fresh reply: %v", err)
	}
	if snap := d.Snapshot(); snap.Replies != 1 || snap.TimedOut {
		t.Fatalf("fresh reply did not recover: %+v", snap)
	}
	// A repeated late reply is no longer recognized and stays a protocol error.
	m.replies = []vmbus.Packet{reply(late, 0, 0)}
	now = now.Add(interval)
	if _, err := s.Step(); err != nil || len(m.sent) != 4 {
		t.Fatalf("periodic sample: %v", err)
	}
	if _, err := s.Step(); err == nil {
		t.Fatal("duplicate late reply accepted")
	}
}

// Malformed late replies remain protocol failures, and unanswered requests are
// bounded so a silent guest cannot accumulate transactions.
func TestExpiredRequestsAreBoundedAndValidated(t *testing.T) {
	now := time.Unix(1700000000, 0)
	d, _ := NewDevice(func() (time.Time, uint64, error) { return now, 0, nil })
	m := &mockTransport{info: vmbus.ChannelInfo{Open: true, Generation: 1}}
	s := &session{device: d, bus: m, channel: 2, generation: 1}
	for i := 0; i < expiredLimit+4; i++ {
		if _, err := s.Step(); err != nil {
			t.Fatal(err)
		}
		now = now.Add(timeout)
	}
	if _, err := s.Step(); err != nil {
		t.Fatal(err)
	}
	if len(m.sent) != expiredLimit || len(s.expired) != expiredLimit || d.Snapshot().Timeouts != expiredLimit {
		t.Fatalf("unbounded requests: sent=%d expired=%d %+v", len(m.sent), len(s.expired), d.Snapshot())
	}
	bad := reply(m.sent[0], 3, 4)
	bad.Data[20] = 1
	m.replies = []vmbus.Packet{bad}
	if _, err := s.Step(); err == nil {
		t.Fatal("malformed late reply accepted")
	}
}
