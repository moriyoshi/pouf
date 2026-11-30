// SPDX-License-Identifier: MIT OR Apache-2.0

package shutdown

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

func reply(p vmbus.Packet) vmbus.Packet {
	d := append([]byte(nil), p.Data...)
	d[25] = 5
	if le.Uint16(d[12:]) == 0 {
		le.PutUint16(d[18:], 16)
		le.PutUint16(d[28:], 1)
		le.PutUint16(d[30:], 1)
		le.PutUint16(d[36:], 3)
		le.PutUint16(d[40:], 3)
	}
	for len(d)%8 != 0 {
		d = append(d, 0)
	}
	p.Data = d
	return p
}

func TestNegotiationRequestBackpressureAndReopen(t *testing.T) {
	d := NewDevice()
	if !errors.Is(d.RequestPowerOff(), ErrNotReady) {
		t.Fatal("shutdown accepted before negotiation")
	}
	m := &mockTransport{info: vmbus.ChannelInfo{Open: true, Generation: 1}, full: true}
	s := &session{device: d, bus: m, channel: 2, generation: 1}
	if _, err := s.Step(); err != nil || s.pendingID != 0 || len(m.sent) != 0 {
		t.Fatalf("full ring committed negotiation: %v", err)
	}
	staged := s.staged
	if _, err := s.Step(); err != nil || s.staged != staged {
		t.Fatalf("backpressure consumed another ID: %v", err)
	}
	m.full = false
	if _, err := s.Step(); err != nil || len(m.sent) != 1 {
		t.Fatalf("negotiation send: %v", err)
	}
	m.replies = []vmbus.Packet{reply(m.sent[0])}
	if _, err := s.Step(); err != nil || !d.Snapshot().Active {
		t.Fatalf("negotiation reply: %v", err)
	}
	if err := d.RequestPowerOff(); err != nil || !errors.Is(d.RequestPowerOff(), ErrBusy) {
		t.Fatalf("request handling: %v", err)
	}
	m.full = true
	if _, err := s.Step(); err != nil || d.Snapshot().Requests != 0 {
		t.Fatalf("full ring committed shutdown: %v", err)
	}
	m.full = false
	if _, err := s.Step(); err != nil || len(m.sent) != 2 {
		t.Fatalf("shutdown send: %v", err)
	}
	p := m.sent[1]
	if len(p.Data) != 2088 || le.Uint16(p.Data[12:]) != 3 || le.Uint32(p.Data[28:]) != 0x80000000 || le.Uint32(p.Data[36:]) != 0 {
		t.Fatalf("incorrect graceful shutdown packet: %x", p.Data[:48])
	}
	m.replies = []vmbus.Packet{reply(p)}
	if _, err := s.Step(); err != nil || d.Snapshot().Acknowledgements != 1 || d.Snapshot().Pending {
		t.Fatalf("shutdown acknowledgement: %v %+v", err, d.Snapshot())
	}
	oldID := p.TransactionID
	if err := s.Reset(); err != nil || d.Snapshot().Active {
		t.Fatal("reset did not close the service")
	}
	s = &session{device: d, bus: m, channel: 2, generation: 1}
	if _, err := s.Step(); err != nil || m.sent[2].TransactionID <= oldID {
		t.Fatalf("reopen reused a transaction ID: %v", err)
	}
}

func TestRejectsBadResponseAndTimeout(t *testing.T) {
	p := reply(powerOff(4, 3, 3))
	for _, mutate := range []func(*vmbus.Packet){
		func(p *vmbus.Packet) { p.TransactionID++ },
		func(p *vmbus.Packet) { p.Data[25] = 3 },
		func(p *vmbus.Packet) { p.Data[20] = 1 },
		func(p *vmbus.Packet) { le.PutUint16(p.Data[12:], 4) },
	} {
		bad := p
		bad.Data = append([]byte(nil), p.Data...)
		mutate(&bad)
		if _, _, err := response(bad, 4, 3, 3, 3); err == nil {
			t.Fatal("malformed or rejected response accepted")
		}
	}
	d := NewDevice()
	m := &mockTransport{info: vmbus.ChannelInfo{Open: true, Generation: 1}}
	s := &session{device: d, bus: m, channel: 2, generation: 1}
	if _, err := s.Step(); err != nil {
		t.Fatal(err)
	}
	s.deadline = time.Now().Add(-time.Second)
	if _, err := s.Step(); err != nil || d.Snapshot().Timeouts != 1 {
		t.Fatalf("missing response: %v %+v", err, d.Snapshot())
	}
}

func negotiated(t *testing.T, now *time.Time) (*Device, *mockTransport, *session) {
	t.Helper()
	d := NewDevice()
	m := &mockTransport{info: vmbus.ChannelInfo{Open: true, Generation: 1}}
	s := &session{device: d, bus: m, channel: 2, generation: 1, clock: func() time.Time { return *now }}
	if _, err := s.Step(); err != nil || len(m.sent) != 1 {
		t.Fatalf("negotiate: %v", err)
	}
	m.replies = []vmbus.Packet{reply(m.sent[0])}
	if _, err := s.Step(); err != nil || !d.Snapshot().Active {
		t.Fatalf("negotiation reply: %v", err)
	}
	return d, m, s
}

// A reply already queued when the host steps after the deadline must be
// drained and accepted, not reported as a timeout.
func TestQueuedReplyIsDrainedBeforeDeadline(t *testing.T) {
	now := time.Unix(1700000000, 0)
	d := NewDevice()
	m := &mockTransport{info: vmbus.ChannelInfo{Open: true, Generation: 1}}
	s := &session{device: d, bus: m, channel: 2, generation: 1, clock: func() time.Time { return now }}
	if _, err := s.Step(); err != nil || len(m.sent) != 1 {
		t.Fatalf("negotiate: %v", err)
	}
	m.replies = []vmbus.Packet{reply(m.sent[0])}
	now = now.Add(timeout)
	if events, err := s.Step(); err != nil || len(events) != 1 || !d.Snapshot().Active || d.Snapshot().Timeouts != 0 {
		t.Fatalf("queued negotiation reply after deadline: %v %v %+v", events, err, d.Snapshot())
	}
	if err := d.RequestPowerOff(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Step(); err != nil || len(m.sent) != 2 {
		t.Fatalf("power-off request: %v", err)
	}
	m.replies = []vmbus.Packet{reply(m.sent[1])}
	now = now.Add(2 * timeout)
	if _, err := s.Step(); err != nil {
		t.Fatal(err)
	}
	if snap := d.Snapshot(); snap.Acknowledgements != 1 || snap.Pending || snap.Timeouts != 0 || snap.TimedOut {
		t.Fatalf("queued acknowledgement after deadline: %+v", snap)
	}
}

// A genuine power-off timeout does not fail the session (and therefore the
// VMBus adapter). It is reported through the snapshot, is not counted as an
// acknowledgement even if the reply arrives late, and is not resent.
func TestPowerOffTimeoutIsNonFatalAndNotAcknowledged(t *testing.T) {
	now := time.Unix(1700000000, 0)
	d, m, s := negotiated(t, &now)
	if err := d.RequestPowerOff(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Step(); err != nil || len(m.sent) != 2 {
		t.Fatalf("power-off request: %v", err)
	}
	late := m.sent[1]
	now = now.Add(timeout)
	if _, err := s.Step(); err != nil {
		t.Fatalf("timeout failed the session: %v", err)
	}
	snap := d.Snapshot()
	if snap.Timeouts != 1 || !snap.TimedOut || snap.Pending || snap.Acknowledgements != 0 || len(m.sent) != 2 {
		t.Fatalf("after timeout: %+v sent=%d", snap, len(m.sent))
	}
	m.replies = []vmbus.Packet{reply(late)}
	if _, err := s.Step(); err != nil {
		t.Fatalf("late reply: %v", err)
	}
	if snap := d.Snapshot(); snap.LateReplies != 1 || snap.Acknowledgements != 0 || !snap.TimedOut {
		t.Fatalf("late reply counted as acknowledgement: %+v", snap)
	}
	// The caller may retry; a timely acknowledgement recovers the service.
	if err := d.RequestPowerOff(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Step(); err != nil || len(m.sent) != 3 || m.sent[2].TransactionID <= late.TransactionID {
		t.Fatalf("retry: %v", err)
	}
	m.replies = []vmbus.Packet{reply(m.sent[2])}
	if _, err := s.Step(); err != nil {
		t.Fatal(err)
	}
	if snap := d.Snapshot(); snap.Acknowledgements != 1 || snap.TimedOut || snap.Pending {
		t.Fatalf("fresh acknowledgement: %+v", snap)
	}
	// A duplicate of the retired late reply is unsolicited and stays fatal.
	m.replies = []vmbus.Packet{reply(late)}
	if _, err := s.Step(); err != nil {
		t.Fatal(err) // Nothing outstanding: the packet is not read.
	}
	if err := d.RequestPowerOff(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Step(); err != nil || len(m.sent) != 4 {
		t.Fatalf("third request: %v", err)
	}
	if _, err := s.Step(); err == nil {
		t.Fatal("duplicate late reply accepted")
	}
}

// A negotiation timeout renegotiates with a fresh transaction, malformed late
// replies stay fatal, and unanswered requests are bounded.
func TestNegotiationTimeoutRetriesBoundedAndValidated(t *testing.T) {
	now := time.Unix(1700000000, 0)
	d := NewDevice()
	m := &mockTransport{info: vmbus.ChannelInfo{Open: true, Generation: 1}}
	s := &session{device: d, bus: m, channel: 2, generation: 1, clock: func() time.Time { return now }}
	for i := 0; i < expiredLimit+4; i++ {
		if _, err := s.Step(); err != nil {
			t.Fatal(err)
		}
		now = now.Add(timeout)
	}
	if _, err := s.Step(); err != nil {
		t.Fatal(err)
	}
	if len(m.sent) != expiredLimit || len(s.expired) != expiredLimit || d.Snapshot().Timeouts != expiredLimit || d.Snapshot().Active {
		t.Fatalf("unbounded requests: sent=%d expired=%d %+v", len(m.sent), len(s.expired), d.Snapshot())
	}
	m.replies = []vmbus.Packet{reply(m.sent[0])}
	if _, err := s.Step(); err != nil || d.Snapshot().Active || d.Snapshot().LateReplies != 1 {
		t.Fatalf("late negotiation reply negotiated: %v %+v", err, d.Snapshot())
	}
	bad := reply(m.sent[1])
	bad.Data[20] = 1
	m.replies = []vmbus.Packet{bad}
	if _, err := s.Step(); err == nil {
		t.Fatal("malformed late reply accepted")
	}
}

// A tracked power-off request reports its own timeout from the device's
// deadline, keeps failing after a valid late reply (which is counted), and
// ignores earlier negotiation timeouts; a timely reply is acknowledged.
func TestTrackedPowerOffOutcome(t *testing.T) {
	t.Run("timeout then late reply", func(t *testing.T) {
		now := time.Unix(1700000000, 0)
		d, m, s := negotiated(t, &now)
		req, err := d.TrackPowerOff()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Step(); err != nil || len(m.sent) != 2 {
			t.Fatalf("power-off request: %v", err)
		}
		now = now.Add(RequestTimeout - time.Nanosecond)
		if _, err := s.Step(); err != nil || req.Err(d.Snapshot()) != nil || req.Acknowledged(d.Snapshot()) {
			t.Fatalf("outcome before the deadline: %v %+v", err, d.Snapshot())
		}
		now = now.Add(time.Nanosecond)
		if _, err := s.Step(); err != nil {
			t.Fatal(err)
		}
		snap := d.Snapshot()
		if !errors.Is(req.Err(snap), ErrRequestTimedOut) || req.Acknowledged(snap) {
			t.Fatalf("timeout not reported at the device deadline: %+v", snap)
		}
		m.replies = []vmbus.Packet{reply(m.sent[1])}
		if _, err := s.Step(); err != nil {
			t.Fatal(err)
		}
		snap = d.Snapshot()
		if snap.LateReplies != 1 || !errors.Is(req.Err(snap), ErrRequestTimedOut) || req.Acknowledged(snap) {
			t.Fatalf("late reply changed the outcome or was not counted: %+v", snap)
		}
	})
	t.Run("timely reply after earlier negotiation timeout", func(t *testing.T) {
		now := time.Unix(1700000000, 0)
		d := NewDevice()
		m := &mockTransport{info: vmbus.ChannelInfo{Open: true, Generation: 1}}
		s := &session{device: d, bus: m, channel: 2, generation: 1, clock: func() time.Time { return now }}
		if _, err := s.Step(); err != nil {
			t.Fatal(err)
		}
		now = now.Add(timeout)
		if _, err := s.Step(); err != nil || len(m.sent) != 2 || d.Snapshot().Timeouts != 1 {
			t.Fatalf("negotiation retry: %v %+v", err, d.Snapshot())
		}
		m.replies = []vmbus.Packet{reply(m.sent[1])}
		if _, err := s.Step(); err != nil || !d.Snapshot().Active {
			t.Fatalf("negotiation: %v", err)
		}
		req, err := d.TrackPowerOff()
		if err != nil {
			t.Fatal(err)
		}
		if req.Err(d.Snapshot()) != nil {
			t.Fatal("earlier negotiation timeout attributed to the request")
		}
		if _, err := s.Step(); err != nil || len(m.sent) != 3 {
			t.Fatalf("power-off request: %v", err)
		}
		m.replies = []vmbus.Packet{reply(m.sent[2])}
		now = now.Add(timeout / 2)
		if _, err := s.Step(); err != nil {
			t.Fatal(err)
		}
		if snap := d.Snapshot(); req.Err(snap) != nil || !req.Acknowledged(snap) {
			t.Fatalf("timely reply not acknowledged: %+v", snap)
		}
	})
	t.Run("busy and not ready", func(t *testing.T) {
		if _, err := NewDevice().TrackPowerOff(); !errors.Is(err, ErrNotReady) {
			t.Fatalf("not ready: %v", err)
		}
		now := time.Unix(1700000000, 0)
		d, _, _ := negotiated(t, &now)
		if _, err := d.TrackPowerOff(); err != nil {
			t.Fatal(err)
		}
		if _, err := d.TrackPowerOff(); !errors.Is(err, ErrBusy) {
			t.Fatalf("busy: %v", err)
		}
	})
}
