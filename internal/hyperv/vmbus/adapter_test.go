// SPDX-License-Identifier: MIT OR Apache-2.0

package vmbus

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

type routeKey struct {
	vp   uint32
	sint uint8
}
type testSink struct {
	busy                           map[routeKey]bool
	stage                          bool
	staged                         []Message
	messages                       []Message
	events                         []Event
	resets                         []uint64
	messageErr, eventErr, resetErr error
	mutateBusy                     bool
}

func (s *testSink) TryMessage(m Message) (bool, error) {
	if s.messageErr != nil {
		return false, s.messageErr
	}
	key := routeKey{m.VP, m.SINT}
	if s.busy[key] {
		if s.mutateBusy {
			m.Payload[0] = 0xff
		}
		return false, nil
	}
	// Tests keep accepted records as if the backend owns its own message copy.
	s.messages = append(s.messages, cloneMessage(m))
	if s.stage {
		s.staged = append(s.staged, cloneMessage(m))
	}
	return true, nil
}
func (s *testSink) Signal(e Event) error {
	if s.eventErr != nil {
		return s.eventErr
	}
	s.events = append(s.events, e)
	return nil
}
func (s *testSink) Reset(g uint64) error {
	s.resets = append(s.resets, g)
	s.staged = nil
	if s.resetErr != nil {
		return s.resetErr
	}
	return nil
}
func adapterFixture(t testing.TB, capacity int) (*Adapter, *ram, *testSink) {
	t.Helper()
	instance, _ := ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	m := &ram{data: make([]byte, 64*1024)}
	sink := &testSink{busy: map[routeKey]bool{}}
	a, err := NewAdapter(AdapterConfig{Memory: m, VPCount: 2, HeartbeatInstance: instance, Sink: sink, QueueCapacity: capacity})
	if err != nil {
		t.Fatal(err)
	}
	return a, m, sink
}
func adapterPost(t testing.TB, a *Adapter, p []byte) {
	t.Helper()
	if status, err := a.PostMessage(a.Snapshot().Generation, call(1, p)); status != Success || err != nil {
		t.Fatalf("post %d: %d %v", binary.LittleEndian.Uint32(p), status, err)
	}
}
func adapterOpen(t testing.TB, a *Adapter) {
	t.Helper()
	adapterPost(t, a, contact(3<<16, 0))
	adapterPost(t, a, control(3))
	adapterPost(t, a, gpadl(1, 100, []uint64{4, 8, 6, 10}, 4))
	adapterPost(t, a, open(1, 100, 1, 2))
}

// Read a host packet using an independent guest-side ring reader. It avoids
// using the production ring reader/writer as the heartbeat protocol oracle.
func guestRead(t testing.TB, m *ram) Packet {
	t.Helper()
	write, _ := m.Load32(6 * 4096)
	read, _ := m.Load32(6*4096 + 4)
	if read == write {
		t.Fatal("no host packet")
	}
	data := make([]byte, 4096)
	if err := m.Read(10*4096, data); err != nil {
		t.Fatal(err)
	}
	var descriptor [16]byte
	for i := range descriptor {
		descriptor[i] = data[(int(read)+i)%4096]
	}
	length := int(binary.LittleEndian.Uint16(descriptor[4:])) * 8
	offset := int(binary.LittleEndian.Uint16(descriptor[2:])) * 8
	if length < 16 || length > 4096 || offset != 16 {
		t.Fatal("bad host packet descriptor")
	}
	payload := make([]byte, length-16)
	for i := range payload {
		payload[i] = data[(int(read)+16+i)%4096]
	}
	m.Store32(6*4096+4, (read+uint32(length)+8)%4096)
	return Packet{Type: binary.LittleEndian.Uint16(descriptor[:]), Flags: binary.LittleEndian.Uint16(descriptor[6:]), TransactionID: binary.LittleEndian.Uint64(descriptor[8:]), Data: payload}
}
func guestWrite(t testing.TB, m *ram, p Packet) {
	t.Helper()
	write, _ := m.Load32(4 * 4096)
	read, _ := m.Load32(4*4096 + 4)
	length := (16 + len(p.Data) + 7) &^ 7
	free := (read + 4096 - write) % 4096
	if read == write {
		free = 4096
	}
	if free <= uint32(length+8) {
		t.Fatal("test guest ring is full")
	}
	raw := make([]byte, length+8)
	binary.LittleEndian.PutUint16(raw, p.Type)
	binary.LittleEndian.PutUint16(raw[2:], 2)
	binary.LittleEndian.PutUint16(raw[4:], uint16(length/8))
	binary.LittleEndian.PutUint16(raw[6:], p.Flags)
	binary.LittleEndian.PutUint64(raw[8:], p.TransactionID)
	copy(raw[16:], p.Data)
	binary.LittleEndian.PutUint64(raw[length:], uint64(write)<<32)
	for i, v := range raw {
		if err := m.Write(8*4096+uint64((int(write)+i)%4096), []byte{v}); err != nil {
			t.Fatal(err)
		}
	}
	m.Store32(4*4096, (write+uint32(len(raw)))%4096)
}

// Linux 6.1 hv_utils reuses the IC frame, switches flags to TRANSACTION|RESPONSE,
// selects the single supported version, and increments the heartbeat sequence.
func guestReply(p Packet) Packet {
	p.Data = append([]byte(nil), p.Data...)
	p.Data[25] = 5
	if binary.LittleEndian.Uint16(p.Data[12:]) == 1 {
		binary.LittleEndian.PutUint64(p.Data[28:], binary.LittleEndian.Uint64(p.Data[28:])+1)
	}
	return p
}
func tick(t testing.TB, a *Adapter, now time.Time) {
	t.Helper()
	if err := a.Tick(a.Snapshot().Generation, now); err != nil {
		t.Fatal(err)
	}
}
func TestHeartbeatHostInitiatedNegotiationAndProbes(t *testing.T) {
	a, m, sink := adapterFixture(t, 128)
	adapterOpen(t, a)
	now := time.Unix(1700000000, 0)
	tick(t, a, now)
	packet := guestRead(t, m)
	golden, _ := hex.DecodeString("000000002400000003000000000003000000100000000000010300000100010000000000030000000300000000000000")
	if packet.Type != 6 || packet.TransactionID != 1 || !bytes.Equal(packet.Data, golden) {
		t.Fatalf("IC negotiation differs from expected Linux wire layout: %x", packet.Data)
	}
	if snap := a.Snapshot(); snap.Heartbeat.Alive || snap.Heartbeat.Negotiated || snap.Heartbeat.State != "negotiating" {
		t.Fatal(snap)
	}
	guestWrite(t, m, guestReply(packet))
	if status, err := a.SignalEvent(1, 0x1001); status != Success || err != nil {
		t.Fatal(status, err)
	}
	tick(t, a, now.Add(time.Millisecond))
	packet = guestRead(t, m)
	if binary.LittleEndian.Uint16(packet.Data[12:]) != 1 || binary.LittleEndian.Uint64(packet.Data[28:]) != 0 || packet.TransactionID != 2 {
		t.Fatalf("bad first heartbeat: %+v", packet)
	}
	if snap := a.Snapshot(); !snap.Heartbeat.Negotiated || snap.Heartbeat.Alive {
		t.Fatal("negotiation was mistaken for liveness", snap)
	}
	guestWrite(t, m, guestReply(packet))
	// A missed/coalesced signal is okay: periodic ticks drain the guest ring too.
	tick(t, a, now.Add(2*time.Millisecond))
	snap := a.Snapshot()
	if !snap.Heartbeat.Alive || snap.Heartbeat.Replies != 1 || snap.Heartbeat.LastSequence != 1 || snap.Heartbeat.LastReply != now.Add(2*time.Millisecond) {
		t.Fatalf("no guest heartbeat proof: %+v", snap)
	}
	tick(t, a, now.Add(time.Second))
	w, _ := m.Load32(6 * 4096)
	r, _ := m.Load32(6*4096 + 4)
	if w != r {
		t.Fatal("probe sent before interval")
	}
	tick(t, a, now.Add(3*time.Second))
	packet = guestRead(t, m)
	if binary.LittleEndian.Uint64(packet.Data[28:]) != 1 || packet.TransactionID != 3 {
		t.Fatal("sequence/request did not advance")
	}
	guestWrite(t, m, guestReply(packet))
	tick(t, a, now.Add(3*time.Second+time.Millisecond))
	if a.Snapshot().Heartbeat.Replies != 2 || len(sink.events) < 3 {
		t.Fatal("periodic heartbeat not acknowledged/notified")
	}
}
func TestDeliveryBackpressureDoesNotMutateBusOrDropFIFO(t *testing.T) {
	a, _, sink := adapterFixture(t, 2)
	sink.busy[routeKey{0, 2}] = true
	sink.mutateBusy = true
	adapterPost(t, a, contact(3<<16, 0))
	if status, err := a.PostMessage(1, call(1, control(3))); status != InsufficientBuffers || err != nil {
		t.Fatal(status, err)
	}
	info, _ := a.bus.Channel(1)
	if info.Offered {
		t.Fatal("backpressured offer request mutated the bus")
	}
	if err := a.Drain(1); err != nil {
		t.Fatal(err)
	}
	if a.Snapshot().PendingMessages != 1 {
		t.Fatal("busy slot lost reply")
	}
	sink.busy[routeKey{0, 2}] = false
	if err := a.Drain(1); err != nil {
		t.Fatal(err)
	}
	if len(sink.messages) != 1 || sink.messages[0].Payload[0] != 15 {
		t.Fatal("busy sink corrupted retry buffer")
	}
	adapterPost(t, a, control(3))
	if a.Snapshot().PendingMessages != 2 {
		t.Fatal("offer batch did not fit reserved capacity")
	}
	if err := a.Drain(1); err != nil {
		t.Fatal(err)
	}
	if len(sink.messages) != 3 || binary.LittleEndian.Uint32(sink.messages[1].Payload) != 1 || binary.LittleEndian.Uint32(sink.messages[2].Payload) != 4 {
		t.Fatal("offer ordering lost")
	}
}

func TestCloseAndReleaseProgressWithFullControlQueue(t *testing.T) {
	a, _, sink := adapterFixture(t, 2)
	adapterPost(t, a, contact(3<<16, 0))
	if err := a.Drain(1); err != nil {
		t.Fatal(err)
	}
	adapterPost(t, a, control(RequestOffers))
	if err := a.Drain(1); err != nil {
		t.Fatal(err)
	}
	sink.busy[routeKey{0, 2}] = true
	adapterPost(t, a, gpadl(1, 100, []uint64{4, 8, 6, 10}, 4))
	adapterPost(t, a, open(1, 100, 1, 2))
	if snapshot := a.Snapshot(); snapshot.PendingMessages != 2 || snapshot.Bus.OpenChannels != 1 {
		t.Fatalf("control queue was not full with an open channel: %+v", snapshot)
	}
	if status, err := a.PostMessage(1, call(1, gpadl(1, 101, []uint64{12, 13, 14, 15}, 4))); status != InsufficientBuffers || err != nil {
		t.Fatalf("reply-producing request did not respect a full queue: %v %v", status, err)
	}
	if status, err := a.PostMessage(1, call(1, control(CloseChannel))); status != InvalidParameter || err != nil {
		t.Fatalf("malformed close was not rejected: %v %v", status, err)
	}
	adapterPost(t, a, control(CloseChannel, 1))
	if snapshot := a.Snapshot(); snapshot.PendingMessages != 2 || snapshot.Bus.OpenChannels != 0 || snapshot.Bus.GPADLs != 1 {
		t.Fatalf("close did not preserve queued replies and mapping: %+v", snapshot)
	}
	sink.busy[routeKey{0, 2}] = false
	if err := a.Drain(1); err != nil {
		t.Fatal(err)
	}
	sink.busy[routeKey{0, 2}] = true
	adapterPost(t, a, control(GPADLTeardown, 1, 100))
	adapterPost(t, a, open(1, 100, 1, 2)) // No mapping: queue an open failure.
	// Release has no reply and can complete even with both slots occupied.
	adapterPost(t, a, control(RelIDReleased, 1))
	info, err := a.bus.Channel(1)
	if err != nil || !info.Released || a.Snapshot().PendingMessages != 2 || a.Snapshot().Bus.GPADLs != 0 {
		t.Fatalf("release did not complete with the teardown reply pending: %+v, %v", info, err)
	}
	sink.busy[routeKey{0, 2}] = false
	if err := a.Drain(1); err != nil || a.Snapshot().PendingMessages != 0 {
		t.Fatalf("queued replies did not drain: %v", err)
	}
}

func TestRepeatedOffersFitRemainingControlSlot(t *testing.T) {
	a, _, sink := adapterFixture(t, 2)
	adapterPost(t, a, contact(3<<16, 0))
	if err := a.Drain(1); err != nil {
		t.Fatal(err)
	}
	adapterPost(t, a, control(RequestOffers))
	if err := a.Drain(1); err != nil {
		t.Fatal(err)
	}
	sink.busy[routeKey{0, 2}] = true
	adapterPost(t, a, open(1, 999, 1, 2)) // The absent GPADL yields one failure reply.
	adapterPost(t, a, control(RequestOffers))
	if snapshot := a.Snapshot(); snapshot.PendingMessages != 2 || snapshot.Bus.OpenChannels != 0 {
		t.Fatalf("repeated offers did not fit the remaining slot: %+v", snapshot)
	}
	sink.busy[routeKey{0, 2}] = false
	before := len(sink.messages)
	if err := a.Drain(1); err != nil {
		t.Fatal(err)
	}
	if len(sink.messages) != before+2 || le.Uint32(sink.messages[before].Payload) != OpenResult ||
		le.Uint32(sink.messages[before+1].Payload) != AllOffersDelivered {
		t.Fatalf("unexpected queued reply order: %+v", sink.messages[before:])
	}
}
func TestBusyRoutesDoNotBlockOtherVPs(t *testing.T) {
	a, _, sink := adapterFixture(t, 128)
	// Failed modern negotiations can target different VPs before final contact.
	sink.busy[routeKey{0, 2}] = true
	for _, vp := range []uint32{0, 0, 1} {
		status, err := a.PostMessage(1, call(4, contact(5<<16, vp)))
		if status != Success || err != nil {
			t.Fatal(status, err)
		}
	}
	if err := a.Drain(1); err != nil {
		t.Fatal(err)
	}
	if a.Snapshot().PendingMessages != 2 || len(sink.messages) != 1 || sink.messages[0].VP != 1 {
		t.Fatal("cross-VP head-of-line blocking")
	}
	sink.busy[routeKey{0, 2}] = false
	if err := a.Drain(1); err != nil {
		t.Fatal(err)
	}
	if len(sink.messages) != 3 {
		t.Fatal("deferred messages lost")
	}
}
func TestResetInvalidatesCallbacksQueuesAndHeartbeatState(t *testing.T) {
	a, m, sink := adapterFixture(t, 128)
	adapterOpen(t, a)
	now := time.Unix(1700000000, 0)
	tick(t, a, now)
	old := guestRead(t, m)
	g, err := a.Reset()
	if err != nil || g != 2 {
		t.Fatal(g, err)
	}
	if err := a.Drain(1); !errors.Is(err, ErrStaleGeneration) {
		t.Fatal(err)
	}
	if err := a.Tick(1, now); !errors.Is(err, ErrStaleGeneration) {
		t.Fatal(err)
	}
	if _, err := a.PostMessage(1, call(1, contact(3<<16, 0))); !errors.Is(err, ErrStaleGeneration) {
		t.Fatal(err)
	}
	if _, err := a.SignalEvent(1, 0x1001); !errors.Is(err, ErrStaleGeneration) {
		t.Fatal(err)
	}
	snap := a.Snapshot()
	if snap.PendingMessages != 0 || snap.PendingEvents != 0 || snap.Bus.GPADLs != 0 || snap.Heartbeat.Alive || snap.Heartbeat.State != "closed" {
		t.Fatal("reset leaked resources/evidence", snap)
	}
	// Reused openid and buffers still create a new open generation and request ID.
	m.data = make([]byte, len(m.data))
	adapterOpen(t, a)
	tick(t, a, now)
	next := guestRead(t, m)
	if old.TransactionID == next.TransactionID || len(sink.resets) != 2 {
		t.Fatal("reset replay boundary missing")
	}
	guestWrite(t, m, guestReply(old))
	if err := a.Tick(2, now.Add(time.Millisecond)); !errors.Is(err, ErrHeartbeatProtocol) {
		t.Fatal("prior-open reply accepted", err)
	}
}
func TestReopenRenegotiatesWithSameOpenID(t *testing.T) {
	a, m, _ := adapterFixture(t, 128)
	adapterOpen(t, a)
	now := time.Unix(1700000000, 0)
	tick(t, a, now)
	old := guestRead(t, m)
	oldGeneration, _ := a.bus.Channel(1)
	adapterPost(t, a, control(7, 1))
	adapterPost(t, a, open(1, 100, 1, 2))
	tick(t, a, now.Add(time.Millisecond))
	next := guestRead(t, m)
	info, _ := a.bus.Channel(1)
	if info.OpenID != oldGeneration.OpenID || info.Generation == oldGeneration.Generation || next.TransactionID == old.TransactionID || a.Snapshot().Heartbeat.Alive {
		t.Fatal("reopen reused heartbeat state")
	}
}
func TestHeartbeatRejectsMalformedAndUnmatchedReplies(t *testing.T) {
	cases := []struct {
		name   string
		change func(*Packet)
	}{
		{"outer-id", func(p *Packet) { p.TransactionID++ }},
		{"inner-id", func(p *Packet) { p.Data[24]++ }},
		{"flags", func(p *Packet) { p.Data[25] = 3 }},
		{"type", func(p *Packet) { p.Type = 11 }},
		{"status", func(p *Packet) { p.Data[20] = 1 }},
		{"pipe-size", func(p *Packet) { p.Data[4]++ }},
		{"body-size", func(p *Packet) { p.Data[18] = 0xff }},
		{"count-zero", func(p *Packet) { p.Data[28] = 0 }},
		{"unsupported-version", func(p *Packet) { p.Data[36] = 1 }},
		{"reserved", func(p *Packet) { p.Data[26] = 1 }},
		{"trailing-data", func(p *Packet) { p.Data[47] = 1 }},
		{"truncated", func(p *Packet) { p.Data = p.Data[:27] }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, m, _ := adapterFixture(t, 128)
			adapterOpen(t, a)
			now := time.Unix(1700000000, 0)
			tick(t, a, now)
			response := guestReply(guestRead(t, m))
			tc.change(&response)
			guestWrite(t, m, response)
			err := a.Tick(1, now.Add(time.Millisecond))
			if !errors.Is(err, ErrHeartbeatProtocol) || a.Snapshot().Heartbeat.Alive || a.Snapshot().Failure == "" {
				t.Fatal("malformed response accepted", err, a.Snapshot())
			}
		})
	}
}
func TestHeartbeatDeadlinesAndRingFullRetry(t *testing.T) {
	a, m, _ := adapterFixture(t, 128)
	adapterOpen(t, a)
	now := time.Unix(1700000000, 0)
	// A nearly full host ring cannot fit the first negotiation request.
	m.Store32(6*4096, 4080)
	tick(t, a, now)
	if s := a.Snapshot(); s.Heartbeat.RequestsSent != 0 || !s.Heartbeat.Deadline.IsZero() {
		t.Fatal("unsent request started deadline", s)
	}
	m.Store32(6*4096+4, 4080)
	tick(t, a, now.Add(time.Second))
	if s := a.Snapshot(); s.Heartbeat.RequestsSent != 1 || s.Heartbeat.Deadline != now.Add(6*time.Second) {
		t.Fatal("ring-full retry did not commit once", s)
	}
	if err := a.Tick(1, now.Add(6*time.Second)); err != nil {
		t.Fatal("heartbeat timeout broke the adapter", err)
	}
	if a.Snapshot().Heartbeat.Alive || a.Snapshot().Heartbeat.Error != ErrHeartbeatTimeout.Error() || a.Snapshot().Failure != "" {
		t.Fatal("timeout reported alive")
	}
	// The heartbeat remains failed without stopping other VMBus services.
	if err := a.Tick(1, now.Add(7*time.Second)); err != nil {
		t.Fatal(err)
	}
}

func TestHeartbeatRecoversOnlyAfterFreshReply(t *testing.T) {
	for _, negotiation := range []bool{true, false} {
		name := "heartbeat"
		if negotiation {
			name = "negotiation"
		}
		t.Run(name, func(t *testing.T) {
			a, m, _ := adapterFixture(t, 128)
			now := time.Unix(1700000000, 0)
			var old Packet
			if negotiation {
				adapterOpen(t, a)
				tick(t, a, now)
				old = guestRead(t, m)
			} else {
				old = negotiateHeartbeat(t, a, m, now)
			}
			tick(t, a, now.Add(6*time.Second))
			s := a.Snapshot().Heartbeat
			if s.Alive || s.Error != ErrHeartbeatTimeout.Error() {
				t.Fatalf("missing timeout: %+v", s)
			}
			sent := s.RequestsSent
			tick(t, a, now.Add(7*time.Second))
			if a.Snapshot().Heartbeat.RequestsSent != sent+1 {
				t.Fatal("did not retry the overdue request")
			}
			fresh := guestRead(t, m)
			guestWrite(t, m, guestReply(old))
			tick(t, a, now.Add(8*time.Second))
			s = a.Snapshot().Heartbeat
			if s.Alive || s.Error != ErrHeartbeatTimeout.Error() || s.RequestsSent != sent+1 {
				t.Fatalf("late reply established liveness or replaced the retry: %+v", s)
			}
			if fresh.TransactionID == old.TransactionID {
				t.Fatal("reused expired transaction")
			}
			guestWrite(t, m, guestReply(fresh))
			tick(t, a, now.Add(8*time.Second+time.Millisecond))
			if negotiation {
				if a.Snapshot().Heartbeat.Alive {
					t.Fatal("negotiation alone established liveness")
				}
				fresh = guestRead(t, m)
				guestWrite(t, m, guestReply(fresh))
				tick(t, a, now.Add(8*time.Second+2*time.Millisecond))
			}
			if s = a.Snapshot().Heartbeat; !s.Alive || s.Replies != 1 {
				t.Fatalf("fresh heartbeat did not restore liveness: %+v", s)
			}
		})
	}
}

func TestHeartbeatRecoversWhenReplyIsLost(t *testing.T) {
	for _, negotiation := range []bool{true, false} {
		t.Run(fmt.Sprintf("negotiation=%t", negotiation), func(t *testing.T) {
			a, m, _ := adapterFixture(t, 128)
			now := time.Unix(1700000000, 0)
			var lost Packet
			if negotiation {
				adapterOpen(t, a)
				tick(t, a, now)
				lost = guestRead(t, m)
			} else {
				lost = negotiateHeartbeat(t, a, m, now)
			}
			tick(t, a, now.Add(6*time.Second))
			tick(t, a, now.Add(7*time.Second))
			retry := guestRead(t, m)
			if retry.TransactionID == lost.TransactionID || a.Snapshot().Heartbeat.Alive {
				t.Fatal("retry reused the request or established liveness")
			}
			guestWrite(t, m, guestReply(retry))
			tick(t, a, now.Add(7*time.Second+time.Millisecond))
			if negotiation {
				if a.Snapshot().Heartbeat.Alive {
					t.Fatal("negotiation alone established liveness")
				}
				guestWrite(t, m, guestReply(guestRead(t, m)))
				tick(t, a, now.Add(7*time.Second+2*time.Millisecond))
			}
			if s := a.Snapshot().Heartbeat; !s.Alive || s.Error != "" || s.Replies != 1 {
				t.Fatalf("fresh response did not restore liveness: %+v", s)
			}
			guestWrite(t, m, guestReply(lost))
			tick(t, a, now.Add(7*time.Second+3*time.Millisecond))
			if s := a.Snapshot().Heartbeat; !s.Alive || s.Replies != 1 {
				t.Fatalf("late response changed liveness: %+v", s)
			}
		})
	}
}

func TestHeartbeatRetryHistoryIsBounded(t *testing.T) {
	a, m, _ := adapterFixture(t, 128)
	now := time.Unix(1700000000, 0)
	adapterOpen(t, a)
	tick(t, a, now)
	var first Packet
	for i := 0; i < heartbeatExpiredLimit; i++ {
		req := guestRead(t, m)
		if i == 0 {
			first = req
		}
		now = now.Add(6 * time.Second)
		tick(t, a, now)
		tick(t, a, now.Add(time.Millisecond))
		now = now.Add(time.Millisecond)
	}
	if s := a.Snapshot().Heartbeat; s.RequestsSent != heartbeatExpiredLimit || s.Alive || s.Error != ErrHeartbeatTimeout.Error() {
		t.Fatalf("retry history did not stop at its bound: %+v", s)
	}
	tick(t, a, now.Add(time.Second))
	if a.Snapshot().Heartbeat.RequestsSent != heartbeatExpiredLimit {
		t.Fatal("retry continued with no room to track late replies")
	}
	guestWrite(t, m, guestReply(first))
	tick(t, a, now.Add(2*time.Second))
	retry := guestRead(t, m)
	if retry.TransactionID == first.TransactionID {
		t.Fatal("reused an expired transaction")
	}
	guestWrite(t, m, guestReply(retry))
	tick(t, a, now.Add(2*time.Second+time.Millisecond))
	guestWrite(t, m, guestReply(guestRead(t, m)))
	tick(t, a, now.Add(2*time.Second+2*time.Millisecond))
	if s := a.Snapshot().Heartbeat; !s.Alive || s.Error != "" {
		t.Fatalf("retiring an overdue reply did not permit recovery: %+v", s)
	}
}

func TestHeartbeatRejectsMalformedOverdueReply(t *testing.T) {
	a, m, _ := adapterFixture(t, 128)
	now := time.Unix(1700000000, 0)
	old := negotiateHeartbeat(t, a, m, now)
	tick(t, a, now.Add(6*time.Second))
	bad := guestReply(old)
	bad.TransactionID++
	guestWrite(t, m, bad)
	if err := a.Tick(1, now.Add(7*time.Second)); !errors.Is(err, ErrHeartbeatProtocol) || a.Snapshot().Heartbeat.Alive {
		t.Fatalf("malformed overdue reply accepted: %v %+v", err, a.Snapshot().Heartbeat)
	}
}

func TestHeartbeatRejectsReplayAfterRecoveryStarts(t *testing.T) {
	a, m, _ := adapterFixture(t, 128)
	now := time.Unix(1700000000, 0)
	old := negotiateHeartbeat(t, a, m, now)
	tick(t, a, now.Add(6*time.Second))
	guestWrite(t, m, guestReply(old))
	tick(t, a, now.Add(7*time.Second))
	fresh := guestRead(t, m)
	if fresh.TransactionID == old.TransactionID {
		t.Fatal("reused old heartbeat transaction")
	}
	guestWrite(t, m, guestReply(old))
	if err := a.Tick(1, now.Add(7*time.Second+time.Millisecond)); !errors.Is(err, ErrHeartbeatProtocol) || a.Snapshot().Heartbeat.Alive {
		t.Fatalf("replayed expired response accepted: %v %+v", err, a.Snapshot().Heartbeat)
	}
}
func TestSinkFailuresAreStickyAndResetFailureKeepsGeneration(t *testing.T) {
	a, _, sink := adapterFixture(t, 128)
	adapterPost(t, a, contact(3<<16, 0))
	sink.messageErr = errors.New("delivery broke")
	if err := a.Drain(1); !errors.Is(err, sink.messageErr) {
		t.Fatal(err)
	}
	sink.messageErr = nil
	if err := a.Drain(1); !errors.Is(err, ErrAdapterFailed) {
		t.Fatal("failed delivery retried", err)
	}
	sink.resetErr = errors.New("reset broke")
	g, err := a.Reset()
	if g != 2 || !errors.Is(err, sink.resetErr) {
		t.Fatal(g, err)
	}
	if _, err := a.PostMessage(1, call(1, control(3))); !errors.Is(err, ErrStaleGeneration) {
		t.Fatal(err)
	}
	if _, err := a.PostMessage(2, call(1, control(3))); !errors.Is(err, ErrAdapterFailed) {
		t.Fatal(err)
	}
	sink.resetErr = nil
	g, err = a.Reset()
	if g != 3 || err != nil {
		t.Fatal(g, err)
	}
	adapterPost(t, a, contact(3<<16, 0))
}
func TestAdapterConcurrentSnapshotsAndStaleCallbacks(t *testing.T) {
	a, _, _ := adapterFixture(t, 128)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				snap := a.Snapshot()
				if snap.Generation != 1 {
					t.Error(snap)
				}
				if err := a.Drain(0); !errors.Is(err, ErrStaleGeneration) {
					t.Error(err)
				}
				if _, err := a.SignalEvent(0, 0x1001); !errors.Is(err, ErrStaleGeneration) {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
}
func FuzzHeartbeatResponse(f *testing.F) {
	raw, _ := hex.DecodeString("000000002400000003000000000003000000100000000000010500000100010000000000030000000300000000000000")
	f.Add(raw, uint64(1))
	f.Add([]byte{}, uint64(0))
	f.Fuzz(func(t *testing.T, data []byte, id uint64) {
		h := heartbeat{pending: &heartbeatRequest{kind: 0, id: 1}}
		before := h.state
		err := h.accept(Packet{Type: 6, TransactionID: id, Data: data}, time.Unix(1700000000, 0))
		if err != nil && h.state != before {
			t.Fatal("rejected response changed evidence")
		}
		if h.state.Alive {
			t.Fatal("negotiation established heartbeat liveness")
		}
	})
}
func TestAdapterRejectsInvalidConfig(t *testing.T) {
	_, m, _ := adapterFixture(t, 128)
	id, _ := ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	base := AdapterConfig{Memory: m, VPCount: 1, HeartbeatInstance: id, Sink: &testSink{}}
	for _, change := range []func(*AdapterConfig){
		func(c *AdapterConfig) { c.Sink = nil }, func(c *AdapterConfig) { c.QueueCapacity = 1 },
		func(c *AdapterConfig) { c.QueueCapacity = 4097 }, func(c *AdapterConfig) { c.HeartbeatTimeout = -time.Second },
		func(c *AdapterConfig) { c.HeartbeatInterval = time.Microsecond }, func(c *AdapterConfig) { c.HeartbeatInstance = GUID{} },
	} {
		c := base
		change(&c)
		if _, err := NewAdapter(c); err == nil {
			t.Fatal(fmt.Sprintf("accepted invalid config: %+v", c))
		}
	}
}

func negotiateHeartbeat(t testing.TB, a *Adapter, m *ram, now time.Time) Packet {
	t.Helper()
	adapterOpen(t, a)
	tick(t, a, now)
	guestWrite(t, m, guestReply(guestRead(t, m)))
	tick(t, a, now.Add(time.Millisecond))
	return guestRead(t, m)
}
func TestHeartbeatRejectsSequenceAndReplay(t *testing.T) {
	for _, which := range []string{"same-sequence", "wrong-sequence", "duplicate-response", "late-response"} {
		t.Run(which, func(t *testing.T) {
			a, m, _ := adapterFixture(t, 128)
			now := time.Unix(1700000000, 0)
			req := negotiateHeartbeat(t, a, m, now)
			response := guestReply(req)
			at := now.Add(2 * time.Millisecond)
			switch which {
			case "same-sequence":
				binary.LittleEndian.PutUint64(response.Data[28:], 0)
			case "wrong-sequence":
				binary.LittleEndian.PutUint64(response.Data[28:], 9)
			case "late-response":
				at = now.Add(6 * time.Second)
			case "duplicate-response":
				guestWrite(t, m, response)
				tick(t, a, at)
				at = at.Add(time.Millisecond)
			}
			guestWrite(t, m, response)
			err := a.Tick(1, at)
			if which == "late-response" {
				if err != nil || a.Snapshot().Heartbeat.Error != ErrHeartbeatTimeout.Error() || a.Snapshot().Failure != "" {
					t.Fatal("late heartbeat did not remain isolated", err, a.Snapshot())
				}
			} else if !errors.Is(err, ErrHeartbeatProtocol) {
				t.Fatal("invalid response accepted", err)
			}
			if a.Snapshot().Heartbeat.Alive {
				t.Fatal("invalid heartbeat established liveness", err, a.Snapshot())
			}
		})
	}
}
func TestFailedTransportRevokesLiveness(t *testing.T) {
	a, m, sink := adapterFixture(t, 128)
	now := time.Unix(1700000000, 0)
	req := negotiateHeartbeat(t, a, m, now)
	guestWrite(t, m, guestReply(req))
	tick(t, a, now.Add(2*time.Millisecond))
	if !a.Snapshot().Heartbeat.Alive {
		t.Fatal("no initial proof")
	}
	sink.eventErr = errors.New("event injection broke")
	if err := a.Tick(1, now.Add(3*time.Second)); !errors.Is(err, sink.eventErr) || a.Snapshot().Heartbeat.Alive {
		t.Fatal("failed transport retained liveness", err)
	}
}
func TestDeliveryStallAndClockRegression(t *testing.T) {
	a, _, sink := adapterFixture(t, 128)
	adapterOpen(t, a)
	now := time.Unix(1700000000, 0)
	tick(t, a, now)
	sink.busy[routeKey{0, 2}] = true
	adapterPost(t, a, control(3))
	// Fill the delivery queue so no event can be reserved for heartbeat.
	a.capacity = len(a.messages)
	if err := a.Tick(1, now.Add(6*time.Second)); !errors.Is(err, ErrDeliveryBlocked) || errors.Is(err, ErrHeartbeatTimeout) {
		t.Fatal("transport stall blamed on the guest", err)
	}
	b, _, _ := adapterFixture(t, 128)
	tick(t, b, now)
	err := b.Tick(1, now.Add(-time.Millisecond))
	if !errors.Is(err, ErrAdapterFailed) || !strings.Contains(err.Error(), "service clock moved backward") {
		t.Fatal("clock regression or its cause was lost", err)
	}
	err = b.Tick(1, now.Add(time.Millisecond))
	if !errors.Is(err, ErrAdapterFailed) || !strings.Contains(err.Error(), "service clock moved backward") {
		t.Fatal("failed adapter did not retain the clock regression cause", err)
	}
}

func TestBlockedControlReplyDoesNotStarveEstablishedHeartbeat(t *testing.T) {
	a, m, sink := adapterFixture(t, 128)
	adapterOpen(t, a)
	now := time.Unix(1700000000, 0)
	tick(t, a, now)
	guestWrite(t, m, guestReply(guestRead(t, m)))
	sink.busy[routeKey{0, 2}] = true
	adapterPost(t, a, control(3))
	tick(t, a, now.Add(time.Millisecond))
	if snapshot := a.Snapshot(); !snapshot.Heartbeat.Negotiated || snapshot.PendingMessages == 0 {
		t.Fatalf("negotiation did not progress during blocked control delivery: %+v", snapshot)
	}
	guestWrite(t, m, guestReply(guestRead(t, m)))
	tick(t, a, now.Add(2*time.Millisecond))
	if snapshot := a.Snapshot(); !snapshot.Heartbeat.Alive || snapshot.Heartbeat.Replies != 1 || snapshot.PendingMessages == 0 {
		t.Fatalf("heartbeat did not progress during blocked control delivery: %+v", snapshot)
	}
}

func TestBlockedControlReplyDoesNotDelayDeliveredHeartbeatOpen(t *testing.T) {
	a, m, sink := adapterFixture(t, 128)
	adapterOpen(t, a)
	if err := a.Drain(1); err != nil {
		t.Fatal(err)
	}
	sink.busy[routeKey{0, 2}] = true
	adapterPost(t, a, control(RequestOffers))
	tick(t, a, time.Unix(1700000000, 0))
	if snapshot := a.Snapshot(); snapshot.PendingMessages == 0 || snapshot.Heartbeat.RequestsSent != 1 {
		t.Fatalf("delivered heartbeat open was delayed by another reply: %+v", snapshot)
	}
	if packet := guestRead(t, m); packet.TransactionID != 1 {
		t.Fatalf("unexpected first heartbeat request: %+v", packet)
	}
}

func TestBlockedHeartbeatOpenDoesNotStartHeartbeat(t *testing.T) {
	a, m, sink := adapterFixture(t, 128)
	adapterPost(t, a, contact(3<<16, 0))
	adapterPost(t, a, control(3))
	adapterPost(t, a, gpadl(1, 100, []uint64{4, 8, 6, 10}, 4))
	sink.busy[routeKey{0, 2}] = true
	adapterPost(t, a, open(1, 100, 1, 2))
	now := time.Unix(1700000000, 0)
	tick(t, a, now)
	if snapshot := a.Snapshot(); snapshot.Heartbeat.RequestsSent != 0 || snapshot.PendingMessages == 0 {
		t.Fatalf("heartbeat started before its open result: %+v", snapshot)
	}
	sink.busy[routeKey{0, 2}] = false
	tick(t, a, now.Add(time.Millisecond))
	if packet := guestRead(t, m); packet.TransactionID != 1 {
		t.Fatalf("heartbeat did not start after open result: %+v", packet)
	}
	// Reusing the channel and GPADL must not make its old generation ready.
	sink.busy[routeKey{0, 2}] = true
	adapterPost(t, a, control(CloseChannel, 1))
	reopen := open(1, 100, 1, 2)
	binary.LittleEndian.PutUint32(reopen[12:], 43)
	adapterPost(t, a, reopen)
	writeBefore, _ := m.Load32(6 * PageSize)
	tick(t, a, now.Add(2*time.Millisecond))
	writeAfter, _ := m.Load32(6 * PageSize)
	if snapshot := a.Snapshot(); writeAfter != writeBefore || snapshot.Heartbeat.RequestsSent != 0 || snapshot.PendingMessages == 0 {
		t.Fatalf("reopened heartbeat started before its open result: %+v", snapshot)
	}
	sink.busy[routeKey{0, 2}] = false
	tick(t, a, now.Add(3*time.Millisecond))
	if packet := guestRead(t, m); packet.TransactionID != 2 {
		t.Fatalf("reopened heartbeat did not start after open result: %+v", packet)
	}
}

func TestReadFlowControlAndProbeCoalesceOneEvent(t *testing.T) {
	a, m, sink := adapterFixture(t, 128)
	adapterOpen(t, a)
	now := time.Unix(1700000000, 0)
	tick(t, a, now)
	response := guestReply(guestRead(t, m))
	guestWrite(t, m, response)
	m.Store32(4*4096+64, 1)
	m.Store32(4*4096+12, 4032)
	before := len(sink.events)
	tick(t, a, now.Add(time.Millisecond))
	// Reading the negotiation reply crosses pending_send_sz; sending the first
	// probe also requests an event. One channel bit/SINT covers both.
	if len(sink.events) != before+1 {
		t.Fatal("same channel event was not coalesced")
	}
}
func TestResetDiscardsBackendStagingAndRescindQuiescesVSP(t *testing.T) {
	a, _, sink := adapterFixture(t, 128)
	sink.stage = true
	adapterPost(t, a, contact(3<<16, 0))
	if err := a.Drain(1); err != nil {
		t.Fatal(err)
	}
	if len(sink.staged) != 1 || a.Snapshot().PendingMessages != 0 {
		t.Fatal("no backend-owned staged message")
	}
	if _, err := a.Reset(); err != nil {
		t.Fatal(err)
	}
	if len(sink.staged) != 0 {
		t.Fatal("backend reset retained a delivery")
	}
	adapterOpen(t, a)
	now := time.Unix(1700000000, 0)
	tick(t, a, now)
	if err := a.Rescind(2); err != nil {
		t.Fatal(err)
	}
	if s := a.Snapshot(); s.Heartbeat.Alive || s.Heartbeat.State != "closed" {
		t.Fatal("rescinded VSP remained active")
	}
	tick(t, a, now.Add(time.Millisecond))
	if status, err := a.SignalEvent(2, 0x1001); status != InvalidConnectionID || err != nil {
		t.Fatal("rescinded event port remained active", status, err)
	}
	adapterPost(t, a, control(7, 1))
	adapterPost(t, a, control(11, 1, 100))
	adapterPost(t, a, control(13, 1))
	if a.Snapshot().Bus.GPADLs != 0 {
		t.Fatal("rescind teardown leaked GPADLs")
	}
}

type testDeviceFactory struct {
	offer Offer
	opens int
	last  *testDeviceService
}
type testDeviceService struct {
	channel       ChannelInfo
	steps, resets int
	invalidEvent  bool
	resetError    error
}

type receiptTestSink struct {
	*testSink
	next       uint64
	latest     map[uint32]uint64
	pending    map[uint64]bool
	receiptErr error
}

func (s *receiptTestSink) TryMessage(m Message) (bool, error) {
	ok, err := s.testSink.TryMessage(m)
	if ok && len(m.Payload) >= 20 && le.Uint32(m.Payload) == OpenResult && le.Uint32(m.Payload[16:]) == 0 {
		s.next++
		s.latest[le.Uint32(m.Payload[8:])] = s.next
		s.pending[s.next] = true
	}
	return ok, err
}

func (s *receiptTestSink) CaptureOpenReceipt(m Message) (uint64, error) {
	return s.latest[le.Uint32(m.Payload[8:])], s.receiptErr
}

func (s *receiptTestSink) OpenReceiptPending(_ Message, token uint64) (bool, error) {
	return s.pending[token], s.receiptErr
}

func (d *testDeviceFactory) Offer() Offer { return d.offer }
func (d *testDeviceFactory) Open(_ *Bus, c ChannelInfo) (AdapterDeviceService, error) {
	d.opens++
	d.last = &testDeviceService{channel: c}
	return d.last, nil
}
func (s *testDeviceService) Step() ([]Event, error) {
	s.steps++
	flag := uint16(s.channel.ID)
	if s.invalidEvent {
		flag++
	}
	return []Event{{VP: s.channel.TargetVP, SINT: MessageSINT, Flag: flag}}, nil
}
func (s *testDeviceService) Reset() error { s.resets++; return s.resetError }

func TestServicesWaitForOpenReceipt(t *testing.T) {
	instance, _ := ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	typ, _ := ParseGUID("f8615163-df3e-46c5-913f-f2d2f965ed0e")
	other := instance
	other[15]++
	device := &testDeviceFactory{offer: Offer{Type: typ, Instance: other}}
	sink := &receiptTestSink{testSink: &testSink{busy: map[routeKey]bool{}}, latest: map[uint32]uint64{}, pending: map[uint64]bool{}}
	m := &ram{data: make([]byte, 128*1024)}
	a, err := NewAdapter(AdapterConfig{Memory: m, VPCount: 2, HeartbeatInstance: instance, Sink: sink, Devices: []AdapterDevice{device}})
	if err != nil {
		t.Fatal(err)
	}
	adapterOpen(t, a)
	adapterPost(t, a, gpadl(2, 200, []uint64{12, 13, 14, 15}, 4))
	adapterPost(t, a, open(2, 200, 1, 2))
	now := time.Unix(1700000000, 0)
	tick(t, a, now)
	if device.opens != 0 || a.Snapshot().Heartbeat.RequestsSent != 0 || len(sink.events) != 0 {
		t.Fatal("service started while its open result was still in the guest slot")
	}
	sink.pending[sink.latest[1]] = false
	tick(t, a, now.Add(time.Millisecond))
	if guestRead(t, m).TransactionID != 1 || device.opens != 0 {
		t.Fatal("heartbeat and device receipts were not independent")
	}
	sink.pending[sink.latest[2]] = false
	tick(t, a, now.Add(2*time.Millisecond))
	if device.opens != 1 || device.last.steps != 1 {
		t.Fatal("device did not start after its open result was consumed")
	}
}

func TestBlockedOpenReplyDoesNotStarveEstablishedDevice(t *testing.T) {
	instance, _ := ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	typ, _ := ParseGUID("f8615163-df3e-46c5-913f-f2d2f965ed0e")
	id2, id3 := instance, instance
	id2[15]++
	id3[15] += 2
	first := &testDeviceFactory{offer: Offer{Type: typ, Instance: id2}}
	second := &testDeviceFactory{offer: Offer{Type: typ, Instance: id3}}
	sink := &testSink{busy: map[routeKey]bool{}}
	a, err := NewAdapter(AdapterConfig{Memory: &ram{data: make([]byte, 128*1024)}, VPCount: 2, HeartbeatInstance: instance, Sink: sink, Devices: []AdapterDevice{first, second}})
	if err != nil {
		t.Fatal(err)
	}
	adapterOpen(t, a)
	adapterPost(t, a, gpadl(2, 200, []uint64{12, 13, 14, 15}, 4))
	adapterPost(t, a, open(2, 200, 1, 2))
	adapterPost(t, a, gpadl(3, 300, []uint64{16, 17, 18, 19}, 4))
	now := time.Unix(1700000000, 0)
	tick(t, a, now)
	if first.last == nil || first.last.steps != 1 || second.opens != 0 {
		t.Fatal("initial channel setup failed")
	}
	sink.busy[routeKey{0, 2}] = true
	adapterPost(t, a, open(3, 300, 1, 2))
	before := len(sink.events)
	tick(t, a, now.Add(time.Millisecond))
	if first.last.steps != 2 || len(sink.events) != before+1 {
		t.Fatal("existing service was starved by another channel's blocked open reply")
	}
	if second.opens != 0 || a.Snapshot().PendingMessages == 0 {
		t.Fatal("service started before its open result was delivered")
	}
	sink.busy[routeKey{0, 2}] = false
	tick(t, a, now.Add(2*time.Millisecond))
	if second.opens != 1 || second.last.steps != 1 || first.last.steps != 3 {
		t.Fatal("services did not resume after control delivery")
	}
}

func TestBlockedControlReplyDoesNotDelayDeliveredDeviceOpen(t *testing.T) {
	instance, _ := ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	typ, _ := ParseGUID("f8615163-df3e-46c5-913f-f2d2f965ed0e")
	other := instance
	other[15]++
	device := &testDeviceFactory{offer: Offer{Type: typ, Instance: other}}
	sink := &testSink{busy: map[routeKey]bool{}}
	a, err := NewAdapter(AdapterConfig{Memory: &ram{data: make([]byte, 128*1024)}, VPCount: 2, HeartbeatInstance: instance, Sink: sink, Devices: []AdapterDevice{device}})
	if err != nil {
		t.Fatal(err)
	}
	adapterOpen(t, a)
	adapterPost(t, a, gpadl(2, 200, []uint64{12, 13, 14, 15}, 4))
	adapterPost(t, a, open(2, 200, 1, 2))
	if err := a.Drain(1); err != nil {
		t.Fatal(err)
	}
	sink.busy[routeKey{0, 2}] = true
	adapterPost(t, a, control(RequestOffers))
	tick(t, a, time.Unix(1700000000, 0))
	if snapshot := a.Snapshot(); snapshot.PendingMessages == 0 || device.opens != 1 || device.last.steps != 1 {
		t.Fatalf("delivered device open was delayed by another reply: %+v", snapshot)
	}
}

func TestHeartbeatTimeoutDoesNotStopOtherDevices(t *testing.T) {
	instance, _ := ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	typ, _ := ParseGUID("f8615163-df3e-46c5-913f-f2d2f965ed0e")
	other := instance
	other[15]++
	device := &testDeviceFactory{offer: Offer{Type: typ, Instance: other}}
	m := &ram{data: make([]byte, 128*1024)}
	a, err := NewAdapter(AdapterConfig{Memory: m, VPCount: 2, HeartbeatInstance: instance, Sink: &testSink{busy: map[routeKey]bool{}}, Devices: []AdapterDevice{device}})
	if err != nil {
		t.Fatal(err)
	}
	adapterOpen(t, a)
	adapterPost(t, a, gpadl(2, 200, []uint64{12, 13, 14, 15}, 4))
	adapterPost(t, a, open(2, 200, 1, 2))
	now := time.Unix(1700000000, 0)
	tick(t, a, now)
	tick(t, a, now.Add(6*time.Second))
	if device.last == nil || device.last.steps != 2 || a.Snapshot().Heartbeat.Error != ErrHeartbeatTimeout.Error() || a.Snapshot().Failure != "" {
		t.Fatalf("unrelated device stopped: %+v %+v", device, a.Snapshot())
	}
	tick(t, a, now.Add(7*time.Second))
	if device.last.steps != 3 {
		t.Fatal("device did not continue after timeout")
	}
	adapterPost(t, a, control(CloseChannel, 1))
	adapterPost(t, a, open(1, 100, 0, 2))
	tick(t, a, now.Add(8*time.Second))
	if s := a.Snapshot(); s.Heartbeat.Error != "" || s.Heartbeat.State != "negotiating" {
		t.Fatalf("reopened heartbeat did not restart: %+v", s.Heartbeat)
	}
}

func TestAdapterDeviceOffersLifecycleAndEventRouting(t *testing.T) {
	instance, _ := ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	typ, _ := ParseGUID("f8615163-df3e-46c5-913f-f2d2f965ed0e")
	other := instance
	other[15]++
	device := &testDeviceFactory{offer: Offer{Type: typ, Instance: other}}
	m := &ram{data: make([]byte, 128*1024)}
	sink := &testSink{busy: map[routeKey]bool{}}
	cfg := AdapterConfig{Memory: m, VPCount: 2, HeartbeatInstance: instance, Sink: sink, QueueCapacity: 2, Devices: []AdapterDevice{device}}
	if _, err := NewAdapter(cfg); err == nil {
		t.Fatal("capacity accepted without enough room for offers")
	}
	cfg.QueueCapacity = 3
	a, err := NewAdapter(cfg)
	if err != nil {
		t.Fatal(err)
	}
	adapterPost(t, a, contact(3<<16, 0))
	if status, err := a.PostMessage(1, call(1, control(RequestOffers))); status != InsufficientBuffers || err != nil {
		t.Fatalf("offers not reserved: %d %v", status, err)
	}
	for _, id := range []uint32{1, 2} {
		info, err := a.bus.Channel(id)
		if err != nil || info.Offered {
			t.Fatalf("partially published offer %d: %+v %v", id, info, err)
		}
	}
	if a.Snapshot().PendingMessages != 1 {
		t.Fatal("rejected offer batch changed the queued responses")
	}
	if err = a.Drain(1); err != nil {
		t.Fatal(err)
	}
	adapterPost(t, a, control(RequestOffers))
	if err = a.Drain(1); err != nil {
		t.Fatal(err)
	}
	if len(sink.messages) != 4 || le.Uint32(sink.messages[1].Payload) != OfferChannel || le.Uint32(sink.messages[2].Payload) != OfferChannel || le.Uint32(sink.messages[3].Payload) != AllOffersDelivered {
		t.Fatalf("offers %+v", sink.messages)
	}
	adapterPost(t, a, gpadl(2, 200, []uint64{12, 13, 14, 15}, 4))
	adapterPost(t, a, open(2, 200, 1, 2))
	if device.opens != 0 {
		t.Fatal("service opened before response delivery")
	}
	if err = a.Tick(1, time.Now()); err != nil {
		t.Fatal(err)
	}
	if device.opens != 1 || device.last.steps != 1 || len(sink.events) != 1 || sink.events[0].Flag != 2 || sink.events[0].VP != 1 {
		t.Fatalf("device state %+v events %+v", device, sink.events)
	}
	first := device.last
	// Closing one device must not discard another channel's pending event.
	a.capacity = 4
	adapterPost(t, a, gpadl(1, 100, []uint64{4, 8, 6, 10}, 4))
	adapterPost(t, a, open(1, 100, 0, 2))
	if err := a.Drain(1); err != nil {
		t.Fatal(err)
	}
	a.events = []Event{{Flag: 1}, {Flag: 2}}
	adapterPost(t, a, control(CloseChannel, 2))
	if first.resets != 1 {
		t.Fatal("device not reset on close")
	}
	if len(a.events) != 1 || a.events[0].Flag != 1 {
		t.Fatal("closing one channel discarded another channel's event")
	}
	adapterPost(t, a, open(2, 200, 1, 2))
	if err = a.Tick(1, time.Now()); err != nil {
		t.Fatal(err)
	}
	if device.opens != 2 || device.last.channel.Generation == first.channel.Generation {
		t.Fatal("device generation not renewed")
	}
	second := device.last
	if err = a.RescindChannel(1, 2); err != nil {
		t.Fatal(err)
	}
	if second.resets != 1 {
		t.Fatal("device not quiesced on rescind")
	}
	if _, err = a.Reset(); err != nil {
		t.Fatal(err)
	}
}
func TestAdapterDeviceInvalidEventFailsClosed(t *testing.T) {
	instance, _ := ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	typ, _ := ParseGUID("f8615163-df3e-46c5-913f-f2d2f965ed0e")
	other := instance
	other[15]++
	device := &testDeviceFactory{offer: Offer{Type: typ, Instance: other}}
	a, err := NewAdapter(AdapterConfig{Memory: &ram{data: make([]byte, 128*1024)}, VPCount: 2, HeartbeatInstance: instance, Sink: &testSink{busy: map[routeKey]bool{}}, Devices: []AdapterDevice{device}})
	if err != nil {
		t.Fatal(err)
	}
	adapterPost(t, a, contact(3<<16, 0))
	adapterPost(t, a, control(RequestOffers))
	adapterPost(t, a, gpadl(2, 200, []uint64{12, 13, 14, 15}, 4))
	adapterPost(t, a, open(2, 200, 1, 2))
	if err = a.Tick(1, time.Now()); err != nil {
		t.Fatal(err)
	}
	device.last.invalidEvent = true
	if err = a.Tick(1, time.Now()); !errors.Is(err, ErrAdapterFailed) {
		t.Fatalf("invalid event not rejected: %v", err)
	}
	if _, err = a.Reset(); err != nil {
		t.Fatal(err)
	}
	if device.last.resets != 1 {
		t.Fatal("failed device not reset")
	}
}

type partiallyOpenedFactory struct {
	offer   Offer
	service *testDeviceService
}

func (d *partiallyOpenedFactory) Offer() Offer { return d.offer }
func (d *partiallyOpenedFactory) Open(_ *Bus, c ChannelInfo) (AdapterDeviceService, error) {
	d.service = &testDeviceService{channel: c}
	return d.service, errors.New("injected open failure")
}
func TestAdapterRetriesCleanupAfterPartialDeviceOpen(t *testing.T) {
	instance, _ := ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	typ, _ := ParseGUID("f8615163-df3e-46c5-913f-f2d2f965ed0e")
	other := instance
	other[15]++
	device := &partiallyOpenedFactory{offer: Offer{Type: typ, Instance: other}}
	a, err := NewAdapter(AdapterConfig{Memory: &ram{data: make([]byte, 128*1024)}, VPCount: 2, HeartbeatInstance: instance, Sink: &testSink{busy: map[routeKey]bool{}}, Devices: []AdapterDevice{device}})
	if err != nil {
		t.Fatal(err)
	}
	adapterPost(t, a, contact(3<<16, 0))
	adapterPost(t, a, control(RequestOffers))
	adapterPost(t, a, gpadl(2, 200, []uint64{12, 13, 14, 15}, 4))
	adapterPost(t, a, open(2, 200, 1, 2))
	if err = a.Tick(1, time.Now()); !errors.Is(err, ErrAdapterFailed) || device.service == nil {
		t.Fatalf("open failure: %v", err)
	}
	if _, err = a.Reset(); err != nil || device.service.resets != 1 {
		t.Fatalf("partial cleanup: %v", err)
	}
}

func TestAdapterDefersPinnedGPADLTeardownUntilDeliveryCapacity(t *testing.T) {
	a, _, sink := adapterFixture(t, 8)
	adapterOpen(t, a)
	adapterPost(t, a, gpadl(1, 101, []uint64{12}, 1))
	now := time.Unix(1700000000, 0)
	tick(t, a, now)
	info, err := a.bus.Channel(1)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := a.bus.PinGPADL(1, 101, info.Generation)
	if err != nil {
		t.Fatal(err)
	}
	before := len(sink.messages)
	adapterPost(t, a, control(GPADLTeardown, 1, 101))
	tick(t, a, now.Add(time.Millisecond))
	if len(sink.messages) != before || a.bus.Snapshot().GPADLs != 2 {
		t.Fatal("teardown completed while the device still held its pin")
	}
	if err := pin.Close(); err != nil {
		t.Fatal(err)
	}
	sink.busy[routeKey{0, MessageSINT}] = true
	tick(t, a, now.Add(2*time.Millisecond))
	if len(sink.messages) != before || a.Snapshot().PendingMessages != 1 {
		t.Fatal("teardown completion was not retained while the guest slot was busy")
	}
	sink.busy[routeKey{0, MessageSINT}] = false
	tick(t, a, now.Add(3*time.Millisecond))
	if len(sink.messages) != before+1 || le.Uint32(sink.messages[before].Payload) != GPADLTorndown || le.Uint32(sink.messages[before].Payload[8:]) != 101 {
		t.Fatalf("wrong deferred completion: %+v", sink.messages[before:])
	}
	tick(t, a, now.Add(4*time.Millisecond))
	if len(sink.messages) != before+1 {
		t.Fatal("teardown completion was delivered more than once")
	}
}

func TestAdapterResetDiscardsDeferredTeardown(t *testing.T) {
	a, _, sink := adapterFixture(t, 8)
	adapterOpen(t, a)
	adapterPost(t, a, gpadl(1, 101, []uint64{12}, 1))
	now := time.Unix(1700000000, 0)
	tick(t, a, now)
	info, err := a.bus.Channel(1)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := a.bus.PinGPADL(1, 101, info.Generation)
	if err != nil {
		t.Fatal(err)
	}
	adapterPost(t, a, control(GPADLTeardown, 1, 101))
	before := len(sink.messages)
	generation, err := a.Reset()
	if err != nil {
		t.Fatal(err)
	}
	if err := pin.Close(); err != nil {
		t.Fatal(err)
	}
	if err := a.Tick(generation, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if len(sink.messages) != before || a.Snapshot().Bus.GPADLs != 0 {
		t.Fatal("teardown from the old generation survived reset")
	}
}
