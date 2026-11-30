// SPDX-License-Identifier: MIT OR Apache-2.0

// Package shutdown implements the Hyper-V guest shutdown integration service.
package shutdown

import (
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"pouf/internal/hyperv/vmbus"
)

// Protocol identifiers and shutdown payload are from the MIT-licensed
// OpenVMM definitions: https://github.com/microsoft/openvmm/blob/main/vm/devices/hyperv_ic_protocol/src/shutdown.rs
const deviceType = "0e0b6031-5213-4934-818b-38d90ced39db"
const deviceInstance = "b6650ff7-33bc-4840-8048-e0676786f393"

var le = binary.LittleEndian
var ErrNotReady = errors.New("shutdown service is not ready")
var ErrBusy = errors.New("shutdown request already pending")

// RequestTimeout bounds the wait for a guest reply to one request. A request
// without a reply by then is counted in Snapshot.Timeouts.
const RequestTimeout = 10 * time.Second

const timeout = RequestTimeout

// expiredLimit bounds the timed-out requests whose late replies are still
// recognized. New requests stop when it is reached, until replies retire
// them or the channel reopens.
const expiredLimit = 8

// Snapshot reports service evidence. Timeouts counts requests without a reply
// by their deadline, and LateReplies counts valid replies retired after it. A
// late reply to a power-off request is not an acknowledgement: the request
// timed out, Pending is cleared and the caller may issue a new request.
// TimedOut is set by a timeout and cleared by the next timely reply or by
// closing the session.
type Snapshot struct {
	Opens            uint64 `json:"opens"`
	Negotiations     uint64 `json:"negotiations"`
	Requests         uint64 `json:"requests"`
	Acknowledgements uint64 `json:"acknowledgements"`
	Timeouts         uint64 `json:"timeouts,omitempty"`
	LateReplies      uint64 `json:"late_replies,omitempty"`
	TimedOut         bool   `json:"timed_out,omitempty"`
	Active           bool   `json:"active"`
	Pending          bool   `json:"pending"`
	FrameworkVersion uint16 `json:"framework_version,omitempty"`
	MessageVersion   uint16 `json:"message_version,omitempty"`
}

type Device struct {
	mu     sync.Mutex
	state  Snapshot
	nextID uint64
}

func NewDevice() *Device { return &Device{nextID: 1} }

func (d *Device) Offer() vmbus.Offer {
	typ, _ := vmbus.ParseGUID(deviceType)
	instance, _ := vmbus.ParseGUID(deviceInstance)
	return vmbus.Offer{Type: typ, Instance: instance}
}

func (d *Device) Snapshot() Snapshot {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.state
}

// RequestPowerOff queues one graceful power-off request. Acceptance or a
// subsequent guest acknowledgement does not prove that the VM powered off.
func (d *Device) RequestPowerOff() error {
	_, err := d.TrackPowerOff()
	return err
}

// PowerOffRequest is the evidence baseline of one accepted power-off request.
// It classifies later snapshots of the same device; see Err.
type PowerOffRequest struct{ base Snapshot }

// ErrRequestTimedOut reports that the guest did not answer a tracked
// power-off request within RequestTimeout.
var ErrRequestTimedOut = errors.New("the guest did not answer the Hyper-V shutdown request within " + RequestTimeout.String())

// TrackPowerOff is RequestPowerOff that also records the counters at
// acceptance, so the caller can tell this request's outcome apart from
// earlier negotiation timeouts or acknowledgements.
func (d *Device) TrackPowerOff() (PowerOffRequest, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.state.Active {
		return PowerOffRequest{}, ErrNotReady
	}
	if d.state.Pending {
		return PowerOffRequest{}, ErrBusy
	}
	d.state.Pending = true
	return PowerOffRequest{base: d.state}, nil
}

// Acknowledged reports whether snapshot s records a timely guest reply to the
// request. A late reply is counted in LateReplies, not here.
func (r PowerOffRequest) Acknowledged(s Snapshot) bool {
	return s.Acknowledgements > r.base.Acknowledgements
}

// Err returns ErrRequestTimedOut once snapshot s shows that the request
// expired without a timely reply on the channel that accepted it. The
// session sends at most one power-off request per acceptance and does not
// resend it, so a later valid reply only adds to LateReplies and the result
// stays an error, provided the caller issues no further request: counters
// are not tied to transactions, so a reply to a retry would also satisfy
// this request. A channel reopen withdraws the request without a timeout;
// Err then returns nil and the caller's own deadline applies.
func (r PowerOffRequest) Err(s Snapshot) error {
	if r.Acknowledged(s) || s.Opens != r.base.Opens || s.Timeouts <= r.base.Timeouts {
		return nil
	}
	return ErrRequestTimedOut
}

func (d *Device) Open(bus *vmbus.Bus, channel vmbus.ChannelInfo) (vmbus.AdapterDeviceService, error) {
	want := d.Offer()
	if bus == nil || !channel.Open || channel.Type != want.Type || channel.Instance != want.Instance {
		return nil, vmbus.ErrClosed
	}
	d.mu.Lock()
	d.state.Opens++
	d.mu.Unlock()
	return &session{device: d, bus: bus, channel: channel.ID, generation: channel.Generation}, nil
}

type transport interface {
	Channel(uint32) (vmbus.ChannelInfo, error)
	Send(uint32, vmbus.Packet) (*vmbus.Event, error)
	Receive(uint32) (vmbus.Packet, *vmbus.Event, error)
}

type request struct{ kind, framework, version uint16 }

type session struct {
	device             *Device
	bus                transport
	channel            uint32
	generation         uint64
	framework, version uint16
	pendingID, staged  uint64
	pendingKind        uint16
	expired            map[uint64]request
	deadline           time.Time
	negotiated, closed bool
	clock              func() time.Time // nil uses time.Now; tests replace it.
}

func packet(id uint64, kind, framework, version uint16, body []byte) vmbus.Packet {
	data := make([]byte, 28+len(body))
	le.PutUint32(data[4:], uint32(20+len(body)))
	le.PutUint16(data[8:], framework)
	le.PutUint16(data[12:], kind)
	le.PutUint16(data[14:], version)
	le.PutUint16(data[18:], uint16(len(body)))
	data[24], data[25] = byte(id), 3
	copy(data[28:], body)
	return vmbus.Packet{Type: vmbus.PacketInband, TransactionID: id, Data: data}
}

func negotiate(id uint64) vmbus.Packet {
	body := make([]byte, 24)
	le.PutUint16(body, 2)
	le.PutUint16(body[2:], 2)
	for i, v := range []uint16{1, 3, 1, 3} {
		le.PutUint16(body[8+i*4:], v)
	}
	return packet(id, 0, 0, 0, body)
}

func powerOff(id uint64, framework, version uint16) vmbus.Packet {
	body := make([]byte, 2060)
	le.PutUint32(body, 0x80000000) // planned, graceful shutdown
	return packet(id, 3, framework, version, body)
}

func response(p vmbus.Packet, id uint64, kind, framework, version uint16) (uint16, uint16, error) {
	d := p.Data
	if p.Type != vmbus.PacketInband || p.Flags != 0 || p.TransactionID != id || len(d) < 28 || len(d) > 2088 {
		return 0, 0, errors.New("invalid shutdown response envelope")
	}
	pipeLen, bodyLen := int(le.Uint32(d[4:])), int(le.Uint16(d[18:]))
	if le.Uint32(d) != 0 || pipeLen < 20+bodyLen || pipeLen > len(d)-8 || (pipeLen+15)&^7 != len(d) ||
		le.Uint16(d[8:]) != framework || le.Uint16(d[10:]) != 0 || le.Uint16(d[12:]) != kind ||
		le.Uint16(d[14:]) != version || le.Uint16(d[16:]) != 0 || le.Uint32(d[20:]) != 0 ||
		d[24] != byte(id) || d[25] != 5 || d[26] != 0 || d[27] != 0 {
		return 0, 0, errors.New("invalid or rejected shutdown response")
	}
	for _, b := range d[8+pipeLen:] {
		if b != 0 {
			return 0, 0, errors.New("invalid shutdown response padding")
		}
	}
	if kind == 0 {
		if bodyLen != 16 || le.Uint16(d[28:]) != 1 || le.Uint16(d[30:]) != 1 || le.Uint32(d[32:]) != 0 || le.Uint16(d[38:]) != 0 || le.Uint16(d[42:]) != 0 {
			return 0, 0, errors.New("invalid shutdown negotiation")
		}
		framework, version = le.Uint16(d[36:]), le.Uint16(d[40:])
		if (framework != 1 && framework != 3) || (version != 1 && version != 3) {
			return 0, 0, errors.New("unsupported shutdown version")
		}
	}
	return framework, version, nil
}

func (s *session) Step() ([]vmbus.Event, error) {
	if s.closed {
		return nil, vmbus.ErrClosed
	}
	info, err := s.bus.Channel(s.channel)
	if err != nil || !info.Open || info.Rescinded || info.Released || info.Generation != s.generation {
		return nil, vmbus.ErrClosed
	}
	now := time.Now()
	if s.clock != nil {
		now = s.clock()
	}
	if s.pendingID != 0 || len(s.expired) != 0 {
		// Drain before evaluating the deadline: a reply queued before a late
		// host step (VM pause, sparse ticks, a busy adapter) is not a timeout.
		p, event, err := s.bus.Receive(s.channel)
		if err == nil {
			return s.receive(p, event)
		}
		if !errors.Is(err, vmbus.ErrEmpty) {
			return nil, err
		}
		if s.pendingID != 0 {
			if now.Before(s.deadline) {
				return nil, nil
			}
			s.expire()
		}
	}
	if len(s.expired) >= expiredLimit {
		return nil, nil
	}
	s.device.mu.Lock()
	want := !s.negotiated || s.device.state.Pending
	if want && s.staged == 0 {
		if s.device.nextID == ^uint64(0) {
			s.device.mu.Unlock()
			return nil, errors.New("shutdown transaction IDs exhausted")
		}
		s.staged = s.device.nextID
		s.device.nextID++
	}
	s.device.mu.Unlock()
	if !want {
		return nil, nil
	}
	kind, p := uint16(0), negotiate(s.staged)
	if s.negotiated {
		kind, p = 3, powerOff(s.staged, s.framework, s.version)
	}
	event, err := s.bus.Send(s.channel, p)
	if errors.Is(err, vmbus.ErrFull) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s.pendingID, s.staged, s.pendingKind, s.deadline = s.staged, 0, kind, now.Add(timeout)
	if kind == 3 {
		s.device.mu.Lock()
		s.device.state.Requests++
		s.device.mu.Unlock()
	}
	if event != nil {
		return []vmbus.Event{*event}, nil
	}
	return nil, nil
}

// expire retires the outstanding request after its deadline. Shutdown is an
// optional service, so a missing guest reply marks it unhealthy instead of
// failing the VMBus adapter. A timed-out power-off request is not resent; it
// clears Pending so a timeout is visible and the caller decides whether to
// retry. A timed-out negotiation is retried with a fresh transaction.
func (s *session) expire() {
	if s.expired == nil {
		s.expired = make(map[uint64]request)
	}
	s.expired[s.pendingID] = request{kind: s.pendingKind, framework: s.framework, version: s.version}
	kind := s.pendingKind
	s.pendingID = 0
	s.device.mu.Lock()
	s.device.state.Timeouts++
	s.device.state.TimedOut = true
	if kind == 3 {
		s.device.state.Pending = false
	}
	s.device.mu.Unlock()
}

// receive validates one guest packet. A reply to a timed-out request is
// validated against that request and retired without negotiating or
// acknowledging on behalf of a newer request. Anything else must answer the
// outstanding request; malformed or unsolicited packets remain fatal.
func (s *session) receive(p vmbus.Packet, event *vmbus.Event) ([]vmbus.Event, error) {
	if p.Direct != nil {
		_ = p.Direct.Close()
	}
	if old, ok := s.expired[p.TransactionID]; ok {
		if _, _, err := response(p, p.TransactionID, old.kind, old.framework, old.version); err != nil {
			return nil, err
		}
		delete(s.expired, p.TransactionID)
		s.device.mu.Lock()
		s.device.state.LateReplies++
		s.device.mu.Unlock()
		return events(event), nil
	}
	if s.pendingID == 0 {
		return nil, errors.New("unsolicited shutdown response")
	}
	framework, version, err := response(p, s.pendingID, s.pendingKind, s.framework, s.version)
	if err != nil {
		return nil, err
	}
	s.pendingID = 0
	s.device.mu.Lock()
	s.device.state.TimedOut = false
	if !s.negotiated {
		s.negotiated, s.framework, s.version = true, framework, version
		s.device.state.Active = true
		s.device.state.Negotiations++
		s.device.state.FrameworkVersion, s.device.state.MessageVersion = framework, version
	} else {
		s.device.state.Pending = false
		s.device.state.Acknowledgements++
	}
	s.device.mu.Unlock()
	return events(event), nil
}

func events(event *vmbus.Event) []vmbus.Event {
	if event != nil {
		return []vmbus.Event{*event}
	}
	return nil
}

func (s *session) Reset() error {
	s.closed = true
	s.device.mu.Lock()
	s.device.state.Active, s.device.state.Pending, s.device.state.TimedOut = false, false, false
	s.device.mu.Unlock()
	return nil
}
