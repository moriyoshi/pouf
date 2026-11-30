// SPDX-License-Identifier: MIT OR Apache-2.0

// Package timesync implements a Hyper-V time-synchronization integration service.
package timesync

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"

	"pouf/internal/hyperv/vmbus"
)

// Wire identifiers and layouts are documented in the MIT-licensed OpenVMM
// protocol: https://github.com/microsoft/openvmm/blob/main/vm/devices/hyperv_ic_protocol/src/timesync.rs
const deviceType = "9527e630-d0ae-497b-adce-e80ab0175caf"
const deviceInstance = "2dd1ce17-079e-403c-b352-a1921ee207ee"
const epochOffset = int64(11644473600)
const interval = 5 * time.Second
const timeout = 10 * time.Second

// expiredLimit bounds the timed-out requests whose late replies are still
// recognized. New requests stop when it is reached, until replies retire
// them or the channel reopens.
const expiredLimit = 8

var le = binary.LittleEndian

// Clock samples UTC and the guest's partition reference counter together.
// Reference ticks are 100 ns units on the same clock exposed to the guest.
// The returned time should retain its monotonic component for scheduling.
type Clock func() (utc time.Time, reference uint64, err error)

// Snapshot reports service evidence. Timeouts counts requests without a reply
// by their deadline, and LateReplies counts valid replies retired after it; a
// late reply does not count in Replies. TimedOut is set by a timeout and
// cleared by the next timely reply or by closing the session.
type Snapshot struct {
	Opens            uint64 `json:"opens"`
	Negotiations     uint64 `json:"negotiations"`
	Requests         uint64 `json:"requests"`
	Replies          uint64 `json:"replies"`
	Timeouts         uint64 `json:"timeouts,omitempty"`
	LateReplies      uint64 `json:"late_replies,omitempty"`
	TimedOut         bool   `json:"timed_out,omitempty"`
	Active           bool   `json:"active"`
	FrameworkVersion uint16 `json:"framework_version,omitempty"`
	MessageVersion   uint16 `json:"message_version,omitempty"`
}

type Device struct {
	mu     sync.Mutex
	clock  Clock
	state  Snapshot
	nextID uint64
}

func NewDevice(clock Clock) (*Device, error) {
	if clock == nil {
		return nil, errors.New("time synchronization requires a correlated reference clock")
	}
	return &Device{clock: clock, nextID: 1}, nil
}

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
	pendingID          uint64
	stagedID           uint64
	pendingKind        uint16
	expired            map[uint64]request
	lastReference      uint64
	last, next, due    time.Time
	negotiated, closed bool
}

func (d *Device) transaction() (uint64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.nextID == ^uint64(0) {
		return 0, errors.New("time synchronization transaction IDs exhausted")
	}
	id := d.nextID
	d.nextID++
	return id, nil
}

func filetime(now time.Time) (uint64, error) {
	seconds := now.Unix()
	if seconds < -epochOffset || seconds > int64(^uint64(0)/10000000)-epochOffset {
		return 0, errors.New("UTC time outside Hyper-V time range")
	}
	ticks := uint64(seconds+epochOffset) * 10000000
	fraction := uint64(now.Nanosecond() / 100)
	if ticks > ^uint64(0)-fraction {
		return 0, errors.New("UTC time outside Hyper-V time range")
	}
	return ticks + fraction, nil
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
	for i, v := range []uint16{1, 3, 3, 4} {
		le.PutUint16(body[8+i*4:], v)
	}
	return packet(id, 0, 0, 0, body)
}

func sample(id uint64, framework, version uint16, now time.Time, reference uint64, initial bool) (vmbus.Packet, error) {
	wall, err := filetime(now)
	if err != nil {
		return vmbus.Packet{}, err
	}
	size, flagOffset := 24, 16
	if version == 3 {
		size, flagOffset = 28, 24
	}
	body := make([]byte, size)
	le.PutUint64(body, wall)
	if version == 4 {
		le.PutUint64(body[8:], reference)
	}
	if initial {
		body[flagOffset] = 1
	} else {
		body[flagOffset] = 2
	}
	return packet(id, 4, framework, version, body), nil
}

func response(p vmbus.Packet, id uint64, kind, framework, version uint16) (uint16, uint16, error) {
	d := p.Data
	if p.Type != vmbus.PacketInband || p.Flags != 0 || p.TransactionID != id || len(d) < 28 || len(d) > 56 {
		return 0, 0, errors.New("invalid time synchronization response envelope")
	}
	pipeLen, bodyLen := int(le.Uint32(d[4:])), int(le.Uint16(d[18:]))
	if le.Uint32(d) != 0 || pipeLen < 20+bodyLen || pipeLen > len(d)-8 || (pipeLen+15)&^7 != len(d) ||
		le.Uint16(d[8:]) != framework || le.Uint16(d[10:]) != 0 || le.Uint16(d[12:]) != kind ||
		le.Uint16(d[14:]) != version || le.Uint16(d[16:]) != 0 || le.Uint32(d[20:]) != 0 ||
		d[24] != byte(id) || d[25] != 5 || d[26] != 0 || d[27] != 0 {
		return 0, 0, errors.New("invalid time synchronization response header")
	}
	for _, b := range d[8+pipeLen:] {
		if b != 0 {
			return 0, 0, errors.New("invalid time synchronization response padding")
		}
	}
	if kind == 0 {
		if bodyLen != 16 || le.Uint16(d[28:]) != 1 || le.Uint16(d[30:]) != 1 || le.Uint32(d[32:]) != 0 || le.Uint16(d[38:]) != 0 || le.Uint16(d[42:]) != 0 {
			return 0, 0, errors.New("invalid time synchronization negotiation")
		}
		framework, version = le.Uint16(d[36:]), le.Uint16(d[40:])
		if (framework != 1 && framework != 3) || (version != 3 && version != 4) {
			return 0, 0, errors.New("unsupported time synchronization version")
		}
	} else if (version == 3 && bodyLen != 28) || (version == 4 && bodyLen != 24) {
		return 0, 0, errors.New("invalid time synchronization response size")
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
	now, reference, err := s.device.clock()
	if err != nil || now.IsZero() || (!s.last.IsZero() && (now.Before(s.last) || reference < s.lastReference)) {
		return nil, fmt.Errorf("time synchronization clock: %w", errors.Join(err, errors.New("invalid or backward time sample")))
	}
	s.last, s.lastReference = now, reference
	if s.pendingID != 0 || len(s.expired) != 0 {
		// Drain before evaluating the deadline: a reply queued before a late
		// host step (VM pause, sparse ticks, a busy adapter) is not a timeout.
		p, event, err := s.bus.Receive(s.channel)
		if err == nil {
			return s.receive(p, event, now)
		}
		if !errors.Is(err, vmbus.ErrEmpty) {
			return nil, err
		}
		if s.pendingID != 0 {
			if now.Before(s.due) {
				return nil, nil
			}
			s.expire()
		}
	}
	if len(s.expired) >= expiredLimit {
		return nil, nil
	}
	if s.negotiated && now.Before(s.next) {
		return nil, nil
	}
	if s.stagedID == 0 {
		s.stagedID, err = s.device.transaction()
		if err != nil {
			return nil, err
		}
	}
	id := s.stagedID
	kind := uint16(0)
	p := negotiate(id)
	if s.negotiated {
		kind = 4
		p, err = sample(id, s.framework, s.version, now, reference, s.next.IsZero())
		if err != nil {
			return nil, err
		}
	}
	event, err := s.bus.Send(s.channel, p)
	if errors.Is(err, vmbus.ErrFull) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s.stagedID = 0
	s.pendingID, s.pendingKind, s.due = id, kind, now.Add(timeout)
	if kind == 4 {
		s.device.mu.Lock()
		s.device.state.Requests++
		s.device.mu.Unlock()
	}
	if event != nil {
		return []vmbus.Event{*event}, nil
	}
	return nil, nil
}

// expire retires the outstanding request after its deadline. Time sync is an
// optional service, so a missing guest reply marks it unhealthy instead of
// failing the VMBus adapter; the next request uses a fresh transaction.
func (s *session) expire() {
	if s.expired == nil {
		s.expired = make(map[uint64]request)
	}
	s.expired[s.pendingID] = request{kind: s.pendingKind, framework: s.framework, version: s.version}
	s.pendingID = 0
	s.device.mu.Lock()
	s.device.state.Timeouts++
	s.device.state.TimedOut = true
	s.device.mu.Unlock()
}

// receive validates one guest packet. A reply to a timed-out request is
// validated against that request and retired without counting as a reply or
// negotiating on behalf of a newer request. Anything else must answer the
// outstanding request; malformed or unsolicited packets remain fatal.
func (s *session) receive(p vmbus.Packet, event *vmbus.Event, now time.Time) ([]vmbus.Event, error) {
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
		return nil, errors.New("unsolicited time synchronization response")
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
		s.device.state.Negotiations++
		s.device.state.Active = true
		s.device.state.FrameworkVersion, s.device.state.MessageVersion = framework, version
	} else {
		s.device.state.Replies++
		s.next = now.Add(interval)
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
	s.device.state.Active = false
	s.device.state.TimedOut = false
	s.device.mu.Unlock()
	return nil
}
