// SPDX-License-Identifier: MIT OR Apache-2.0

// Package kvp implements the Hyper-V key-value integration service.
package kvp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unicode/utf16"

	"pouf/internal/hyperv/vmbus"
)

// Wire identifiers and negotiation versions are from MIT-licensed OpenVMM:
// https://github.com/microsoft/openvmm/blob/main/vm/devices/hyperv_ic_protocol/src/kvp.rs
const deviceType = "a9a0f4e7-5a45-4d96-b827-8a841e8c03e6"
const deviceInstance = "242ff919-07db-4180-9c2e-b86cb68c8c55"

// abandonedLimit bounds the sent-but-abandoned requests whose late replies are
// still recognized. New requests wait in the queue while it is reached.
const abandonedLimit = 8

// Snapshot reports service evidence. Abandoned counts sent requests whose
// caller context ended before a reply; LateReplies counts valid replies to
// those requests, which are retired without counting in Replies.
type Snapshot struct {
	Opens            uint64 `json:"opens"`
	Negotiations     uint64 `json:"negotiations"`
	Active           bool   `json:"active"`
	FrameworkVersion uint16 `json:"framework_version,omitempty"`
	MessageVersion   uint16 `json:"message_version,omitempty"`
	Requests         uint64 `json:"requests"`
	Replies          uint64 `json:"replies"`
	Abandoned        uint64 `json:"abandoned,omitempty"`
	LateReplies      uint64 `json:"late_replies,omitempty"`
}

type Device struct {
	mu     sync.Mutex
	state  Snapshot
	queue  chan *request
	nextID uint64
}

func NewDevice() *Device { return &Device{queue: make(chan *request, 4), nextID: 2} }

type request struct {
	ctx        context.Context
	op, pool   byte
	index      uint32
	key, value []byte
	result     chan result
}

// Entry is a single KVP item. String values are UTF-16 on the wire; integer
// values use either 32 or 64 bits as indicated by Type.
type Entry struct {
	Key     string
	Type    uint32
	String  string
	Integer uint64
}

type result struct {
	entry Entry
	err   error
}

// StatusError reports a guest-provided KVP status, including enumeration end.
type StatusError struct{ Status uint32 }

func (e *StatusError) Error() string {
	return fmt.Sprintf("KVP operation rejected: status %#x", e.Status)
}

// KVPStatus returns the guest-provided status code.
func (e *StatusError) KVPStatus() uint32 { return e.Status }

var (
	ErrKeyNotFound = errors.New("KVP key not found")
	ErrLookupLimit = errors.New("KVP lookup enumeration limit reached")
)

// Lookup searches a guest pool through enumeration. limit bounds the number
// of entries inspected; reaching it does not mean the key is absent. The pool
// can change while it is being enumerated, so this is not an atomic snapshot.
func (d *Device) Lookup(ctx context.Context, pool uint8, key string, limit uint32) (Entry, error) {
	if ctx == nil {
		return Entry{}, errors.New("nil KVP context")
	}
	if pool > 3 {
		return Entry{}, errors.New("invalid KVP pool")
	}
	if key == "" {
		return Entry{}, errors.New("empty KVP key")
	}
	if _, err := encodeString(key, 512); err != nil {
		return Entry{}, err
	}
	if limit == 0 || limit > 4096 {
		return Entry{}, errors.New("invalid KVP lookup limit")
	}
	return lookup(ctx, pool, key, limit, d.Enumerate)
}

func lookup(ctx context.Context, pool uint8, key string, limit uint32, enumerate func(context.Context, uint8, uint32) (Entry, error)) (Entry, error) {
	for i := uint32(0); i < limit; i++ {
		entry, err := enumerate(ctx, pool, i)
		if err != nil {
			var status *StatusError
			if errors.As(err, &status) && status.Status == 0x80070103 {
				return Entry{}, ErrKeyNotFound
			}
			return Entry{}, err
		}
		if entry.Key == key {
			return entry, nil
		}
	}
	return Entry{}, ErrLookupLimit
}

// Enumerate returns one item from a guest KVP pool. Pool values 0 through 3
// correspond to external, guest, auto, and auto-external respectively.
func (d *Device) Enumerate(ctx context.Context, pool uint8, index uint32) (Entry, error) {
	if ctx == nil {
		return Entry{}, errors.New("nil KVP context")
	}
	if pool > 3 {
		return Entry{}, errors.New("invalid KVP pool")
	}
	r := &request{ctx: ctx, op: 3, pool: pool, index: index, result: make(chan result, 1)}
	return d.submit(r)
}

// Get requests a named item from a guest KVP pool. A guest may reject operations
// or pools it does not support; such responses are returned as StatusError.
// Some guests have returned success with an empty value for a nonempty item;
// callers needing verified lookup should compare against enumeration or other
// guest evidence rather than relying on the status alone.
func (d *Device) Get(ctx context.Context, pool uint8, key string) (Entry, error) {
	if ctx == nil {
		return Entry{}, errors.New("nil KVP context")
	}
	if pool > 3 {
		return Entry{}, errors.New("invalid KVP pool")
	}
	if key == "" {
		return Entry{}, errors.New("empty KVP key")
	}
	k, err := encodeString(key, 512)
	if err != nil {
		return Entry{}, err
	}
	return d.submit(&request{ctx: ctx, op: 0, pool: pool, key: k, result: make(chan result, 1)})
}

// Set writes a string to the guest's external KVP pool. A canceled request
// already delivered to the guest can still take effect.
func (d *Device) Set(ctx context.Context, key, value string) error {
	return d.exchange(ctx, 1, key, value)
}

// Delete removes a key from the guest's external KVP pool.
func (d *Device) Delete(ctx context.Context, key string) error { return d.exchange(ctx, 2, key, "") }

func encodeString(s string, capacity int) ([]byte, error) {
	if strings.IndexByte(s, 0) >= 0 {
		return nil, errors.New("KVP strings cannot contain NUL")
	}
	words := utf16.Encode([]rune(s))
	if len(words)+1 > capacity/2 {
		return nil, errors.New("KVP string too long")
	}
	b := make([]byte, (len(words)+1)*2)
	for i, word := range words {
		le.PutUint16(b[i*2:], word)
	}
	return b, nil
}

func (d *Device) exchange(ctx context.Context, op byte, key, value string) error {
	if ctx == nil {
		return errors.New("nil KVP context")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if key == "" {
		return errors.New("empty KVP key")
	}
	k, err := encodeString(key, 512)
	if err != nil {
		return err
	}
	v, err := encodeString(value, 2048)
	if err != nil {
		return err
	}
	r := &request{ctx: ctx, op: op, key: k, value: v, result: make(chan result, 1)}
	_, err = d.submit(r)
	return err
}

// submit waits for the guest's reply. The caller's context is the request
// deadline: once it ends, a sent request is abandoned so later requests are not
// queued behind it, and its late reply is validated and discarded. There is no
// fixed host deadline because a guest can negotiate long before its KVP
// handler is ready to answer.
func (d *Device) submit(r *request) (Entry, error) {
	if err := r.ctx.Err(); err != nil {
		return Entry{}, err
	}
	select {
	case <-r.ctx.Done():
		return Entry{}, r.ctx.Err()
	case d.queue <- r:
	}
	select {
	case <-r.ctx.Done():
		return Entry{}, r.ctx.Err()
	case result := <-r.result:
		return result.entry, result.err
	}
}

func (d *Device) Offer() vmbus.Offer {
	typ, _ := vmbus.ParseGUID(deviceType)
	instance, _ := vmbus.ParseGUID(deviceInstance)
	return vmbus.Offer{Type: typ, Instance: instance}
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

func (d *Device) Snapshot() Snapshot {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.state
}

type transport interface {
	Channel(uint32) (vmbus.ChannelInfo, error)
	Send(uint32, vmbus.Packet) (*vmbus.Event, error)
	Receive(uint32) (vmbus.Packet, *vmbus.Event, error)
}

type session struct {
	device              *Device
	bus                 transport
	channel             uint32
	generation          uint64
	sent, ready, closed bool
	framework, version  uint16
	pending             *request
	pendingID           uint64
	requestSent         bool
	abandoned           map[uint64]*request
}

var le = binary.LittleEndian

func negotiation() vmbus.Packet {
	// Pipe header, IC header, counts and the offered framework/service versions.
	data := make([]byte, 56)
	le.PutUint32(data[4:], 48)
	le.PutUint16(data[18:], 28)
	data[24], data[25] = 1, 3 // transaction 1, transaction/request
	le.PutUint16(data[28:], 2)
	le.PutUint16(data[30:], 3)
	for i, major := range []uint16{1, 3, 3, 4, 5} {
		le.PutUint16(data[36+i*4:], major)
	}
	return vmbus.Packet{Type: vmbus.PacketInband, TransactionID: 1, Data: data}
}

func response(p vmbus.Packet) (uint16, uint16, error) {
	d := p.Data
	if p.Type != vmbus.PacketInband || p.Flags != 0 || p.TransactionID != 1 || len(d) < 44 || len(d) > 56 || le.Uint32(d) != 0 || le.Uint32(d[8:]) != 0 || le.Uint16(d[12:]) != 0 || le.Uint32(d[14:]) != 0 || le.Uint16(d[18:]) != 16 || le.Uint32(d[20:]) != 0 || d[24] != 1 || d[25] != 5 || d[26] != 0 || d[27] != 0 || le.Uint16(d[28:]) != 1 || le.Uint16(d[30:]) != 1 || le.Uint32(d[32:]) != 0 || le.Uint16(d[38:]) != 0 || le.Uint16(d[42:]) != 0 {
		return 0, 0, fmt.Errorf("invalid KVP negotiation response: type=%d flags=%d transaction=%d length=%d data=%x", p.Type, p.Flags, p.TransactionID, len(d), d[:min(len(d), 64)])
	}
	pipeLength := int(le.Uint32(d[4:]))
	if pipeLength < 36 || pipeLength > len(d)-8 || (pipeLength+8+7)&^7 != len(d) {
		return 0, 0, errors.New("invalid KVP pipe length")
	}
	// Guests may retain the original pipe length and the unused offered
	// versions after the 16-byte selected-version payload.
	for _, b := range d[8+pipeLength:] {
		if b != 0 {
			return 0, 0, errors.New("invalid KVP response padding")
		}
	}
	framework, version := le.Uint16(d[36:]), le.Uint16(d[40:])
	if (framework != 1 && framework != 3) || (version != 3 && version != 4 && version != 5) {
		return 0, 0, errors.New("unsupported KVP negotiated version")
	}
	return framework, version, nil
}

// Wire layout follows the MIT-licensed OpenVMM KVP protocol definitions.
func exchangePacket(r *request, id uint64, framework, version uint16) vmbus.Packet {
	d := make([]byte, 2608)
	le.PutUint32(d[4:], 2600)
	le.PutUint16(d[8:], framework)
	le.PutUint16(d[12:], 2)
	le.PutUint16(d[14:], version)
	le.PutUint16(d[18:], 2580)
	d[24], d[25] = byte(id), 3
	d[28], d[29] = r.op, r.pool
	if r.op == 0 || r.op == 1 {
		le.PutUint32(d[32:], 1) // string value
		le.PutUint32(d[36:], uint32(len(r.key)))
		if r.op == 1 {
			le.PutUint32(d[40:], uint32(len(r.value)))
		}
		copy(d[44:556], r.key)
		copy(d[556:2604], r.value)
	} else if r.op == 2 {
		le.PutUint32(d[32:], uint32(len(r.key)))
		copy(d[36:548], r.key)
	} else {
		le.PutUint32(d[32:], r.index)
	}
	return vmbus.Packet{Type: vmbus.PacketInband, TransactionID: id, Data: d}
}

func exchangeResponse(p vmbus.Packet, r *request, id uint64, framework, version uint16) (error, error) {
	d := p.Data
	if p.Type != vmbus.PacketInband || p.Flags != 0 || p.TransactionID != id || len(d) < 30 || len(d) > 2608 {
		return nil, errors.New("invalid KVP response envelope")
	}
	pipeLen, size := int(le.Uint32(d[4:])), int(le.Uint16(d[18:]))
	if le.Uint32(d) != 0 || pipeLen < 20+size || pipeLen > len(d)-8 || (pipeLen+15)&^7 != len(d) || size < 2 || size > 2580 || le.Uint16(d[8:]) != framework || le.Uint16(d[10:]) != 0 || le.Uint16(d[12:]) != 2 || le.Uint16(d[14:]) != version || le.Uint16(d[16:]) != 0 || d[24] != byte(id) || d[25] != 5 || d[26] != 0 || d[27] != 0 || d[28] != r.op || d[29] != r.pool {
		return nil, errors.New("invalid KVP response header")
	}
	for _, b := range d[8+pipeLen:] {
		if b != 0 {
			return nil, errors.New("invalid KVP response padding")
		}
	}
	if status := le.Uint32(d[20:]); status != 0 {
		return &StatusError{Status: status}, nil
	}
	return nil, nil
}

func decodeString(data []byte, size uint32) (string, error) {
	if size < 2 || size%2 != 0 || uint64(size) > uint64(len(data)) {
		return "", errors.New("invalid KVP string length")
	}
	words := make([]uint16, size/2)
	for i := range words {
		words[i] = le.Uint16(data[i*2:])
	}
	if words[len(words)-1] != 0 {
		return "", errors.New("unterminated KVP string")
	}
	for i := 0; i < len(words)-1; i++ {
		w := words[i]
		if w == 0 {
			return "", errors.New("embedded NUL in KVP string")
		}
		if w >= 0xd800 && w <= 0xdbff {
			i++
			if i >= len(words)-1 || words[i] < 0xdc00 || words[i] > 0xdfff {
				return "", errors.New("invalid KVP UTF-16")
			}
		} else if w >= 0xdc00 && w <= 0xdfff {
			return "", errors.New("invalid KVP UTF-16")
		}
	}
	return string(utf16.Decode(words[:len(words)-1])), nil
}

func valueResponse(p vmbus.Packet, offset int) (Entry, error) {
	d := p.Data
	if len(d) < 2608 || le.Uint16(d[18:]) < 2580 {
		return Entry{}, errors.New("short KVP value response")
	}
	e := Entry{Type: le.Uint32(d[offset:])}
	var err error
	e.Key, err = decodeString(d[offset+12:offset+524], le.Uint32(d[offset+4:]))
	if err != nil {
		return Entry{}, err
	}
	size := le.Uint32(d[offset+8:])
	value := d[offset+524 : offset+2572]
	switch e.Type {
	case 1, 2:
		e.String, err = decodeString(value, size)
	case 4:
		if size != 4 {
			return Entry{}, errors.New("invalid KVP DWORD size")
		}
		e.Integer = uint64(le.Uint32(value))
	case 11:
		if size != 8 {
			return Entry{}, errors.New("invalid KVP QWORD size")
		}
		e.Integer = le.Uint64(value)
	default:
		return Entry{}, fmt.Errorf("unsupported KVP value type %#x", e.Type)
	}
	return e, err
}

func enumerateResponse(p vmbus.Packet) (Entry, error) { return valueResponse(p, 36) }

// decodeExchange validates a reply to r. It returns the decoded entry for a
// successful Get or Enumerate, the guest-reported status, and a protocol error.
func decodeExchange(p vmbus.Packet, r *request, id uint64, framework, version uint16) (Entry, error, error) {
	status, err := exchangeResponse(p, r, id, framework, version)
	if err != nil || status != nil || (r.op != 0 && r.op != 3) {
		return Entry{}, status, err
	}
	offset := 32
	if r.op == 3 {
		offset = 36
	}
	entry, err := valueResponse(p, offset)
	if err == nil && r.op == 0 {
		var key string
		key, err = decodeString(r.key, uint32(len(r.key)))
		if err == nil && entry.Key != key {
			err = errors.New("KVP get response key differs from request")
		}
	}
	if err != nil {
		return Entry{}, nil, err
	}
	return entry, nil, nil
}

// abandon retires a sent request whose caller has gone. The guest may still
// apply it; its reply is recognized by transaction ID and discarded.
func (s *session) abandon() {
	if s.abandoned == nil {
		s.abandoned = make(map[uint64]*request)
	}
	s.abandoned[s.pendingID] = s.pending
	s.finish(Entry{}, s.pending.ctx.Err())
	s.device.mu.Lock()
	s.device.state.Abandoned++
	s.device.mu.Unlock()
}

func events(event *vmbus.Event) []vmbus.Event {
	if event != nil {
		return []vmbus.Event{*event}
	}
	return nil
}

func (s *session) finish(entry Entry, err error) {
	if s.pending != nil {
		s.pending.result <- result{entry: entry, err: err}
		s.pending = nil
		s.requestSent = false
	}
}

func (s *session) Step() ([]vmbus.Event, error) {
	if s.closed {
		return nil, vmbus.ErrClosed
	}
	info, err := s.bus.Channel(s.channel)
	if err != nil || !info.Open || info.Rescinded || info.Released || info.Generation != s.generation {
		return nil, vmbus.ErrClosed
	}
	if !s.sent {
		event, err := s.bus.Send(s.channel, negotiation())
		if errors.Is(err, vmbus.ErrFull) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		s.sent = true
		if event != nil {
			return []vmbus.Event{*event}, nil
		}
		return nil, nil
	}

	if s.ready && s.pending == nil && len(s.abandoned) < abandonedLimit {
		select {
		case r := <-s.device.queue:
			if err := r.ctx.Err(); err != nil {
				r.result <- result{err: err}
				return nil, nil
			}
			s.device.mu.Lock()
			id := s.device.nextID
			if id != ^uint64(0) {
				s.device.nextID++
			}
			s.device.mu.Unlock()
			if id == ^uint64(0) {
				r.result <- result{err: errors.New("KVP transaction IDs exhausted")}
				return nil, nil
			}
			s.pending, s.pendingID = r, id
		default:
		}
	}
	if s.ready && s.pending != nil && !s.requestSent {
		if err := s.pending.ctx.Err(); err != nil {
			s.finish(Entry{}, err)
			return nil, nil
		}
		event, err := s.bus.Send(s.channel, exchangePacket(s.pending, s.pendingID, s.framework, s.version))
		if errors.Is(err, vmbus.ErrFull) {
			return nil, nil
		}
		if err != nil {
			s.finish(Entry{}, err)
			return nil, err
		}
		s.requestSent = true
		s.device.mu.Lock()
		s.device.state.Requests++
		s.device.mu.Unlock()
		if event != nil {
			return []vmbus.Event{*event}, nil
		}
		return nil, nil
	}
	p, event, err := s.bus.Receive(s.channel)
	if errors.Is(err, vmbus.ErrEmpty) {
		// Drain before abandoning: a reply already queued still completes.
		if s.ready && s.pending != nil && s.requestSent && s.pending.ctx.Err() != nil {
			s.abandon()
		}
		return nil, nil
	}
	if err != nil {
		s.finish(Entry{}, err)
		return nil, err
	}
	if p.Direct != nil {
		_ = p.Direct.Close()
	}
	if s.ready {
		if old, ok := s.abandoned[p.TransactionID]; ok {
			if _, _, err := decodeExchange(p, old, p.TransactionID, s.framework, s.version); err != nil {
				return nil, err
			}
			delete(s.abandoned, p.TransactionID)
			s.device.mu.Lock()
			s.device.state.LateReplies++
			s.device.mu.Unlock()
			return events(event), nil
		}
		if s.pending == nil || !s.requestSent {
			return nil, errors.New("unexpected KVP response")
		}
		entry, status, err := decodeExchange(p, s.pending, s.pendingID, s.framework, s.version)
		if err != nil {
			s.finish(Entry{}, err)
			return nil, err
		}
		s.device.mu.Lock()
		s.device.state.Replies++
		s.device.mu.Unlock()
		s.finish(entry, status)
	} else {
		framework, version, err := response(p)
		if err != nil {
			return nil, err
		}
		s.ready, s.framework, s.version = true, framework, version
		s.device.mu.Lock()
		s.device.state.Negotiations++
		s.device.state.Active = true
		s.device.state.FrameworkVersion, s.device.state.MessageVersion = framework, version
		s.device.mu.Unlock()
	}
	if event != nil {
		return []vmbus.Event{*event}, nil
	}
	return nil, nil
}

func (s *session) Reset() error {
	s.closed = true
	s.finish(Entry{}, vmbus.ErrClosed)
	for {
		select {
		case r := <-s.device.queue:
			r.result <- result{err: vmbus.ErrClosed}
		default:
			goto drained
		}
	}
drained:
	s.device.mu.Lock()
	s.device.state.Active = false
	s.device.mu.Unlock()
	return nil
}
