// SPDX-License-Identifier: MIT OR Apache-2.0

package vmbus

import (
	"bytes"
	"errors"
	"fmt"
	"time"
)

const heartbeatType = "57164f39-9115-4e78-ab55-382f3bd5422d"
const heartbeatExpiredLimit = 32

var (
	ErrHeartbeatProtocol = errors.New("invalid Hyper-V heartbeat response")
	ErrHeartbeatTimeout  = errors.New("Hyper-V heartbeat response deadline exceeded")
)

type HeartbeatSnapshot struct {
	State                 string
	ChannelGeneration     uint64
	Negotiated, Alive     bool
	RequestsSent, Replies uint64
	LastSequence          uint64
	LastReply, Deadline   time.Time
	Error                 string
}
type heartbeatRequest struct {
	kind         uint16
	id, sequence uint64
	deadline     time.Time
}
type heartbeat struct {
	channel           uint32
	interval, timeout time.Duration
	state             HeartbeatSnapshot
	pending           *heartbeatRequest
	expired           map[uint64]heartbeatRequest
	nextID            uint64
	next              time.Time
}

func (h *heartbeat) disconnected() {
	h.state = HeartbeatSnapshot{State: "closed"}
	h.pending = nil
	h.expired = nil
	h.next = time.Time{}
	// Keep IDs unique across channel close/reopen, including reused open IDs.
}
func (h *heartbeat) fail(err error) error {
	h.state.State = "failed"
	h.state.Alive = false
	h.state.Error = err.Error()
	return err
}
func icRequest(kind uint16, id uint64, sequence uint64) Packet {
	size := 16
	if kind == 1 {
		size = 40
	}
	data := make([]byte, 28+size)
	le.PutUint32(data[4:], uint32(20+size))
	le.PutUint16(data[8:], 3) // IC framework 3.0
	le.PutUint16(data[12:], kind)
	le.PutUint16(data[14:], 3) // heartbeat service 3.0
	le.PutUint16(data[18:], uint16(size))
	data[24] = byte(id)
	data[25] = 3 // TRANSACTION | REQUEST
	if kind == 0 {
		le.PutUint16(data[28:], 1)
		le.PutUint16(data[30:], 1)
		le.PutUint16(data[36:], 3)
		le.PutUint16(data[40:], 3)
	} else {
		le.PutUint64(data[28:], sequence)
	}
	return Packet{Type: PacketInband, TransactionID: id, Data: data}
}

// accept validates both framing layers, request identifiers, selected versions
// and the guest-incremented sequence. The guest must actually reply.
func validateHeartbeatReply(p Packet, req *heartbeatRequest) error {
	d := p.Data
	if req == nil || p.Type != PacketInband || p.Flags != 0 || p.TransactionID != req.id || len(d) < 28 || len(d) > 72 {
		return ErrHeartbeatProtocol
	}
	size := int(le.Uint16(d[18:]))
	length := 28 + size
	if le.Uint32(d) != 0 || le.Uint32(d[4:]) != uint32(20+size) ||
		length > len(d) || (length+7)&^7 != len(d) || !zero(d[length:]) ||
		le.Uint16(d[8:]) != 3 || le.Uint16(d[10:]) != 0 ||
		le.Uint16(d[12:]) != req.kind || le.Uint16(d[14:]) != 3 || le.Uint16(d[16:]) != 0 ||
		le.Uint32(d[20:]) != 0 || d[24] != byte(req.id) || d[25] != 5 || !zero(d[26:28]) {
		return ErrHeartbeatProtocol
	}
	switch req.kind {
	case 0:
		if size != 16 || le.Uint16(d[28:]) != 1 || le.Uint16(d[30:]) != 1 || !zero(d[32:36]) ||
			le.Uint16(d[36:]) != 3 || le.Uint16(d[38:]) != 0 || le.Uint16(d[40:]) != 3 || le.Uint16(d[42:]) != 0 {
			return ErrHeartbeatProtocol
		}
	case 1:
		if size != 40 || le.Uint64(d[28:]) != req.sequence+1 || !zero(d[36:68]) {
			return ErrHeartbeatProtocol
		}
	default:
		return ErrHeartbeatProtocol
	}
	return nil
}

func (h *heartbeat) accept(p Packet, now time.Time) error {
	req := h.pending
	if err := validateHeartbeatReply(p, req); err != nil {
		return err
	}
	if req.kind == 0 {
		h.state.Negotiated = true
		h.state.State = "ready"
		h.next = now
	} else {
		h.state.Replies++
		h.state.LastSequence = req.sequence + 1
		h.state.LastReply = now
		h.state.Alive = true
		h.state.Error = ""
		h.state.State = "ready"
		h.next = now.Add(h.interval)
	}
	h.pending = nil
	h.state.Deadline = time.Time{}
	return nil
}
func zero(p []byte) bool { return bytes.Count(p, []byte{0}) == len(p) }

// step is called only by the serialized adapter. It emits at most one distinct
// event (this channel's target VP/SINT/flag), even if several reads free space.
func (h *heartbeat) step(bus HeartbeatTransport, now time.Time, emit func(*Event)) error {
	info, err := bus.Channel(h.channel)
	if err != nil {
		return h.fail(err)
	}
	if !info.Open || info.Rescinded || info.Released {
		h.disconnected()
		return nil
	}
	if info.Generation != h.state.ChannelGeneration {
		h.disconnected()
		h.state.ChannelGeneration = info.Generation
		h.state.State = "opening"
	}
	if h.state.Error != "" && h.state.Error != ErrHeartbeatTimeout.Error() {
		return errors.New(h.state.Error)
	}
	if h.pending != nil && !now.Before(h.pending.deadline) {
		if h.expired == nil {
			h.expired = make(map[uint64]heartbeatRequest)
		}
		h.expired[h.pending.id] = *h.pending
		h.pending = nil
		h.state.Deadline = time.Time{}
		h.next = now
		return h.fail(ErrHeartbeatTimeout)
	}
	for range 16 {
		packet, event, err := bus.Receive(h.channel)
		emit(event)
		if errors.Is(err, ErrEmpty) {
			break
		}
		if err != nil {
			return h.fail(err)
		}
		if old, ok := h.expired[packet.TransactionID]; ok {
			if err = validateHeartbeatReply(packet, &old); err != nil {
				return h.fail(err)
			}
			// An overdue reply cannot prove current liveness or negotiate on
			// behalf of a newer request. Retire it only after validation.
			delete(h.expired, packet.TransactionID)
			continue
		}
		if err = h.accept(packet, now); err != nil {
			return h.fail(err)
		}
	}
	if h.pending != nil || len(h.expired) >= heartbeatExpiredLimit || now.Before(h.next) {
		return nil
	}
	if h.nextID == ^uint64(0) {
		return h.fail(fmt.Errorf("heartbeat request ID exhausted"))
	}
	id := h.nextID + 1
	kind := uint16(0)
	sequence := uint64(0)
	if h.state.Negotiated {
		kind = 1
		sequence = h.state.LastSequence
	}
	packet := icRequest(kind, id, sequence)
	event, err := bus.Send(h.channel, packet)
	if errors.Is(err, ErrFull) {
		return nil
	} // No request/deadline was committed.
	if err != nil {
		return h.fail(err)
	} // Other errors may occur after commit.
	emit(event)
	h.nextID = id
	h.pending = &heartbeatRequest{kind: kind, id: id, sequence: sequence, deadline: now.Add(h.timeout)}
	h.state.RequestsSent++
	h.state.Deadline = h.pending.deadline
	if kind == 0 {
		h.state.State = "negotiating"
	} else {
		h.state.State = "waiting"
	}
	return nil
}
