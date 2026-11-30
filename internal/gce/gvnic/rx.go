// SPDX-License-Identifier: MIT OR Apache-2.0

package gvnic

// GQI receive descriptors are defined by DPDK's MIT-licensed gVNIC interface:
// https://github.com/DPDK/dpdk/blob/main/drivers/net/gve/base/gve_desc.h

import (
	"encoding/binary"
	"errors"
	"fmt"
)

var ErrNoReceiveBuffer = errors.New("gVNIC receive queue has no buffer")

// GQIRxQueue receives frames into page-list buffers or raw DMA buffers.
// The owner serializes calls and rejects DMA to other active device structures.
// Validated packets can carry a partial receive checksum.
type GQIRxQueue struct {
	mem                AdminMemory
	pages              *PageLists
	pageID             uint32
	generation         uint64
	descriptors, slots uint64
	depth, head, tail  uint32
	bufferSize         uint16
	sequence           uint16
	pending            *rxPending
	closed             bool
	dmaAllowed         func(guestRange) bool
}

// rxPending owns the packet snapshot until every fragment is published. Payload
// writes precede all completions; completed fragments are never published twice.
type rxPending struct {
	packet                                         []byte
	fragments                                      []rxFragment
	fragment, segment, offset, prepared, completed int
	hash                                           uint32
	flags                                          uint16
	checksum                                       uint16
}

type rxFragment struct {
	segments []Segment
	length   int
}

func NewGQIRxQueue(mem AdminMemory, pages *PageLists, pageID uint32, descriptors, slots uint64, depth uint32, bufferSize uint16) (*GQIRxQueue, error) {
	if mem == nil || pages == nil || depth < 2 || depth > 4096 || depth&(depth-1) != 0 || bufferSize < 64 ||
		descriptors == 0 || descriptors&63 != 0 || descriptors > ^uint64(0)-uint64(depth)*64 ||
		slots == 0 || slots&7 != 0 || slots > ^uint64(0)-uint64(depth)*8 ||
		(descriptors < slots+uint64(depth)*8 && slots < descriptors+uint64(depth)*64) {
		return nil, ErrQueue
	}
	generation := pages.generation
	if pageID != RawAddressingID {
		var err error
		generation, err = pages.acquire(pageID)
		if err != nil {
			return nil, err
		}
	}
	return &GQIRxQueue{mem: mem, pages: pages, pageID: pageID, generation: generation,
		descriptors: descriptors, slots: slots, depth: depth, bufferSize: bufferSize, sequence: 1}, nil
}

func (q *GQIRxQueue) valid() bool { return !q.closed && q.generation == q.pages.generation }

func (q *GQIRxQueue) Doorbell(tail uint32) error {
	// GQI RX uses cumulative counters and can post every slot in the ring.
	if !q.valid() || tail-q.tail > q.depth-(q.tail-q.head) {
		return ErrQueue
	}
	q.tail = tail
	return nil
}

// Flush resumes an accepted packet without replaying already published
// descriptors. Each completion's length and flags are submitted together;
// the memory backend must provide suitable publication semantics.
func (q *GQIRxQueue) Flush() error {
	if !q.valid() {
		return ErrQueue
	}
	p := q.pending
	if p == nil {
		return nil
	}
	for p.fragment < len(p.fragments) {
		frag := p.fragments[p.fragment]
		for p.segment < len(frag.segments) {
			seg := frag.segments[p.segment]
			n := int(seg.Length)
			if err := q.mem.WriteGuest(seg.Address, p.packet[p.offset:p.offset+n]); err != nil {
				return fmt.Errorf("write gVNIC RX payload: %w", err)
			}
			p.offset += n
			p.segment++
		}
		p.fragment++
		p.segment = 0
	}
	// Prepare every descriptor before exposing any fragment. The guest may
	// immediately follow a continuation, so publish the chain in reverse:
	// seeing its first fragment implies that all later fragments are ready.
	for p.prepared < len(p.fragments) {
		i := p.prepared
		var desc [60]byte
		if i == 0 {
			binary.BigEndian.PutUint32(desc[48:52], p.hash)
			binary.BigEndian.PutUint16(desc[58:60], p.checksum)
		}
		addr := q.descriptors + uint64((q.head+uint32(i))&(q.depth-1))*64
		if err := q.mem.WriteGuest(addr, desc[:]); err != nil {
			return fmt.Errorf("write gVNIC RX descriptor: %w", err)
		}
		p.prepared++
	}
	for p.completed < len(p.fragments) {
		i := len(p.fragments) - 1 - p.completed
		var completion [4]byte
		binary.BigEndian.PutUint16(completion[:2], uint16(p.fragments[i].length))
		flags := uint16((int(q.sequence)-1+i)%7 + 1)
		if i == 0 {
			flags |= p.flags
		}
		if i+1 < len(p.fragments) {
			flags |= 1 << 13
		}
		binary.BigEndian.PutUint16(completion[2:], flags)
		addr := q.descriptors + uint64((q.head+uint32(i))&(q.depth-1))*64
		if err := q.mem.WriteGuest(addr+60, completion[:]); err != nil {
			return fmt.Errorf("publish gVNIC RX descriptor: %w", err)
		}
		p.completed++
	}
	q.head += uint32(len(p.fragments))
	q.sequence = uint16((int(q.sequence)-1+len(p.fragments))%7 + 1)
	q.pending = nil
	return nil
}

// Receive validates every buffer before accepting a frame. Once accepted, the
// caller must use Flush after a DMA fault and must not submit the frame again.
func (q *GQIRxQueue) Receive(frame []byte) (accepted bool, err error) {
	return q.receiveWithRSS(frame, 0, 0)
}

func (q *GQIRxQueue) receiveWithRSS(frame []byte, hash uint32, flags uint16) (accepted bool, err error) {
	if !q.valid() {
		return false, ErrQueue
	}
	if q.pending != nil {
		return false, ErrCompletionPending
	}
	if len(frame) == 0 || len(frame) > 65535 {
		return false, ErrDescriptor
	}
	total := len(frame) + 2
	count := (total + int(q.bufferSize) - 1) / int(q.bufferSize)
	if count > int(q.depth) {
		return false, ErrDescriptor
	}
	if uint32(count) > q.tail-q.head {
		return false, ErrNoReceiveBuffer
	}
	p := &rxPending{packet: make([]byte, total), fragments: make([]rxFragment, 0, count), hash: hash, flags: flags}
	copy(p.packet[2:], frame)
	p.checksum = receiveChecksum(frame)
	var occupied []Segment
	remaining := total
	for i := 0; i < count; i++ {
		var slot [8]byte
		index := (q.head + uint32(i)) & (q.depth - 1)
		if err := q.mem.ReadGuest(q.slots+uint64(index)*8, slot[:]); err != nil {
			return false, fmt.Errorf("read gVNIC RX slot: %w", err)
		}
		length := min(remaining, int(q.bufferSize))
		address := binary.BigEndian.Uint64(slot[:])
		var segments []Segment
		var err error
		if q.pageID == RawAddressingID {
			r := guestRange{address, uint64(length)}
			if !r.valid(1) || (q.dmaAllowed != nil && !q.dmaAllowed(r)) {
				return false, ErrDescriptor
			}
			segments = []Segment{{Address: address, Length: uint64(length)}}
		} else {
			segments, err = q.pages.Segments(q.pageID, address, uint64(length))
		}
		if err != nil {
			return false, err
		}
		for _, segment := range segments {
			end := segment.Address + segment.Length
			if (segment.Address < q.descriptors+uint64(q.depth)*64 && q.descriptors < end) ||
				(segment.Address < q.slots+uint64(q.depth)*8 && q.slots < end) {
				return false, ErrDescriptor
			}
			for _, old := range occupied {
				if segment.Address < old.Address+old.Length && old.Address < end {
					return false, ErrDescriptor
				}
			}
			occupied = append(occupied, segment)
		}
		p.fragments = append(p.fragments, rxFragment{segments: segments, length: length})
		remaining -= length
	}
	q.pending = p
	return true, q.Flush()
}

func (q *GQIRxQueue) Close() error {
	if !q.valid() {
		return ErrQueue
	}
	if q.pending != nil {
		return ErrCompletionPending
	}
	if q.pageID != RawAddressingID {
		q.pages.release(q.pageID, q.generation)
	}
	q.closed = true
	return nil
}
