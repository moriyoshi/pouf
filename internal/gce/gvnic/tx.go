// SPDX-License-Identifier: MIT OR Apache-2.0

package gvnic

// GQI descriptor reference: DPDK gVNIC base definitions, MIT:
// https://github.com/DPDK/dpdk/blob/main/drivers/net/gve/base/gve_desc.h

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
)

var (
	ErrQueue             = errors.New("invalid gVNIC queue operation")
	ErrDescriptor        = errors.New("invalid or unsupported gVNIC descriptor")
	ErrCompletionPending = errors.New("gVNIC completion pending")
)

// PacketSender accepts an entire frame exactly once or returns an error without
// accepting it. Calls must not reenter the serialized queue or its transport.
type PacketSender interface{ SendPacket(frame []byte) error }

// GQITxQueue processes host-memory GQI transmit descriptors backed by one
// registered page list or raw DMA addresses. Standard partial L4 checksums,
// path metadata and TCP segmentation are supported.
// Its owner serializes calls and must quiesce network callbacks before reset.
type GQITxQueue struct {
	mem               AdminMemory
	pages             *PageLists
	pageID            uint32
	generation        uint64
	ring, counter     uint64
	depth, head, tail uint32
	pending           uint32
	tso               *tsoWork
	closed            bool
	dmaAllowed        func(guestRange) bool
	queueID           uint32
	tsoTraced         bool
}

func NewGQITxQueue(mem AdminMemory, pages *PageLists, pageID uint32, ring, counter uint64, depth uint32) (*GQITxQueue, error) {
	if mem == nil || pages == nil || depth < 2 || depth > 4096 || depth&(depth-1) != 0 ||
		ring == 0 || ring&15 != 0 || ring > ^uint64(0)-uint64(depth)*16 ||
		counter == 0 || counter&3 != 0 || counter > ^uint64(0)-4 ||
		(ring < counter+4 && counter < ring+uint64(depth)*16) {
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
	return &GQITxQueue{mem: mem, pages: pages, pageID: pageID, generation: generation,
		ring: ring, counter: counter, depth: depth}, nil
}

func (q *GQITxQueue) packetSegments(address, length uint64) ([]Segment, error) {
	if q.pageID != RawAddressingID {
		return q.pages.Segments(q.pageID, address, length)
	}
	r := guestRange{address, length}
	if !r.valid(1) || r.overlaps(guestRange{q.ring, uint64(q.depth) * 16}) ||
		r.overlaps(guestRange{q.counter, 4}) || (q.dmaAllowed != nil && !q.dmaAllowed(r)) {
		return nil, ErrDescriptor
	}
	return []Segment{{Address: address, Length: length}}, nil
}

func (q *GQITxQueue) valid() bool { return !q.closed && q.generation == q.pages.generation }

// Doorbell advances the cumulative descriptor producer count. One entry is
// reserved to distinguish full from empty, including across 32-bit wraps.
func (q *GQITxQueue) Doorbell(tail uint32) error {
	if !q.valid() || tail-q.tail > q.depth-1-(q.tail-q.head) {
		return ErrQueue
	}
	q.tail = tail
	return nil
}

// Flush retries an accepted packet's completion without sending it again.
func (q *GQITxQueue) Flush() error {
	if !q.valid() {
		return ErrQueue
	}
	if q.pending == 0 {
		return nil
	}
	var value [4]byte
	binary.BigEndian.PutUint32(value[:], q.head+q.pending)
	if err := q.mem.WriteGuest(q.counter, value[:]); err != nil {
		return fmt.Errorf("publish gVNIC TX counter: %w", err)
	}
	q.head += q.pending
	q.pending = 0
	return nil
}

// Transmit processes at most one guest packet. For TSO, a backend may accept
// some segments before reporting backpressure; subsequent calls resume that
// packet without replay. sent is true once all segments have been accepted.
func (q *GQITxQueue) Transmit(sender PacketSender, maxFrame uint32) (sent bool, err error) {
	if !q.valid() || sender == nil || maxFrame == 0 || maxFrame > 65535 {
		return false, ErrQueue
	}
	if q.pending != 0 {
		return false, ErrCompletionPending
	}
	if q.tso != nil {
		return q.transmitTSO(sender)
	}
	available := q.tail - q.head
	if available == 0 {
		return false, nil
	}
	var first [16]byte
	if err := q.mem.ReadGuest(q.ring+uint64(q.head&(q.depth-1))*16, first[:]); err != nil {
		return false, fmt.Errorf("read gVNIC TX descriptor: %w", err)
	}
	count := uint32(first[3])
	total := uint32(binary.BigEndian.Uint16(first[4:6]))
	isTSO := first[0] == 0x11
	if (first[0] != 0 && first[0] != 1 && !isTSO) || count == 0 || count > 16 || count >= q.depth || total == 0 || (!isTSO && total > maxFrame) {
		if os.Getenv("POUF_GVE_TRACE") != "" {
			fmt.Fprintf(os.Stderr, "gve TX header %x available %d\n", first, available)
		}
		return false, ErrDescriptor
	}
	// The producer may publish a chain in multiple doorbell updates. Leave
	// the head and completion counter unchanged until every descriptor is
	// available. A later doorbell makes the same packet eligible for retry.
	if count > available {
		return false, nil
	}
	frame := make([]byte, 0, total)
	var tsoMSS uint16
	var tsoL3 uint8
	var tsoIPv6 bool
	tsoSeen := false
	for i := uint32(0); i < count; i++ {
		desc := first
		if i != 0 {
			if err := q.mem.ReadGuest(q.ring+uint64((q.head+i)&(q.depth-1))*16, desc[:]); err != nil {
				return false, fmt.Errorf("read gVNIC TX segment: %w", err)
			}
			if desc[0] == 0x30 && i == 1 && binary.BigEndian.Uint16(desc[2:4]) == 0 && binary.BigEndian.Uint64(desc[8:16]) == 0 {
				continue // path metadata does not contribute packet bytes
			}
			// TSO-specific fields in a reused standard segment are inactive.
			if (!isTSO && desc[0] != 0x20) || (isTSO && desc[0] != 0x20 && desc[0] != 0x22) {
				if os.Getenv("POUF_GVE_TRACE") != "" {
					fmt.Fprintf(os.Stderr, "gve TX segment %x\n", desc)
				}
				return false, ErrDescriptor
			}
			if isTSO {
				mss := binary.BigEndian.Uint16(desc[4:6])
				ipv6 := desc[0]&2 != 0
				if mss == 0 || (tsoSeen && (mss != tsoMSS || desc[1] != tsoL3 || ipv6 != tsoIPv6)) {
					return false, ErrDescriptor
				}
				tsoSeen, tsoMSS, tsoL3, tsoIPv6 = true, mss, desc[1], ipv6
			}
		}
		n := uint32(binary.BigEndian.Uint16(desc[6:8]))
		if n == 0 || n > total-uint32(len(frame)) {
			return false, ErrDescriptor
		}
		segments, err := q.packetSegments(binary.BigEndian.Uint64(desc[8:16]), uint64(n))
		if err != nil {
			return false, err
		}
		for _, segment := range segments {
			start := len(frame)
			frame = append(frame, make([]byte, int(segment.Length))...)
			if err := q.mem.ReadGuest(segment.Address, frame[start:]); err != nil {
				return false, fmt.Errorf("read gVNIC TX payload: %w", err)
			}
		}
	}
	if uint32(len(frame)) != total {
		return false, ErrDescriptor
	}
	if isTSO {
		if !tsoSeen {
			return false, ErrDescriptor
		}
		work, err := newTSOWork(frame, count, int(tsoL3)*2, int(first[2])*2, int(first[1])*2, int(tsoMSS), tsoIPv6, int(maxFrame))
		if err != nil {
			return false, err
		}
		match := os.Getenv("POUF_GVE_TRACE_TSO_MATCH")
		if !q.tsoTraced && os.Getenv("POUF_GVE_TRACE_TSO") != "" && len(match) <= 256 && (match == "" || bytes.Contains(frame, []byte(match))) {
			fmt.Fprintf(os.Stderr, "pouf gve TSO queue=%d bytes=%d mss=%d\n", q.queueID, len(frame), tsoMSS)
			q.tsoTraced = true
		}
		q.tso = work
		return q.transmitTSO(sender)
	}
	if first[0]&1 != 0 {
		start, field := int(first[2])*2, int(first[2])*2+int(first[1])*2
		if start >= len(frame) || field < start || field+2 > len(frame) {
			return false, ErrDescriptor
		}
		// The guest supplies the pseudo-header seed in the checksum field.
		// Sum the transport payload including that seed, then replace it.
		var sum uint32
		for i := start; i < len(frame); i += 2 {
			word := uint16(frame[i]) << 8
			if i+1 < len(frame) {
				word |= uint16(frame[i+1])
			}
			sum += uint32(word)
		}
		for sum>>16 != 0 {
			sum = (sum & 0xffff) + (sum >> 16)
		}
		checksum := ^uint16(sum)
		if checksum == 0 {
			checksum = 0xffff
		}
		binary.BigEndian.PutUint16(frame[field:field+2], checksum)
	}
	if err := sender.SendPacket(frame); err != nil {
		return false, err
	}
	q.pending = count
	return true, q.Flush()
}

// Close releases the page-list reference only after all accepted packets have
// published their completions. Reset must quiesce and discard the queue instead.
func (q *GQITxQueue) Close() error {
	if !q.valid() {
		return ErrQueue
	}
	if q.pending != 0 || q.tso != nil {
		return ErrCompletionPending
	}
	if q.pageID != RawAddressingID {
		q.pages.release(q.pageID, q.generation)
	}
	q.closed = true
	return nil
}
