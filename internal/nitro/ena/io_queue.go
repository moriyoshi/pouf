// SPDX-License-Identifier: MIT OR Apache-2.0

package ena

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
)

var (
	ErrNoReceiveBuffer   = errors.New("ENA receive queue has no owned buffer")
	ErrCompletionPending = errors.New("ENA completion must be retried")
)

// PacketSender must either accept the complete frame exactly once or return an
// error without accepting it. Calls and queue state must be serialized.
type PacketSender interface{ SendPacket([]byte) error }

type pendingCompletion struct {
	bytes    []byte
	consumed uint16
	rx       *pendingReceive
}

type pendingReceive struct {
	packet                     []byte
	buffers                    []PacketBuffer
	lengths                    []int
	hash                       uint32
	status                     uint32
	written, offset, completed int
}

// IOQueue is one experimental host-memory queue pair. The transport owns
// memory mapping, event notification, serialization, and reset coordination.
type IOQueue struct {
	mem            AdminMemory
	sq             *Ring
	sqBase, cqBase uint64
	cqSize         uint16
	queueID        uint16
	tx             bool
	completed      uint16
	pending        *pendingCompletion
	txMeta         txMetadata
	txMetaValid    bool
	tso            *txTSO
	tsoTraced      bool
	rxOffloads     uint32
	stats          *basicStats
	occupied       func(uint64, uint64) bool
}

// NewIOQueue accepts basic TX or RX completions. SQ and CQ have equal depths;
// submission rings are page-aligned and completion rings are entry-aligned.
// Queue creation must not be advertised until the transport supports them.
func NewIOQueue(mem AdminMemory, depth uint16, sqBase, cqBase uint64, cqSize, queueID uint16, tx bool) (*IOQueue, error) {
	ring, err := NewRing(depth)
	if err != nil {
		return nil, err
	}
	if mem == nil || (tx && cqSize != 8 && cqSize != 16) || (!tx && cqSize != 16 && cqSize != 32) {
		return nil, ErrQueueConfig
	}
	sqBytes, cqBytes := uint64(depth)*PacketDescriptorSize, uint64(depth)*uint64(cqSize)
	valid := func(base, size, alignment uint64) bool {
		return base != 0 && base&(alignment-1) == 0 && base < 1<<48 && size <= (1<<48)-base
	}
	if !valid(sqBase, sqBytes, 4096) || !valid(cqBase, cqBytes, uint64(cqSize)) ||
		(sqBase < cqBase+cqBytes && cqBase < sqBase+sqBytes) {
		return nil, ErrQueueConfig
	}
	return &IOQueue{mem: mem, sq: ring, sqBase: sqBase, cqBase: cqBase, cqSize: cqSize, queueID: queueID, tx: tx}, nil
}

func (q *IOQueue) Doorbell(tail uint16) error { return q.sq.Submit(tail) }

// Flush publishes a previously prepared completion. The memory provider
// must make the phase visible only after all other completion bytes.
func (q *IOQueue) Flush() error {
	if q.pending == nil {
		return nil
	}
	if q.pending.rx != nil {
		return q.flushReceive()
	}
	index := q.completed & (q.sq.depth - 1)
	if err := publishCompletion(q.mem, q.cqBase+uint64(index)*uint64(q.cqSize), q.pending.bytes); err != nil {
		return fmt.Errorf("write ENA I/O completion: %w", err)
	}
	for i := uint16(0); i < q.pending.consumed; i++ {
		q.sq.Consume()
	}
	q.completed++
	q.pending = nil
	return nil
}

// Transmit processes at most one guest packet. Partially accepted TSO packets
// retain their progress across backpressure; completion faults use Flush.
func (q *IOQueue) Transmit(sender PacketSender, maxPacket int) (bool, error) {
	if !q.tx || sender == nil || maxPacket < 1 || maxPacket > 65535 {
		return false, ErrQueueConfig
	}
	if q.pending != nil {
		return false, ErrCompletionPending
	}
	if q.tso != nil {
		return q.transmitTSO(sender)
	}
	count := int(uint16(q.sq.tail - q.sq.head))
	if count == 0 {
		return false, nil
	}
	if count > 32 {
		count = 32
	}
	descs := make([][]byte, 0, count)
	phases := make([]bool, 0, count)
	var metadata txMetadata
	hasMetadata := false
	consumed := 0
	for i := 0; i < count; i++ {
		counter := q.sq.head + uint16(i)
		index := counter & (q.sq.depth - 1)
		phase := counter&q.sq.depth == 0
		raw := make([]byte, PacketDescriptorSize)
		if err := q.mem.ReadGuest(q.sqBase+uint64(index)*PacketDescriptorSize, raw); err != nil {
			return false, fmt.Errorf("read ENA TX descriptor: %w", err)
		}
		if binary.LittleEndian.Uint32(raw[:4])&(1<<23) != 0 {
			if i != 0 {
				return false, ErrPacketDescriptor
			}
			var err error
			metadata, err = parseTXMetadata(raw, phase)
			if errors.Is(err, ErrPacketPhase) {
				return false, nil
			}
			if err != nil {
				return false, err
			}
			hasMetadata = true
			consumed++
			continue
		}
		part, err := ParseTransmit(raw, phase)
		if errors.Is(err, ErrPacketPhase) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		descs, phases = append(descs, raw), append(phases, phase)
		consumed++
		if part.Last {
			break
		}
	}
	if len(descs) == 0 {
		return false, nil
	}
	last, err := ParseTransmit(descs[len(descs)-1], phases[len(phases)-1])
	if err != nil {
		return false, err
	}
	if !last.Last {
		if consumed == 32 || consumed == int(q.sq.depth) {
			return false, ErrPacketDescriptor
		}
		return false, nil
	}
	first, err := ParseTransmit(descs[0], phases[0])
	if err != nil {
		return false, err
	}
	maxInput := maxPacket
	if first.TSO {
		maxInput = 65535
	}
	packet, requestID, err := readTransmit(q.mem, descs, phases, maxInput, hasMetadata)
	if err != nil {
		return false, err
	}
	if first.L3Checksum || first.L4Checksum {
		if !hasMetadata {
			if !q.txMetaValid {
				return false, ErrPacketDescriptor
			}
			metadata = q.txMeta
		}
		if !first.TSO {
			if err := applyTXChecksum(packet, first, metadata); err != nil {
				return false, err
			}
		}
	}
	if first.TSO {
		work, err := newTXTSO(packet, first, metadata, hasMetadata && metadata.store, requestID, uint16(consumed), maxPacket)
		if err != nil {
			return false, err
		}
		match := os.Getenv("POUF_ENA_TRACE_TSO_MATCH")
		if !q.tsoTraced && os.Getenv("POUF_ENA_TRACE_TSO") != "" && len(match) <= 256 && (match == "" || bytes.Contains(packet, []byte(match))) {
			var ecn byte
			if work.ipv6 {
				ecn = (packet[work.l3+1] >> 4) & 3
			} else {
				ecn = packet[work.l3+1] & 3
			}
			fmt.Fprintf(os.Stderr, "pouf ena TSO queue=%d bytes=%d mss=%d ecn=%d tcp_flags=%02x\n", q.queueID, len(packet), work.mss, ecn, packet[work.l4+13])
			q.tsoTraced = true
		}
		q.tso = work
		return q.transmitTSO(sender)
	}
	if len(packet) < ethernetHeaderSize {
		// No transport can carry a chain shorter than an Ethernet header.
		// Complete it as a TX drop, identically for every transport, so a
		// guest runt neither fails the doorbell nor stalls the queue.
		if q.stats != nil {
			q.stats.txDrops++
		}
	} else {
		if err := sender.SendPacket(packet); err != nil {
			return false, err
		}
		if q.stats != nil {
			q.stats.txPackets++
			q.stats.txBytes += uint64(len(packet))
		}
	}
	if hasMetadata && metadata.store {
		q.txMeta, q.txMetaValid = metadata, true
	}
	phase := q.completed&q.sq.depth == 0
	cqe := TransmitCompletion(requestID, q.queueID, q.sq.head+uint16(consumed), phase)
	data := make([]byte, q.cqSize)
	copy(data, cqe[:])
	q.pending = &pendingCompletion{bytes: data, consumed: uint16(consumed)}
	if err := q.Flush(); err != nil {
		return true, err
	}
	return true, nil
}

// Receive accepts a packet into one or more posted buffers. On a DMA fault,
// Flush resumes the accepted packet without replaying published completions.
func (q *IOQueue) Receive(packet []byte) error { return q.receiveWithHash(packet, 0) }

func (q *IOQueue) receiveWithHash(packet []byte, hash uint32) error {
	if q.tx {
		return ErrQueueConfig
	}
	if q.pending != nil {
		return ErrCompletionPending
	}
	if len(packet) == 0 || len(packet) > 65535 {
		return ErrPacketDescriptor
	}
	available := int(uint16(q.sq.tail - q.sq.head))
	if available > 32 {
		available = 32
	}
	p := &pendingReceive{packet: append([]byte(nil), packet...), hash: hash, status: receiveChecksumStatus(packet, q.rxOffloads)}
	remaining := len(packet)
	for i := 0; i < available && remaining > 0; i++ {
		counter := q.sq.head + uint16(i)
		index, phase := counter&(q.sq.depth-1), counter&q.sq.depth == 0
		var raw [PacketDescriptorSize]byte
		if err := q.mem.ReadGuest(q.sqBase+uint64(index)*PacketDescriptorSize, raw[:]); err != nil {
			return fmt.Errorf("read ENA RX descriptor: %w", err)
		}
		buffer, err := ReceiveBuffer(raw[:], phase)
		if errors.Is(err, ErrPacketPhase) {
			return ErrNoReceiveBuffer
		}
		if err != nil {
			return err
		}
		length := min(remaining, int(buffer.Length))
		end := buffer.Address + uint64(length)
		sqEnd := q.sqBase + uint64(q.sq.depth)*PacketDescriptorSize
		cqEnd := q.cqBase + uint64(q.sq.depth)*uint64(q.cqSize)
		if (buffer.Address < sqEnd && q.sqBase < end) || (buffer.Address < cqEnd && q.cqBase < end) ||
			(q.occupied != nil && q.occupied(buffer.Address, uint64(length))) {
			return ErrPacketDescriptor
		}
		for j, old := range p.buffers {
			if buffer.Address < old.Address+uint64(p.lengths[j]) && old.Address < end {
				return ErrPacketDescriptor
			}
		}
		p.buffers = append(p.buffers, buffer)
		p.lengths = append(p.lengths, length)
		remaining -= length
	}
	if remaining != 0 {
		return ErrNoReceiveBuffer
	}
	q.pending = &pendingCompletion{rx: p}
	if q.stats != nil {
		q.stats.rxPackets++
		q.stats.rxBytes += uint64(len(packet))
	}
	return q.Flush()
}

func (q *IOQueue) flushReceive() error {
	p := q.pending.rx
	for p.written < len(p.buffers) {
		length := p.lengths[p.written]
		if err := q.mem.WriteGuest(p.buffers[p.written].Address, p.packet[p.offset:p.offset+length]); err != nil {
			return fmt.Errorf("write ENA RX payload: %w", err)
		}
		p.offset += length
		p.written++
	}
	for p.completed < len(p.buffers) {
		i := p.completed
		cqe, err := ReceiveCompletion(p.buffers[i], p.lengths[i], q.queueID, q.completed&q.sq.depth == 0)
		if err != nil {
			return err
		}
		status := binary.LittleEndian.Uint32(cqe[:4]) &^ (1<<26 | 1<<27)
		if i == 0 {
			status |= 1 << 26
		}
		if i+1 == len(p.buffers) {
			status |= 1<<27 | p.status
			if q.rxOffloads&8 != 0 {
				binary.LittleEndian.PutUint32(cqe[8:12], p.hash)
			}
		}
		binary.LittleEndian.PutUint32(cqe[:4], status)
		data := make([]byte, q.cqSize)
		copy(data, cqe[:])
		index := q.completed & (q.sq.depth - 1)
		if err := publishCompletion(q.mem, q.cqBase+uint64(index)*uint64(q.cqSize), data); err != nil {
			return fmt.Errorf("write ENA RX completion: %w", err)
		}
		q.sq.Consume()
		q.completed++
		p.completed++
	}
	q.pending = nil
	return nil
}

// Reset drops pending device work. A packet already accepted by the backend
// cannot be recalled; callers must quiesce the backend before resetting.
func (q *IOQueue) Reset() {
	q.sq.Reset()
	q.completed, q.pending = 0, nil
	q.txMeta, q.txMetaValid = txMetadata{}, false
	q.tso = nil
}
