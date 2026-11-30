// SPDX-License-Identifier: MIT OR Apache-2.0

package gvnic

// Interrupt flags: DPDK gVNIC base definitions, MIT:
// https://github.com/DPDK/dpdk/blob/main/drivers/net/gve/base/gve_desc.h

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"os"
)

const (
	IRQACK   uint32 = 1 << 31
	IRQMask  uint32 = 1 << 30
	IRQEvent uint32 = 1 << 29
)

type InterruptSink interface{ Notify(vector uint32) }

// ErrNoTXQueue identifies the benign period before queue creation or after
// teardown. It also matches ErrQueue for existing callers.
var ErrNoTXQueue = fmt.Errorf("no active gVNIC TX queue: %w", ErrQueue)

// ErrNoRXQueue identifies a frame arriving before receive queues are created
// or after teardown. It also matches ErrQueue for existing callers.
var ErrNoRXQueue = fmt.Errorf("no active gVNIC RX queue: %w", ErrQueue)

func (m *GQIManager) TXCompletionPending() bool {
	for i := range m.tx {
		if m.tx[i].queue != nil && m.tx[i].queue.pending != 0 {
			return true
		}
	}
	return false
}
func (m *GQIManager) BindInterrupts(sink InterruptSink) error {
	if sink == nil || m.interrupts != nil {
		return ErrQueue
	}
	m.interrupts = sink
	for i := range m.irqArmed {
		m.deliver(uint32(i))
	}
	return nil
}
func (m *GQIManager) InterruptDoorbell(index, value uint32) error {
	if _, ok := m.IRQVector(index); !ok {
		return ErrQueue
	}
	switch value {
	case IRQMask:
		m.irqArmed[index] = false
	case 0, IRQACK | IRQEvent:
		m.irqArmed[index] = true
		m.deliver(index)
	default:
		return ErrQueue
	}
	return nil
}
func (m *GQIManager) deliver(index uint32) {
	vector, ok := m.IRQVector(index)
	if !ok || !m.irqArmed[index] || m.interrupts == nil {
		return
	}
	pending := false
	for i := range m.tx {
		if m.tx[i].queue != nil && m.tx[i].vector == vector && m.tx[i].pending {
			m.tx[i].pending = false
			pending = true
		}
		if m.rx[i].queue != nil && m.rx[i].vector == vector && m.rx[i].pending {
			m.rx[i].pending = false
			pending = true
		}
	}
	if pending {
		m.irqArmed[index] = false
		m.interrupts.Notify(vector)
	}
}
func (m *GQIManager) notifyTX(id uint32) {
	if m.tx[id].queue == nil || m.resources == nil {
		return
	}
	m.tx[id].pending = true
	m.deliver(m.tx[id].vector - m.resources.msixBase)
}
func (m *GQIManager) notifyRX(id uint32) {
	if m.rx[id].queue == nil || m.resources == nil {
		return
	}
	m.rx[id].pending = true
	m.deliver(m.rx[id].vector - m.resources.msixBase)
}

// IsInterruptDoorbell distinguishes the dynamically assigned BAR indices.
func (m *GQIManager) IsInterruptDoorbell(index uint32) bool { return index < 2*m.queueLimit() }

func (m *GQIManager) QueueDoorbell(index, tail uint32, sender PacketSender) error {
	for id := uint32(0); id < m.queueLimit(); id++ {
		if index == m.txDoorbell(id) {
			q := m.tx[id].queue
			if q == nil || sender == nil {
				return ErrQueue
			}
			if err := q.Doorbell(tail); err != nil {
				return err
			}
			return m.pumpTX(id, sender)
		}
		if index == m.rxDoorbell(id) {
			q := m.rx[id].queue
			if q == nil {
				return ErrQueue
			}
			return q.Doorbell(tail)
		}
	}
	return ErrQueue
}

// Track backend acceptance separately from packet completion: a TSO packet
// can send several segments and then hit backpressure before it completes.
type trackedSender struct {
	sender PacketSender
	sent   bool
	state  *txState
	queue  uint32
}

// queuePacketSender lets a transport account for the originating queue.
// Acceptance and error semantics are the same as PacketSender.
type queuePacketSender interface {
	SendPacketOnQueue(uint32, []byte) error
}

func (s *trackedSender) SendPacket(frame []byte) error {
	var err error
	if sender, ok := s.sender.(queuePacketSender); ok {
		err = sender.SendPacketOnQueue(s.queue, frame)
	} else {
		err = s.sender.SendPacket(frame)
	}
	if err != nil {
		if os.Getenv("POUF_GVE_TRACE") != "" && !s.state.sendBlocked {
			s.state.sendBlocked = true
			s.state.blockedFrame = sha256.Sum256(frame)
			fmt.Fprintf(os.Stderr, "gve TX queue %d send rejected\n", s.queue)
		}
		return err
	}
	if s.state.sendBlocked {
		if sha256.Sum256(frame) == s.state.blockedFrame {
			fmt.Fprintf(os.Stderr, "gve TX queue %d rejected frame accepted on retry\n", s.queue)
		} else {
			fmt.Fprintf(os.Stderr, "gve TX queue %d retry frame changed\n", s.queue)
		}
		s.state.sendBlocked = false
		s.state.blockedFrame = [32]byte{}
	}
	s.sent = true
	return nil
}

func (m *GQIManager) pumpTX(id uint32, sender PacketSender) error {
	q := m.tx[id].queue
	if q == nil || sender == nil {
		return ErrQueue
	}
	if q.pending != 0 {
		if err := q.Flush(); err != nil {
			return err
		}
		m.notifyTX(id)
	}
	for i := uint32(0); i < q.depth; i++ {
		tracked := &trackedSender{sender: sender, state: &m.tx[id], queue: id}
		sent, err := q.Transmit(tracked, m.frameLimit())
		if tracked.sent {
			m.nextTX = (id + 1) % m.queueLimit()
		}
		if sent && err == nil {
			m.notifyTX(id)
		}
		if err != nil {
			return err
		}
		if !sent {
			break
		}
	}
	return nil
}
func (m *GQIManager) PumpTX(sender PacketSender) error {
	if sender == nil {
		return ErrQueue
	}
	found := false
	start := m.nextTX
	for offset := uint32(0); offset < m.queueLimit(); offset++ {
		id := (start + offset) % m.queueLimit()
		if m.tx[id].queue == nil {
			continue
		}
		found = true
		if err := m.pumpTX(id, sender); err != nil {
			return err
		}
	}
	if !found {
		return ErrNoTXQueue
	}
	return nil
}

// flowHash supplies stable default steering before RSS is configured.
func flowHash(frame []byte) uint32 {
	h := fnv.New32a()
	if len(frame) < 14 {
		_, _ = h.Write(frame)
		return h.Sum32()
	}
	typ, off := binary.BigEndian.Uint16(frame[12:14]), 14
	for n := 0; (typ == 0x8100 || typ == 0x88a8) && n < 2 && off+4 <= len(frame); n++ {
		typ = binary.BigEndian.Uint16(frame[off+2:])
		off += 4
	}
	switch {
	case typ == 0x0800 && off+20 <= len(frame) && frame[off]>>4 == 4:
		header := int(frame[off]&15) * 4
		if header < 20 || off+header > len(frame) {
			break
		}
		_, _ = h.Write(frame[off+12 : off+20])
		_, _ = h.Write(frame[off+9 : off+10])
		if binary.BigEndian.Uint16(frame[off+6:])&0x3fff == 0 && (frame[off+9] == 6 || frame[off+9] == 17) && off+header+4 <= len(frame) {
			_, _ = h.Write(frame[off+header : off+header+4])
		}
		return h.Sum32()
	case typ == 0x86dd && off+40 <= len(frame) && frame[off]>>4 == 6:
		_, _ = h.Write(frame[off+8 : off+40])
		_, _ = h.Write(frame[off+6 : off+7])
		if (frame[off+6] == 6 || frame[off+6] == 17) && off+44 <= len(frame) {
			_, _ = h.Write(frame[off+40 : off+44])
		}
		return h.Sum32()
	}
	_, _ = h.Write(frame[:12])
	return h.Sum32()
}

func (m *GQIManager) Receive(frame []byte) (accepted bool, err error) {
	return m.receive(frame, false)
}

// ReceiveDroppingOnNoBuffer accounts for a frame the caller will discard
// when the selected live RX queue has insufficient posted buffers. Callers
// that retain and retry a frame must use Receive instead.
func (m *GQIManager) ReceiveDroppingOnNoBuffer(frame []byte) (accepted bool, err error) {
	return m.receive(frame, true)
}

func (m *GQIManager) receive(frame []byte, dropOnNoBuffer bool) (accepted bool, err error) {
	var ids [maxGQIQueues]uint32
	count := uint32(0)
	for id := uint32(0); id < m.queueLimit(); id++ {
		if m.rx[id].queue != nil {
			ids[count] = id
			count++
		}
	}
	if count == 0 {
		return false, ErrNoRXQueue
	}
	var hash uint32
	var flags uint16
	id := ids[flowHash(frame)%count]
	if m.rss != nil {
		hash, flags = rssPacket(frame, m.rss)
		id = m.rss.table[hash&(rssTableSize-1)]
		if m.rx[id].queue == nil {
			return false, ErrNoReceiveBuffer
		}
	}
	if !m.rx[id].queue.valid() {
		return false, ErrQueue
	}
	if uint64(len(frame)) > uint64(m.frameLimit()) {
		m.rx[id].oversizeDrops++
		return true, nil
	}
	accepted, err = m.rx[id].queue.receiveWithRSS(frame, hash, flags)
	if dropOnNoBuffer && !accepted && err == ErrNoReceiveBuffer {
		m.rx[id].noBufferDrops++
	}
	if accepted && err == nil {
		m.notifyRX(id)
	}
	return accepted, err
}
func (m *GQIManager) RetryRX() error {
	for id := uint32(0); id < m.queueLimit(); id++ {
		q := m.rx[id].queue
		if q == nil || q.pending == nil {
			continue
		}
		if err := q.Flush(); err != nil {
			return err
		}
		m.notifyRX(id)
	}
	return nil
}
