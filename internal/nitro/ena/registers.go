// SPDX-License-Identifier: MIT OR Apache-2.0

package ena

// Register layout reference: DPDK ENA definitions, BSD-3-Clause:
// https://github.com/DPDK/dpdk/blob/main/drivers/net/ena/base/ena_defs/ena_regs_defs.h

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
)

const (
	RegVersion           = 0x00
	RegControllerVersion = 0x04
	RegCaps              = 0x08
	RegSQBaseLow         = 0x10
	RegSQBaseHigh        = 0x14
	RegSQCaps            = 0x18
	RegCQBaseLow         = 0x20
	RegCQBaseHigh        = 0x24
	RegCQCaps            = 0x28
	RegAdminDoorbell     = 0x2c
	RegAdminCQTail       = 0x30
	RegEventCaps         = 0x34
	RegEventBaseLow      = 0x38
	RegEventBaseHigh     = 0x3c
	RegEventHead         = 0x40
	RegEventTail         = 0x44
	RegInterruptMask     = 0x4c
	RegControl           = 0x54
	RegStatus            = 0x58
	RegReadRequest       = 0x5c
	RegReadResponseLow   = 0x60
	RegReadResponseHigh  = 0x64
)

var ErrRegister = errors.New("invalid or unsupported ENA register operation")

// InterruptSink is implemented by the PCI transport. Delivery must be
// serialized with MMIO, reset, queue processing and guest-memory accesses.
type InterruptSink interface{ Notify(vector uint16) }

// Registers models the experimental ENA control registers and admin queue.
// It is not a PCI device and does not expose I/O queue creation by default.
// The caller must serialize every method, quiesce DMA before reset, and provide
// checked RAM and PCI/MSI-X handling.
type Registers struct {
	mem                                       AdminMemory
	dev                                       *AdminDevice
	irq                                       InterruptSink
	sqBase, cqBase, responseBase              uint64
	sqCaps, cqCaps                            uint32
	admin                                     *AdminQueue
	masked, pending, resetting, resetFinished bool
	sender                                    PacketSender
	vectors                                   uint32
	queues                                    *QueueManager
	txPumpNext                                uint16
	ioArmed, ioPending                        [maxIOQueues]bool
	cqSeen                                    [maxIOQueues]*completionQueue
	eventBase                                 uint64
	eventCaps                                 uint32
	eventHead, eventTail                      uint16
	eventReady, eventAnnounced                bool
	keepAlivePending                          bool
	linkUp, announcedLink                     bool
}

func NewRegisters(mem AdminMemory, mac [6]byte, irq InterruptSink) (*Registers, error) {
	if mem == nil {
		return nil, ErrRegister
	}
	d, err := NewAdminDevice(mac)
	if err != nil {
		return nil, err
	}
	return &Registers{mem: mem, dev: d, irq: irq, masked: true, linkUp: true}, nil
}

// EnableIO opts into the prototype I/O queue path. The transport must provide
// MSI-X vectors and an all-or-error packet sender. It must not expose this
// experimental interface as a complete ENA device.
func (r *Registers) EnableIO(sender PacketSender, vectors uint32) error {
	if r.admin != nil || r.sender != nil || sender == nil || r.irq == nil || vectors < 2 || vectors > 2048 {
		return ErrRegister
	}
	r.sender, r.vectors = sender, vectors
	return nil
}

// Reset releases all queues. The transport must quiesce external work first.
func (r *Registers) Reset() {
	if r.admin != nil {
		r.admin.Reset()
	}
	r.sqBase, r.cqBase, r.responseBase = 0, 0, 0
	r.sqCaps, r.cqCaps = 0, 0
	r.admin = nil
	r.queues = nil
	r.txPumpNext = 0
	r.ioArmed, r.ioPending = [maxIOQueues]bool{}, [maxIOQueues]bool{}
	r.cqSeen = [maxIOQueues]*completionQueue{}
	r.resetEvents()
	r.masked, r.pending, r.resetting, r.resetFinished = true, false, false, false
}

func (r *Registers) Read32(offset uint32) (uint32, error) {
	switch offset {
	case RegVersion:
		return 0x00000100, nil
	case RegControllerVersion:
		return 1, nil
	case RegCaps:
		return 1 | (10 << 1) | (48 << 8) | (10 << 16), nil
	case RegSQBaseLow:
		return uint32(r.sqBase), nil
	case RegSQBaseHigh:
		return uint32(r.sqBase >> 32), nil
	case RegSQCaps:
		return r.sqCaps, nil
	case RegCQBaseLow:
		return uint32(r.cqBase), nil
	case RegCQBaseHigh:
		return uint32(r.cqBase >> 32), nil
	case RegCQCaps:
		return r.cqCaps, nil
	case RegAdminCQTail:
		if r.admin != nil {
			return uint32(r.admin.completed), nil
		}
		return 0, nil
	case RegEventCaps:
		return r.eventCaps, nil
	case RegEventBaseLow:
		return uint32(r.eventBase), nil
	case RegEventBaseHigh:
		return uint32(r.eventBase >> 32), nil
	case RegEventTail:
		return uint32(r.eventTail), nil
	case RegInterruptMask:
		if r.masked {
			return 1, nil
		}
		return 0, nil
	case RegControl:
		if r.resetting {
			return 1, nil
		}
		return 0, nil
	case RegStatus:
		status := uint32(1)
		if r.resetting {
			status |= 1 << 3
		}
		if r.resetFinished {
			status |= 1 << 4
		}
		return status, nil
	case RegReadResponseLow:
		return uint32(r.responseBase), nil
	case RegReadResponseHigh:
		return uint32(r.responseBase >> 32), nil
	default:
		return 0, ErrRegister
	}
}

func (r *Registers) notifyAdmin() {
	if r.pending && !r.masked && r.irq != nil {
		r.pending = false
		r.irq.Notify(0)
	}
}

func (r *Registers) configureAdmin() error {
	if r.admin != nil {
		return nil
	}
	depth := uint16(r.sqCaps)
	if depth != uint16(r.cqCaps) || r.sqCaps>>16 != AdminDescriptorSize ||
		r.cqCaps>>16 != AdminCompletionSize {
		return ErrAdminQueue
	}
	if r.eventReady {
		size := uint64(uint16(r.eventCaps)) * 64
		if overlaps(r.eventBase, size, r.sqBase, uint64(depth)*AdminDescriptorSize) ||
			overlaps(r.eventBase, size, r.cqBase, uint64(depth)*AdminCompletionSize) {
			return ErrAdminQueue
		}
	}
	q, err := NewAdminQueue(r.mem, r.dev, depth, r.sqBase, r.cqBase)
	if err != nil {
		return err
	}
	if r.sender != nil {
		queues, err := q.EnableQueues()
		if err != nil {
			return err
		}
		queues.vectorCount = r.vectors
		if r.eventReady {
			queues.eventBase, queues.eventSize = r.eventBase, uint64(uint16(r.eventCaps))*64
		}
		r.queues = queues
	}
	r.admin = q
	return nil
}

// Write32 handles aligned 32-bit register accesses. A failed DMA operation
// leaves the admin command pending; writing the same doorbell retries it.
func (r *Registers) Write32(offset, value uint32) error {
	if offset == RegControl {
		if value&1 != 0 {
			if r.admin != nil {
				r.admin.Reset()
			}
			r.sqBase, r.cqBase, r.responseBase = 0, 0, 0
			r.sqCaps, r.cqCaps = 0, 0
			r.admin = nil
			r.queues = nil
			r.txPumpNext = 0
			r.ioArmed, r.ioPending = [maxIOQueues]bool{}, [maxIOQueues]bool{}
			r.cqSeen = [maxIOQueues]*completionQueue{}
			r.resetEvents()
			r.masked, r.pending, r.resetting, r.resetFinished = true, false, true, false
		} else if r.resetting {
			r.resetting = false
			r.resetFinished = true
		}
		return nil
	}
	// The guest reinstalls the readless response address and polls status
	// while reset is asserted. Other programming remains unavailable.
	if r.resetting && offset != RegReadResponseLow && offset != RegReadResponseHigh && offset != RegReadRequest {
		return ErrRegister
	}
	if id, ok := SQDoorbellQueue(offset); ok {
		return r.kickIO(id, value)
	}
	if offset >= CQUnmaskBase && offset < CQUnmaskBase+maxIOQueues*4 && offset%4 == 0 {
		return r.unmaskIO(uint16((offset-CQUnmaskBase)/4), value)
	}
	switch offset {
	case RegEventBaseLow, RegEventBaseHigh, RegEventCaps:
		if r.eventReady {
			return ErrRegister
		}
		switch offset {
		case RegEventBaseLow:
			r.eventBase = r.eventBase&0xffffffff00000000 | uint64(value)
		case RegEventBaseHigh:
			r.eventBase = r.eventBase&0xffffffff | uint64(value)<<32
		case RegEventCaps:
			r.eventCaps = value
		}
		return nil
	case RegEventHead:
		return r.eventDoorbell(value)
	case RegSQBaseLow, RegSQBaseHigh, RegSQCaps, RegCQBaseLow, RegCQBaseHigh, RegCQCaps:
		if r.admin != nil {
			return ErrRegister
		}
		switch offset {
		case RegSQBaseLow:
			r.sqBase = (r.sqBase & 0xffffffff00000000) | uint64(value)
		case RegSQBaseHigh:
			r.sqBase = (r.sqBase & 0xffffffff) | uint64(value)<<32
		case RegSQCaps:
			r.sqCaps = value
		case RegCQBaseLow:
			r.cqBase = (r.cqBase & 0xffffffff00000000) | uint64(value)
		case RegCQBaseHigh:
			r.cqBase = (r.cqBase & 0xffffffff) | uint64(value)<<32
		case RegCQCaps:
			r.cqCaps = value
		}
		return nil
	case RegAdminDoorbell:
		if value > 0xffff {
			return ErrRegister
		}
		if err := r.configureAdmin(); err != nil {
			return err
		}
		if err := r.admin.Doorbell(uint16(value)); err != nil {
			return err
		}
		n, err := r.admin.Process(int(r.admin.sq.depth))
		r.syncCQs()
		if r.queues != nil && r.queues.eventGroups&1 == 0 {
			r.eventAnnounced = false
		}
		if r.queues != nil && r.queues.eventGroups&(1<<4) == 0 {
			r.keepAlivePending = false
		}
		if n > 0 {
			r.pending = true
			r.notifyAdmin()
		}
		if eventErr := r.publishEvents(); err == nil {
			err = eventErr
		}
		return err
	case RegInterruptMask:
		if value & ^uint32(1) != 0 {
			return ErrRegister
		}
		r.masked = value&1 != 0
		r.notifyAdmin()
		return nil
	case RegReadResponseLow:
		r.responseBase = (r.responseBase & 0xffffffff00000000) | uint64(value)
		return nil
	case RegReadResponseHigh:
		r.responseBase = (r.responseBase & 0xffffffff) | uint64(value)<<32
		return nil
	case RegReadRequest:
		return r.readless(value)
	default:
		return ErrRegister
	}
}

func (r *Registers) resetEvents() {
	r.eventBase, r.eventCaps = 0, 0
	r.eventHead, r.eventTail = 0, 0
	r.eventReady, r.eventAnnounced = false, false
	r.keepAlivePending = false
}

// eventDoorbell gives the device ownership of event slots. The first write
// supplies an entire ring; subsequent writes may return only consumed slots.
func (r *Registers) eventDoorbell(value uint32) error {
	depth := uint16(r.eventCaps)
	if value > 0xffff || depth < 2 || depth > 4096 || depth&(depth-1) != 0 ||
		r.eventCaps>>16 != 64 || r.eventBase == 0 || r.eventBase&63 != 0 ||
		r.eventBase >= 1<<48 || uint64(depth)*64 > (1<<48)-r.eventBase {
		return ErrRegister
	}
	head := uint16(value)
	if !r.eventReady {
		if head != depth {
			return ErrRegister
		}
		size := uint64(depth) * 64
		if r.queues != nil {
			if r.queues.occupied(r.eventBase, size) {
				return ErrRegister
			}
			r.queues.eventBase, r.queues.eventSize = r.eventBase, size
		} else if r.admin != nil && (overlaps(r.eventBase, size, r.sqBase, uint64(uint16(r.sqCaps))*AdminDescriptorSize) ||
			overlaps(r.eventBase, size, r.cqBase, uint64(uint16(r.cqCaps))*AdminCompletionSize)) {
			return ErrRegister
		}
		r.eventReady = true
	} else if uint16(head-r.eventHead) > depth || uint16(head-r.eventTail) > depth {
		return ErrRegister
	}
	r.eventHead = head
	return r.publishEvents()
}

// SetLink records the transport's current link state, coalescing changes
// while no event slot is available. Calls must be serialized with MMIO.
func (r *Registers) SetLink(up bool) error {
	r.linkUp = up
	return r.publishEvents()
}

// KeepAliveTick is called by the transport's periodic virtual-clock timer.
// A full event ring coalesces ticks; a failed DMA is retried later.
func (r *Registers) KeepAliveTick() error {
	if !r.eventReady || r.queues == nil || r.queues.eventGroups&(1<<4) == 0 {
		return nil
	}
	r.keepAlivePending = true
	return r.publishEvents()
}

func (r *Registers) publishEvents() error {
	if err := r.publishLink(); err != nil {
		return err
	}
	if !r.keepAlivePending || !r.eventReady || r.queues == nil ||
		r.queues.eventGroups&(1<<4) == 0 || r.eventHead == r.eventTail {
		return nil
	}
	var event [64]byte
	binary.LittleEndian.PutUint16(event[:2], 4)
	binary.LittleEndian.PutUint64(event[16:24], r.queues.stats.rxDrops)
	binary.LittleEndian.PutUint64(event[24:32], r.queues.stats.txDrops)
	if err := r.publishEvent(&event); err != nil {
		return err
	}
	if os.Getenv("POUF_ENA_TRACE_KEEPALIVE") == "1" {
		fmt.Fprintf(os.Stderr, "pouf ena keepalive head=%d tail=%d depth=%d\n", r.eventHead, r.eventTail, uint16(r.eventCaps))
	}
	r.keepAlivePending = false
	return nil
}

func (r *Registers) publishLink() error {
	if !r.eventReady || r.queues == nil || r.queues.eventGroups&1 == 0 ||
		(r.eventAnnounced && r.announcedLink == r.linkUp) || r.eventHead == r.eventTail {
		return nil
	}
	var event [64]byte
	if r.linkUp {
		binary.LittleEndian.PutUint32(event[16:20], 1)
	}
	if err := r.publishEvent(&event); err != nil {
		return err
	}
	r.eventAnnounced, r.announcedLink = true, r.linkUp
	return nil
}

func (r *Registers) publishEvent(event *[64]byte) error {
	depth := uint16(r.eventCaps)
	addr := r.eventBase + uint64(r.eventTail&(depth-1))*64
	// The ownership byte is published last, including across phase wraps.
	if err := r.mem.WriteGuest(addr, event[:4]); err != nil {
		return err
	}
	if err := r.mem.WriteGuest(addr+5, event[5:]); err != nil {
		return err
	}
	phase := byte(1)
	if r.eventTail&depth != 0 {
		phase = 0
	}
	if err := r.mem.WriteGuest(addr+4, []byte{phase}); err != nil {
		return err
	}
	r.eventTail++
	r.pending = true
	r.notifyAdmin()
	return nil
}

// readless writes value/offset before the request ID so the guest cannot
// observe a completed request before the payload is visible.
func (r *Registers) readless(value uint32) error {
	id, offset := uint16(value), uint16(value>>16)
	if offset&3 != 0 || r.responseBase == 0 || r.responseBase&3 != 0 ||
		r.responseBase >= 1<<48 || 8 > (1<<48)-r.responseBase {
		return ErrRegister
	}
	result, err := r.Read32(uint32(offset))
	if err != nil {
		result = ^uint32(0)
	}
	var body [6]byte
	binary.LittleEndian.PutUint16(body[:2], offset)
	binary.LittleEndian.PutUint32(body[2:], result)
	if err := r.mem.WriteGuest(r.responseBase+2, body[:]); err != nil {
		return fmt.Errorf("write ENA readless response: %w", err)
	}
	var sequence [2]byte
	binary.LittleEndian.PutUint16(sequence[:], id)
	if err := r.mem.WriteGuest(r.responseBase, sequence[:]); err != nil {
		return fmt.Errorf("publish ENA readless response: %w", err)
	}
	return nil
}

// syncCQs discards interrupt state when an admin command destroys or
// replaces a CQ, so a reused index cannot inherit a stale notification.
func (r *Registers) syncCQs() {
	if r.queues == nil {
		return
	}
	for i := range r.cqSeen {
		current := r.queues.cq[i]
		if current != r.cqSeen[i] {
			r.cqSeen[i] = current
			r.ioArmed[i], r.ioPending[i] = false, false
		}
	}
}

// notifyIO raises an armed CQ vector and consumes that arm. The transport's
// MSI-X implementation remains responsible for vector masking and delivery.
func (r *Registers) notifyIO(cqID uint16) {
	if r.queues == nil || cqID >= maxIOQueues {
		return
	}
	cfg, ok := r.queues.CompletionConfig(cqID)
	if !ok {
		r.ioArmed[cqID], r.ioPending[cqID] = false, false
		return
	}
	if !r.ioPending[cqID] || !r.ioArmed[cqID] || !cfg.Interrupt || r.irq == nil {
		return
	}
	// RX and TX completion queues can share a vector. The interrupt arm
	// belongs to that vector: a single interrupt asks the guest to poll all
	// of its queues, and consumes the arm for all of them.
	for i := range r.ioArmed {
		peer, exists := r.queues.CompletionConfig(uint16(i))
		if exists && peer.Interrupt && peer.Vector == cfg.Vector {
			r.ioPending[i], r.ioArmed[i] = false, false
		}
	}
	r.irq.Notify(uint16(cfg.Vector))
}

func (r *Registers) unmaskIO(id uint16, value uint32) error {
	if r.queues == nil {
		return ErrRegister
	}
	cfg, ok := r.queues.CompletionConfig(id)
	if !ok {
		return ErrRegister
	}
	if value&(1<<30) != 0 {
		for i := range r.ioArmed {
			peer, exists := r.queues.CompletionConfig(uint16(i))
			if exists && peer.Interrupt && peer.Vector == cfg.Vector {
				r.ioArmed[i] = true
			}
		}
		for i := range r.ioPending {
			peer, exists := r.queues.CompletionConfig(uint16(i))
			if exists && peer.Interrupt && peer.Vector == cfg.Vector && r.ioPending[i] {
				r.notifyIO(uint16(i))
				break
			}
		}
	}
	return nil
}

func (r *Registers) kickIO(id uint16, value uint32) error {
	return r.kickIOWithSender(id, value, r.sender)
}

func (r *Registers) kickIOWithSender(id uint16, value uint32, sender PacketSender) error {
	if r.queues == nil || value > 0xffff {
		return ErrRegister
	}
	io, ok := r.queues.Queue(id)
	if !ok {
		return ErrRegister
	}
	if err := io.Doorbell(uint16(value)); err != nil {
		return err
	}
	if !io.tx {
		return nil
	}
	cqID := r.queues.sq[id].config.CompletionID
	for i := 0; i < int(io.sq.depth); i++ {
		sent, err := io.Transmit(sender, int(r.queues.mtu)+22)
		if sent && err == nil {
			r.ioPending[cqID] = true
			r.notifyIO(cqID)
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

type trackedSender struct {
	sender PacketSender
	sent   bool
}

func (s *trackedSender) SendPacket(frame []byte) error {
	if err := s.sender.SendPacket(frame); err != nil {
		return err
	}
	s.sent = true
	return nil
}

// PumpTX resumes queued TX work after the backend becomes writable. It uses
// current queue state rather than cached doorbells, so destroyed/reused queue
// indices cannot replay stale producer counters. After an accepted frame the
// next invocation begins at the following queue. If that queue hits a full
// backend without sending anything, it retains its turn for the next retry.
func (r *Registers) PumpTX() error {
	if r.queues == nil {
		return nil
	}
	start := r.txPumpNext
	for offset := uint16(0); offset < maxIOQueues; offset++ {
		id := (start + offset) % maxIOQueues
		entry := r.queues.sq[id]
		if entry == nil || !entry.queue.tx {
			continue
		}
		if entry.queue.pending != nil {
			if err := r.RetryIO(uint16(id)); err != nil {
				return err
			}
		}
		sender := &trackedSender{sender: r.sender}
		err := r.kickIOWithSender(id, uint32(entry.queue.sq.tail), sender)
		if sender.sent {
			r.txPumpNext = (id + 1) % maxIOQueues
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// Receive delivers a frame to a particular RX submission queue. accepted is
// true even when completion DMA failed; in that case RetryIO must be used.
func (r *Registers) Receive(id uint16, frame []byte) (accepted bool, err error) {
	if r.queues == nil {
		return false, ErrRegister
	}
	if len(frame) > int(r.queues.mtu)+22 {
		r.queues.stats.rxDrops++
		return true, nil
	}
	return r.receiveWithHash(id, frame, rssPacketHashConfigured(frame, &r.queues.rssKey, &r.queues.rssFields, r.queues.rssSort))
}

// DropOversize accounts for a frame too large for the transport ABI to copy.
// The return value matches Receive's pre-queue backpressure behavior.
func (r *Registers) DropOversize() bool {
	if r.queues == nil {
		return false
	}
	r.queues.stats.rxDrops++
	return true
}

// RecordReceiveDrop records one frame that the transport actually discarded
// after an unaccepted receive attempt. Retried frames must not be counted.
// The owner must serialize this with receive, admin commands and reset.
func (r *Registers) RecordReceiveDrop() {
	if r.queues != nil {
		r.queues.stats.rxDrops++
	}
}

func (r *Registers) receiveWithHash(id uint16, frame []byte, hash uint32) (accepted bool, err error) {
	if r.queues == nil {
		return false, ErrRegister
	}
	io, ok := r.queues.Queue(id)
	if !ok || io.tx {
		return false, ErrRegister
	}
	if io.pending != nil {
		return false, ErrCompletionPending
	}
	cqID := r.queues.sq[id].config.CompletionID
	err = io.receiveWithHash(frame, hash)
	accepted = err == nil || io.pending != nil
	if err == nil {
		r.ioPending[cqID] = true
		r.notifyIO(cqID)
	}
	return accepted, err
}

// ReceiveAuto chooses the configured RSS queue; without an indirection table,
// it uses the first available RX queue. The returned queue identifies any
// accepted completion that must be retried after a DMA fault.
func (r *Registers) ReceiveAuto(frame []byte) (queue uint16, accepted bool, err error) {
	if r.queues == nil {
		return 0, false, ErrRegister
	}
	if len(frame) > int(r.queues.mtu)+22 {
		r.queues.stats.rxDrops++
		return 0, true, nil
	}
	hash := rssPacketHashConfigured(frame, &r.queues.rssKey, &r.queues.rssFields, r.queues.rssSort)
	if r.queues.rssConfigured {
		id, ok := r.queues.rxQueueForCQ(r.queues.rssTable[hash&(rssEntries-1)])
		if !ok {
			return 0, false, ErrNoReceiveBuffer
		}
		accepted, err = r.receiveWithHash(id, frame, hash)
		return id, accepted, err
	}
	for id, entry := range r.queues.sq {
		if entry == nil || entry.queue.tx {
			continue
		}
		accepted, err = r.receiveWithHash(uint16(id), frame, hash)
		if accepted {
			return uint16(id), true, err
		}
		if !errors.Is(err, ErrNoReceiveBuffer) && !errors.Is(err, ErrCompletionPending) {
			return uint16(id), false, err
		}
	}
	return 0, false, ErrNoReceiveBuffer
}

// IOPending reports whether a packet was accepted but its completion remains
// unpublished. The transport must retry that completion, not the packet.
// SQDoorbellQueue returns the queue ID addressed by a submission-queue
// doorbell register offset. It reports false for any other offset, including
// doorbells beyond the implemented queue IDs.
func SQDoorbellQueue(offset uint32) (uint16, bool) {
	if offset < SQDoorbellBase || offset >= SQDoorbellBase+maxIOQueues*4 || offset%4 != 0 {
		return 0, false
	}
	return uint16((offset - SQDoorbellBase) / 4), true
}

func (r *Registers) IOPending(id uint16) bool {
	if r.queues == nil {
		return false
	}
	io, ok := r.queues.Queue(id)
	return ok && io.pending != nil
}

// PumpCompletions retries current queues, including queues created since the
// timer was armed. Destroyed queues are skipped; no stale queue is retained.
func (r *Registers) PumpCompletions() error {
	if r.queues == nil {
		return nil
	}
	var result error
	for id := uint16(0); id < maxIOQueues; id++ {
		if r.IOPending(id) {
			result = errors.Join(result, r.RetryIO(id))
		}
	}
	return result
}

func (r *Registers) TXCompletionPending() bool {
	if r.queues == nil {
		return false
	}
	for _, entry := range r.queues.sq {
		if entry != nil && entry.queue.tx && entry.queue.pending != nil {
			return true
		}
	}
	return false
}

// RetryIO publishes a pending TX or RX completion without repeating I/O.
func (r *Registers) RetryIO(id uint16) error {
	if r.queues == nil {
		return ErrRegister
	}
	io, ok := r.queues.Queue(id)
	if !ok {
		return ErrRegister
	}
	if io.pending == nil {
		return nil
	}
	if err := io.Flush(); err != nil {
		return err
	}
	cqID := r.queues.sq[id].config.CompletionID
	r.ioPending[cqID] = true
	r.notifyIO(cqID)
	return nil
}
