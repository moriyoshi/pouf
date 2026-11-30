// SPDX-License-Identifier: MIT OR Apache-2.0

package nvme

// Register layout follows NVMe 1.4b, sections 3.1 and 4.1:
// https://nvmexpress.org/wp-content/uploads/NVM-Express-1_4b-2020.09.21-Ratified.pdf
import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

var ErrRegister = errors.New("invalid or unsupported NVMe register operation")

const (
	MaxIOQueues    = 8
	maxIOQueues    = MaxIOQueues
	RegCAP         = 0x00
	RegVS          = 0x08
	RegINTMS       = 0x0c
	RegINTMC       = 0x10
	RegCC          = 0x14
	RegCSTS        = 0x1c
	RegAQA         = 0x24
	RegASQ         = 0x28
	RegACQ         = 0x30
	RegAdminSQTail = 0x1000
	RegAdminCQHead = 0x1004
)

// Registers is an experimental single-namespace NVMe register model. It
// supports Identify and up to eight NVM queue pairs backed by a caller-owned
// disk. Normal shutdown synchronizes the backend. The caller must serialize
// all methods, quiesce DMA before reset, and avoid reentry from notify.
type Registers struct {
	mem                          GuestMemory
	identity                     Identity
	notify                       func(uint32) error
	vectorCount                  uint32
	cc, csts, aqa, interruptMask uint32
	asq, acq                     uint64
	pendingIRQ                   uint32
	queue                        *AdminQueue
	disk                         BlockBackend
	io                           [maxIOQueues + 1]ioQueueState
	queueFeature                 uint32
	queuesCreated                bool
	queueFeatureSet              bool
	writeCacheEnabled            bool
	onIOComplete                 func(uint16, byte, uint32, uint64, uint16)
	stats                        ebsStats
}

type ioQueueState struct {
	queue                           *AdminQueue
	cqBase                          uint64
	cqDepth                         uint16
	cqVector                        uint32
	cqInterrupt, cqExists, sqExists bool
}

func NewRegisters(mem GuestMemory, identity Identity, notify func() error) (*Registers, error) {
	if mem == nil || identity.Validate() != nil {
		return nil, ErrRegister
	}
	r := &Registers{mem: mem, identity: identity, vectorCount: 1}
	if notify != nil {
		r.notify = func(uint32) error { return notify() }
	}
	r.resetIO()
	return r, nil
}

// NewRegistersWithBackendVectors enables independently routed MSI-X vectors.
// Vector zero serves the admin queue. The owner serializes all calls and must
// keep the backend and notify callback alive until the controller is stopped.
func NewRegistersWithBackendVectors(mem GuestMemory, identity Identity, disk BlockBackend, vectors uint32, notify func(uint32) error) (*Registers, error) {
	if vectors == 0 || vectors > 32 || notify == nil {
		return nil, ErrRegister
	}
	r, err := NewRegistersWithBackend(mem, identity, disk, nil)
	if err != nil {
		return nil, err
	}
	r.vectorCount, r.notify = vectors, notify
	return r, nil
}

// ObserveIOCompletions installs an optional observer invoked after a guest I/O
// completion has been published. The callback must not block or reenter the
// controller. It survives controller reset and runs under the owner's lock.
func (r *Registers) ObserveIOCompletions(observer func(uint16, byte, uint32, uint64, uint16)) {
	r.onIOComplete = observer
}

// NewRegistersWithBackend enables up to eight guest-created I/O queue pairs. The owner
// supplies a sufficiently large disk, keeps it open and serializes all calls.
func NewRegistersWithBackend(mem GuestMemory, identity Identity, disk BlockBackend, notify func() error) (*Registers, error) {
	r, err := NewRegisters(mem, identity, notify)
	if err != nil || disk == nil || identity.CapacityBytes > math.MaxInt64 {
		return nil, ErrRegister
	}
	r.disk = disk
	r.identity.volatileCache = true
	if d, ok := disk.(DiscardBackend); ok && d.DiscardSupported() {
		r.identity.discard = true
	}
	return r, nil
}

func (r *Registers) resetIO() {
	r.io = [maxIOQueues + 1]ioQueueState{}
	r.queueFeature = (maxIOQueues - 1) | (maxIOQueues-1)<<16
	r.queuesCreated, r.queueFeatureSet = false, false
	r.writeCacheEnabled = true // Default for the backend-backed controller.
}

// Reset clears controller and queue state after the owner quiesces the device.
func (r *Registers) Reset() {
	r.cc, r.csts, r.aqa, r.interruptMask = 0, 0, 0, 0
	r.asq, r.acq = 0, 0
	r.pendingIRQ = 0
	r.queue = nil
	r.resetIO()
}

// Read returns an aligned 32-bit register or a supported aligned 64-bit pair.
func (r *Registers) Read(offset uint32, width int) (uint64, error) {
	if r == nil || (width != 4 && width != 8) || offset%uint32(width) != 0 {
		return 0, ErrRegister
	}
	if width == 8 {
		switch offset {
		case RegCAP:
			return r.capabilities(), nil
		case RegASQ:
			return r.asq, nil
		case RegACQ:
			return r.acq, nil
		default:
			return 0, ErrRegister
		}
	}
	switch offset {
	case RegCAP:
		return uint64(uint32(r.capabilities())), nil
	case RegCAP + 4:
		return uint64(uint32(r.capabilities() >> 32)), nil
	case RegVS:
		return 0x00010300, nil
	case 0x38, 0x3c: // No controller memory buffer is present.
		return 0, nil
	case RegINTMS, RegINTMC:
		return uint64(r.interruptMask), nil
	case RegCC:
		return uint64(r.cc), nil
	case RegCSTS:
		return uint64(r.csts), nil
	case RegAQA:
		return uint64(r.aqa), nil
	case RegASQ:
		return uint64(uint32(r.asq)), nil
	case RegASQ + 4:
		return uint64(uint32(r.asq >> 32)), nil
	case RegACQ:
		return uint64(uint32(r.acq)), nil
	case RegACQ + 4:
		return uint64(uint32(r.acq >> 32)), nil
	default:
		return 0, ErrRegister
	}
}
func (r *Registers) capabilities() uint64 {
	return 4095 | 1<<16 | 1<<24 | 1<<37 | 4<<52 // MQES, contiguous queues, timeout, NVM, page sizes.
}

// Write accepts aligned register writes and processes admin doorbells. If a
// DMA or interrupt error is returned, CSTS.CFS remains set until reset.
func (r *Registers) Write(offset uint32, width int, value uint64) error {
	if r == nil || (width != 4 && width != 8) || offset%uint32(width) != 0 || (width == 4 && value>>32 != 0) {
		return ErrRegister
	}
	if width == 8 {
		if r.cc&1 != 0 {
			return ErrRegister
		}
		switch offset {
		case RegASQ:
			r.asq = value
			return nil
		case RegACQ:
			r.acq = value
			return nil
		default:
			return ErrRegister
		}
	}
	v := uint32(value)
	// After shutdown, a controller reset is required before further commands.
	if offset >= RegAdminSQTail && offset < RegAdminSQTail+8*(maxIOQueues+1) && r.csts&0x0c != 0 {
		return ErrRegister
	}
	if offset >= RegAdminSQTail+8 && offset < RegAdminSQTail+8*(maxIOQueues+1) {
		qid := (offset - RegAdminSQTail) / 8
		q := &r.io[qid]
		if q.queue == nil || r.csts&1 == 0 || v > 0xffff {
			return ErrRegister
		}
		if offset%8 == 0 {
			if !q.sqExists {
				return ErrRegister
			}
			_, err := q.queue.Submit(uint16(v), int(q.queue.sqDepth))
			return r.queueError(err)
		}
		if !q.cqExists {
			return ErrRegister
		}
		if err := q.queue.CompletionHead(uint16(v)); err != nil {
			return r.queueError(err)
		}
		if q.sqExists {
			_, err := q.queue.Submit(q.queue.sqTail, int(q.queue.sqDepth))
			return r.queueError(err)
		}
		return nil
	}
	switch offset {
	case RegINTMS:
		r.interruptMask |= v
		return nil
	case RegINTMC:
		r.interruptMask &^= v
		return r.deliverIRQs()
	case RegCC:
		return r.writeCC(v)
	case RegAQA:
		if r.cc&1 != 0 || v & ^uint32(0x0fff0fff) != 0 {
			return ErrRegister
		}
		r.aqa = v
		return nil
	case RegASQ, RegASQ + 4, RegACQ, RegACQ + 4:
		if r.cc&1 != 0 {
			return ErrRegister
		}
		switch offset {
		case RegASQ:
			r.asq = r.asq&0xffffffff00000000 | uint64(v)
		case RegASQ + 4:
			r.asq = r.asq&0xffffffff | uint64(v)<<32
		case RegACQ:
			r.acq = r.acq&0xffffffff00000000 | uint64(v)
		case RegACQ + 4:
			r.acq = r.acq&0xffffffff | uint64(v)<<32
		}
		return nil
	case RegAdminSQTail:
		if r.queue == nil || r.csts&1 == 0 || v > 0xffff {
			return ErrRegister
		}
		_, err := r.queue.Submit(uint16(v), int(r.queue.sqDepth))
		return r.queueError(err)
	case RegAdminCQHead:
		if r.queue == nil || r.csts&1 == 0 || v > 0xffff {
			return ErrRegister
		}
		if err := r.queue.CompletionHead(uint16(v)); err != nil {
			return r.queueError(err)
		}
		_, err := r.queue.Submit(r.queue.sqTail, int(r.queue.sqDepth))
		return r.queueError(err)
	default:
		return ErrRegister
	}
}
func (r *Registers) writeCC(v uint32) error {
	if v & ^uint32(0x00fffff1) != 0 {
		return ErrRegister
	}
	oldEnabled, newEnabled := r.cc&1 != 0, v&1 != 0
	if oldEnabled && !newEnabled {
		r.cc, r.csts, r.queue, r.pendingIRQ = v, 0, nil, 0
		r.interruptMask = 0
		r.resetIO()
		return nil
	}
	if oldEnabled {
		const shutdownMask = uint32(3 << 14)
		if v == r.cc {
			return nil
		}
		shn := (v & shutdownMask) >> 14
		if v & ^shutdownMask != r.cc & ^shutdownMask || r.cc&shutdownMask != 0 || (shn != 1 && shn != 2) {
			return ErrRegister
		}
		r.cc = v
		if shn == 1 && r.disk != nil {
			if err := r.disk.Sync(); err != nil {
				r.csts |= 2
				return fmt.Errorf("sync NVMe backend during shutdown: %w", err)
			}
		}
		r.csts = r.csts&^uint32(0x0c) | 0x08
		return nil
	}
	if !newEnabled {
		r.cc = v
		return nil
	}
	css, mps, ams, shn := (v>>4)&7, (v>>7)&15, (v>>11)&7, (v>>14)&3
	if css != 0 || mps > 4 || ams != 0 || shn != 0 || (v>>16)&15 != 6 || (v>>20)&15 != 4 {
		r.cc, r.csts = v, 2
		return ErrRegister
	}
	sqDepth, cqDepth := uint16(r.aqa&0xfff)+1, uint16((r.aqa>>16)&0xfff)+1
	queue, err := NewAdminQueue(r.mem, r.identity, uint64(4096)<<mps, r.asq, r.acq, sqDepth, cqDepth, r.raiseIRQ)
	if err != nil {
		r.cc, r.csts = v, 2
		return fmt.Errorf("configure NVMe admin queue: %w", err)
	}
	queue.adminCommand = r.adminCommand
	r.cc, r.csts, r.queue = v, 1, queue
	return nil
}
func (r *Registers) raiseIRQ() error {
	return r.raiseVector(0)
}

func (r *Registers) raiseVector(vector uint32) error {
	r.pendingIRQ |= uint32(1) << vector
	return r.deliverIRQs()
}

func (r *Registers) deliverIRQs() error {
	for vector := uint32(0); vector < r.vectorCount; vector++ {
		bit := uint32(1) << vector
		if r.pendingIRQ&bit == 0 || r.interruptMask&bit != 0 {
			continue
		}
		if r.notify != nil {
			if err := r.notify(vector); err != nil {
				r.csts |= 2
				return err
			}
		}
		r.pendingIRQ &^= bit
	}
	return nil
}
func (r *Registers) queueError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrAdminQueue) {
		return ErrRegister
	}
	r.csts |= 2
	return err
}

// Queue management supports up to eight contiguous, independently paired I/O
// queues. Status values include the command-specific SCT bit.
func (r *Registers) adminCommand(c []byte) (uint16, uint32, bool, error) {
	if r.disk == nil {
		return 0, 0, false, nil
	}
	op := c[0]
	if r.identity.Provider == EBS && op == 2 && c[40] == ebsStatsLogID {
		status, err := r.writeStatsLog(c)
		return uint16(status), 0, true, err
	}
	if op != 0 && op != 1 && op != 4 && op != 5 && op != 9 && op != 10 {
		return 0, 0, false, nil
	}
	if c[1]&0xc3 != 0 {
		return statusInvalidField, 0, true, nil
	}
	d10, d11 := binary.LittleEndian.Uint32(c[40:]), binary.LittleEndian.Uint32(c[44:])
	if op == 9 || op == 10 {
		if d10&0xff == 6 {
			return r.writeCacheFeature(c, op, d10, d11)
		}
		if d10&0xff != 7 {
			return statusInvalidField, 0, true, nil
		}
		if op == 9 {
			if r.queuesCreated {
				return 0x0c, 0, true, nil // Command Sequence Error.
			}
			if d11&0xffff == 0xffff || d11>>16 == 0xffff {
				return statusInvalidField, 0, true, nil
			}
			if !r.queueFeatureSet {
				r.queueFeature = min(d11&0xffff, maxIOQueues-1) | (min(d11>>16, maxIOQueues-1) << 16)
				r.queueFeatureSet = true
			}
		}
		return 0, r.queueFeature, true, nil
	}
	qid, depth := uint16(d10), uint32(d10>>16)+1
	base := binary.LittleEndian.Uint64(c[24:])
	page := uint64(4096) << ((r.cc >> 7) & 15)
	if qid == 0 || qid > maxIOQueues {
		return 0x101, 0, true, nil
	}
	state := &r.io[qid]
	switch op {
	case 5: // Create I/O completion queue
		if state.cqExists {
			return 0x101, 0, true, nil
		}
		count := 0
		for i := 1; i < len(r.io); i++ {
			if r.io[i].cqExists {
				count++
			}
		}
		if count >= int(r.queueFeature>>16)+1 {
			return 0x101, 0, true, nil
		}
		if depth < 2 || depth > 4096 {
			return 0x102, 0, true, nil
		}
		if d11&1 == 0 || d11&0xfffc != 0 || base&(page-1) != 0 || uint64(depth)*16 > math.MaxUint64-base {
			return statusInvalidField, 0, true, nil
		}
		if d11>>16 >= r.vectorCount {
			return 0x108, 0, true, nil
		}
		state.cqBase, state.cqDepth = base, uint16(depth)
		state.cqVector = d11 >> 16
		state.cqInterrupt, state.cqExists = d11&2 != 0, true
		r.queuesCreated = true
	case 1: // Create I/O submission queue
		if state.sqExists {
			return 0x101, 0, true, nil
		}
		count := 0
		for i := 1; i < len(r.io); i++ {
			if r.io[i].sqExists {
				count++
			}
		}
		if count >= int(r.queueFeature&0xffff)+1 {
			return 0x101, 0, true, nil
		}
		if depth < 2 || depth > 4096 {
			return 0x102, 0, true, nil
		}
		if d11>>16 != uint32(qid) || !state.cqExists {
			return 0x100, 0, true, nil
		}
		if d11&1 == 0 || d11&0xfff8 != 0 || base&(page-1) != 0 {
			return statusInvalidField, 0, true, nil
		}
		ex, err := NewIOExecutor(r.mem, r.disk, page, r.identity)
		if err != nil {
			return statusInvalidField, 0, true, nil
		}
		ex.volatileEnabled = &r.writeCacheEnabled
		var notify func() error
		if state.cqInterrupt {
			vector := state.cqVector
			notify = func() error { return r.raiseVector(vector) }
		}
		q, err := NewIOQueue(ex, qid, base, state.cqBase, uint16(depth), state.cqDepth, notify)
		if err != nil {
			return statusInvalidField, 0, true, nil
		}
		if r.identity.Provider == EBS {
			q.stats = &r.stats
		}
		q.onIOComplete = func(id uint16, op byte, nsid uint32, dwords uint64, status uint16) {
			if r.onIOComplete != nil {
				r.onIOComplete(id, op, nsid, dwords, status)
			}
		}
		if state.queue != nil {
			q.cqHead, q.cqTail, q.cqUsed, q.phase = state.queue.cqHead, state.queue.cqTail, state.queue.cqUsed, state.queue.phase
		}
		state.queue, state.sqExists = q, true
		r.queuesCreated = true
	case 0: // Delete I/O submission queue
		if !state.sqExists {
			return 0x101, 0, true, nil
		}
		// No commands may remain queued when the SQ is torn down in this prototype.
		if state.queue.sqHead != state.queue.sqTail {
			return statusInvalidField, 0, true, nil
		}
		state.sqExists = false
	case 4: // Delete I/O completion queue
		if !state.cqExists {
			return 0x101, 0, true, nil
		}
		if state.sqExists {
			return 0x10c, 0, true, nil
		}
		*state = ioQueueState{}
	}
	return 0, 0, true, nil
}

// The controller is serialized by its owner, so the transition applies to
// every existing I/O queue before the feature completion is published.
func (r *Registers) writeCacheFeature(c []byte, op byte, d10, d11 uint32) (uint16, uint32, bool, error) {
	nsid := binary.LittleEndian.Uint32(c[4:8])
	if nsid != 0 && nsid != math.MaxUint32 {
		return 0x10f, 0, true, nil // Feature Not Namespace Specific.
	}
	if op == 9 {
		if d10&0x80000000 != 0 {
			return 0x10d, 0, true, nil // Feature Identifier Not Saveable.
		}
		if d10&^uint32(0xff) != 0 || d11&^uint32(1) != 0 {
			return statusInvalidField, 0, true, nil
		}
		enabled := d11&1 != 0
		if r.writeCacheEnabled && !enabled {
			if err := r.disk.Sync(); err != nil {
				return 0, 0, true, fmt.Errorf("sync NVMe cache before disabling: %w", err)
			}
		}
		r.writeCacheEnabled = enabled
		return 0, 0, true, nil
	}
	if d10&^uint32(0x7ff) != 0 {
		return statusInvalidField, 0, true, nil
	}
	switch (d10 >> 8) & 7 {
	case 0:
		if r.writeCacheEnabled {
			return 0, 1, true, nil
		}
		return 0, 0, true, nil
	case 1, 2:
		return 0, 1, true, nil // Default, including unsaved setting.
	case 3:
		return 0, 4, true, nil // Changeable, not saveable or namespace-specific.
	default:
		return statusInvalidField, 0, true, nil
	}
}
