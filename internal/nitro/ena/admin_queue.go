// SPDX-License-Identifier: MIT OR Apache-2.0

package ena

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// AdminMemory provides checked access to guest RAM. Each operation must either
// transfer its whole buffer or return an error without modifying guest memory.
// Writes must become visible in call order; one-byte and aligned two-byte writes
// must be atomic.
// The transport must reject MMIO, ROM, and ranges outside guest RAM.
type AdminMemory interface {
	ReadGuest(address uint64, data []byte) error
	WriteGuest(address uint64, data []byte) error
}

var ErrAdminQueue = errors.New("invalid ENA admin queue")

// publishCompletion writes the ownership byte last. The guest must initialize
// CQ memory and observe the ownership byte before reading the remaining fields.
func publishCompletion(mem AdminMemory, address uint64, entry []byte) error {
	return publishAdminTransition(mem, address, entry, nil, nil)
}

// A transition runs before the ownership byte, so a guest observing success
// can immediately use the committed state. A failed phase write rolls it back.
func publishAdminTransition(mem AdminMemory, address uint64, entry []byte, commit, rollback func()) error {
	if len(entry) < 4 {
		return ErrAdminQueue
	}
	if err := mem.WriteGuest(address, entry[:3]); err != nil {
		return err
	}
	if len(entry) > 4 {
		if err := mem.WriteGuest(address+4, entry[4:]); err != nil {
			return err
		}
	}
	if commit != nil {
		commit()
	}
	if err := mem.WriteGuest(address+3, entry[3:4]); err != nil {
		if rollback != nil {
			rollback()
		}
		return err
	}
	return nil
}

// AdminQueue is a single serialized admin submission/completion pair.
// The transport must serialize queue management, I/O, reset and DMA callbacks.
type AdminQueue struct {
	mem       AdminMemory
	device    *AdminDevice
	sq        *Ring
	sqBase    uint64
	cqBase    uint64
	completed uint16
	queues    *QueueManager
}

// NewAdminQueue checks non-overlapping, descriptor-aligned ranges in the
// 48-bit DMA address space. The memory provider checks actual RAM mappings on
// each access; a queue may begin within or cross a guest page.
func NewAdminQueue(mem AdminMemory, device *AdminDevice, depth uint16, sqBase, cqBase uint64) (*AdminQueue, error) {
	ring, err := NewRing(depth)
	if err != nil {
		return nil, err
	}
	size := uint64(depth) * AdminDescriptorSize
	valid := func(addr uint64) bool {
		return addr != 0 && addr&(AdminDescriptorSize-1) == 0 && addr < 1<<48 && size <= (1<<48)-addr
	}
	if mem == nil || device == nil || !valid(sqBase) || !valid(cqBase) ||
		(sqBase < cqBase+size && cqBase < sqBase+size) {
		return nil, ErrAdminQueue
	}
	return &AdminQueue{mem: mem, device: device, sq: ring, sqBase: sqBase, cqBase: cqBase}, nil
}

// EnableQueues opts into the experimental queue lifecycle. A transport must
// implement the returned doorbell/interrupt offsets and quiesce operations on
// reset; no incomplete PCI device should expose this mode to a guest.
func (q *AdminQueue) EnableQueues() (*QueueManager, error) {
	if q.queues != nil {
		return nil, ErrAdminQueue
	}
	queues, err := NewQueueManager(q.mem)
	if err != nil {
		return nil, err
	}
	queues.adminSQ, queues.adminCQ, queues.adminSize = q.sqBase, q.cqBase, uint64(q.sq.depth)*AdminDescriptorSize
	q.queues = queues
	return queues, nil
}

// Doorbell records the cumulative guest producer index.
func (q *AdminQueue) Doorbell(tail uint16) error { return q.sq.Submit(tail) }

// Process consumes at most budget entries. An entry with the wrong phase is
// left pending. On a DMA error, completed entries remain completed and the
// failing entry remains pending for retry.
func (q *AdminQueue) Process(budget int) (int, error) {
	if budget < 0 || budget > int(q.sq.depth) {
		return 0, ErrAdminQueue
	}
	done := 0
	for done < budget {
		index, phase, ok := q.sq.Peek()
		if !ok {
			break
		}
		var req [AdminDescriptorSize]byte
		if err := q.mem.ReadGuest(q.sqBase+uint64(index)*AdminDescriptorSize, req[:]); err != nil {
			return done, fmt.Errorf("read ENA admin descriptor: %w", err)
		}
		cqIndex := q.completed & (q.sq.depth - 1)
		cqPhase := q.completed&q.sq.depth == 0
		resp, err := q.device.Complete(req[:], phase, q.sq.head+1, cqPhase)
		if errors.Is(err, ErrAdminPhase) {
			break
		}
		if err != nil {
			return done, err
		}
		var commit, rollback func()
		if q.queues != nil && resp[2] == 0 && req[2] == 8 && req[17] == 1 {
			features := binary.LittleEndian.Uint32(resp[16:20])
			binary.LittleEndian.PutUint32(resp[16:20], features|1<<2|1<<3|1<<7|1<<10|1<<11|1<<12|1<<14|1<<18|1<<26|1<<27|1<<28)
		}
		if q.queues != nil && resp[2] == AdminStatusUnsupported {
			if req[2] == 11 {
				q.queues.basicStats(req[:], &resp)
			} else if req[2] == 9 && req[17] == 28 {
				commit, rollback, err = q.queues.prepareHostAttributes(req[:], &resp)
				if err != nil {
					return done, fmt.Errorf("ENA host attributes: %w", err)
				}
			} else if (req[2] == 8 || req[2] == 9) && (req[17] == 10 || req[17] == 12 || req[17] == 18) {
				if req[17] == 10 {
					commit, rollback, err = q.queues.prepareRSSHash(req[:], &resp)
				} else if req[17] == 12 {
					commit, rollback, err = q.queues.prepareRSS(req[:], &resp)
				} else {
					commit, rollback, err = q.queues.prepareRSSInput(req[:], &resp)
				}
				if err != nil {
					return done, fmt.Errorf("ENA RSS control buffer: %w", err)
				}
			} else {
				commit, rollback = q.queues.prepare(req[:], &resp)
			}
		}
		if err := publishAdminTransition(q.mem, q.cqBase+uint64(cqIndex)*AdminCompletionSize, resp[:], commit, rollback); err != nil {
			return done, fmt.Errorf("write ENA admin completion: %w", err)
		}
		q.sq.Consume()
		q.completed++
		done++
	}
	return done, nil
}

// Reset forgets pending work and returns both queues to their initial phase.
// The transport must stop all calls and release any DMA mappings first.
func (q *AdminQueue) Reset() {
	q.sq.Reset()
	q.completed = 0
	if q.queues != nil {
		q.queues.Reset()
	}
}
