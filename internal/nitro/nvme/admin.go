// SPDX-License-Identifier: MIT OR Apache-2.0

package nvme

// Command and completion layouts follow the NVMe 1.4b specification:
// https://nvmexpress.org/wp-content/uploads/NVM-Express-1_4b-2020.09.21-Ratified.pdf
import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"time"
)

var ErrAdminQueue = errors.New("invalid NVMe admin queue")

const (
	adminSQEntrySize       = 64
	adminCQEntrySize       = 16
	statusInvalidOpcode    = 1
	statusInvalidField     = 2
	statusInvalidNamespace = 0x0b
)

// AdminQueue is a serialized prototype for admin and NVM queue pairs. A transport must
// serialize all methods and stop using the queue on any DMA/interrupt error.
// Queue depths reserve one slot to distinguish full and empty ring pointers.
type AdminQueue struct {
	mem                                    GuestMemory
	identity                               Identity
	pageSize, sqBase, cqBase               uint64
	sqDepth, cqDepth                       uint16
	sqHead, sqTail, cqHead, cqTail, cqUsed uint16
	phase                                  bool
	notify                                 func() error
	fault                                  error
	executeIO                              func([]byte) (byte, error)
	sqID                                   uint16
	adminCommand                           func([]byte) (uint16, uint32, bool, error)
	onIOComplete                           func(uint16, byte, uint32, uint64, uint16)
	stats                                  *ebsStats
}

func NewAdminQueue(mem GuestMemory, identity Identity, pageSize, sqBase, cqBase uint64, sqDepth, cqDepth uint16, notify func() error) (*AdminQueue, error) {
	if mem == nil || identity.Validate() != nil || pageSize < 4096 || pageSize > 65536 || pageSize&(pageSize-1) != 0 || sqDepth < 2 || cqDepth < 2 || sqDepth > 4096 || cqDepth > 4096 || sqBase&(pageSize-1) != 0 || cqBase&(pageSize-1) != 0 {
		return nil, ErrAdminQueue
	}
	sqBytes, cqBytes := uint64(sqDepth)*adminSQEntrySize, uint64(cqDepth)*adminCQEntrySize
	if sqBytes > math.MaxUint64-sqBase || cqBytes > math.MaxUint64-cqBase || (sqBase < cqBase+cqBytes && cqBase < sqBase+sqBytes) {
		return nil, ErrAdminQueue
	}
	return &AdminQueue{mem: mem, identity: identity, pageSize: pageSize, sqBase: sqBase, cqBase: cqBase, sqDepth: sqDepth, cqDepth: cqDepth, phase: true, notify: notify}, nil
}

// CompletionHead advances the host-consumed completion pointer.
func (q *AdminQueue) CompletionHead(head uint16) error {
	if q == nil {
		return ErrAdminQueue
	}
	if q.fault != nil {
		return q.fault
	}
	if head >= q.cqDepth {
		return ErrAdminQueue
	}
	advance := (uint32(head) + uint32(q.cqDepth) - uint32(q.cqHead)) % uint32(q.cqDepth)
	if advance > uint32(q.cqUsed) {
		return ErrAdminQueue
	}
	q.cqHead = head
	q.cqUsed -= uint16(advance)
	return nil
}

// Submit records the guest SQ tail and processes up to budget entries. If the
// completion ring fills, remaining submissions are retained for a later call.
func (q *AdminQueue) Submit(tail uint16, budget int) (int, error) {
	if q == nil {
		return 0, ErrAdminQueue
	}
	if q.fault != nil {
		return 0, q.fault
	}
	if tail >= q.sqDepth || budget < 0 || budget > int(q.sqDepth) {
		return 0, ErrAdminQueue
	}
	pending := (uint32(q.sqTail) + uint32(q.sqDepth) - uint32(q.sqHead)) % uint32(q.sqDepth)
	advance := (uint32(tail) + uint32(q.sqDepth) - uint32(q.sqTail)) % uint32(q.sqDepth)
	if pending+advance >= uint32(q.sqDepth) {
		return 0, ErrAdminQueue
	}
	q.sqTail = tail
	completed := 0
	for completed < budget && q.sqHead != q.sqTail && q.cqUsed < q.cqDepth-1 {
		var command [adminSQEntrySize]byte
		if err := q.mem.ReadGuest(q.sqBase+uint64(q.sqHead)*adminSQEntrySize, command[:]); err != nil {
			return completed, q.fail(fmt.Errorf("read NVMe command: %w", err))
		}
		var status uint16
		var result uint32
		var err error
		var started time.Time
		if q.executeIO != nil {
			if q.stats != nil {
				started = time.Now()
			}
			var code byte
			code, err = q.executeIO(command[:])
			status = uint16(code)
		} else {
			handled := false
			if q.adminCommand != nil {
				status, result, handled, err = q.adminCommand(command[:])
			}
			if !handled {
				var code byte
				code, err = q.execute(command[:])
				status = uint16(code)
			}
		}
		if err != nil {
			return completed, q.fail(err)
		}
		nextHead := (q.sqHead + 1) % q.sqDepth
		var completion [adminCQEntrySize]byte
		binary.LittleEndian.PutUint32(completion[:], result)
		binary.LittleEndian.PutUint16(completion[8:], nextHead)
		binary.LittleEndian.PutUint16(completion[10:], q.sqID)
		binary.LittleEndian.PutUint16(completion[12:], binary.LittleEndian.Uint16(command[2:]))
		statusField := status << 1
		if q.phase {
			statusField |= 1
		}
		binary.LittleEndian.PutUint16(completion[14:], statusField)
		address := q.cqBase + uint64(q.cqTail)*adminCQEntrySize
		if err := q.mem.WriteGuest(address, completion[:14]); err != nil {
			return completed, q.fail(fmt.Errorf("write NVMe completion: %w", err))
		}
		if err := q.mem.WriteGuest(address+14, completion[14:]); err != nil {
			return completed, q.fail(fmt.Errorf("publish NVMe completion: %w", err))
		}
		q.sqHead = nextHead
		q.cqUsed++
		q.cqTail++
		if q.cqTail == q.cqDepth {
			q.cqTail = 0
			q.phase = !q.phase
		}
		completed++
		if q.executeIO != nil && q.stats != nil {
			q.stats.record(command[:], status, q.identity.BlockSize, time.Since(started))
		}
		if q.executeIO != nil && q.onIOComplete != nil {
			q.onIOComplete(q.sqID, command[0], binary.LittleEndian.Uint32(command[4:]), binary.LittleEndian.Uint64(command[40:]), status)
		}
	}
	if completed > 0 && q.notify != nil {
		if err := q.notify(); err != nil {
			return completed, q.fail(fmt.Errorf("notify NVMe completion: %w", err))
		}
	}
	return completed, nil
}
func (q *AdminQueue) fail(err error) error { q.fault = err; return err }

func (q *AdminQueue) execute(command []byte) (byte, error) {
	if command[0] == 0x02 {
		return q.firmwareLog(command)
	}
	if command[0] != 0x06 {
		return statusInvalidOpcode, nil
	}
	if command[1]&0xc0 != 0 {
		return statusInvalidField, nil
	}
	nsid := binary.LittleEndian.Uint32(command[4:])
	cns := command[40]
	var data [IdentifySize]byte
	switch cns {
	case 0:
		// NN is 1, so every other NSID is invalid (NVMe 1.4 Identify CNS
		// 00h). Without Namespace Management, the broadcast NSID is too.
		if nsid != 1 {
			return statusInvalidNamespace, nil
		}
		data, _ = q.identity.IdentifyNamespace()
	case 1:
		data, _ = q.identity.IdentifyController()
	case 3: // Empty namespace identification descriptor list.
		if nsid != 1 {
			return statusInvalidNamespace, nil
		}
	case 2:
		if nsid == math.MaxUint32 {
			return statusInvalidNamespace, nil
		}
		if nsid < 1 {
			binary.LittleEndian.PutUint32(data[:], 1)
		}
	default:
		return statusInvalidField, nil
	}
	prp1, prp2 := binary.LittleEndian.Uint64(command[24:]), binary.LittleEndian.Uint64(command[32:])
	if err := WritePRP(q.mem, q.pageSize, prp1, prp2, data[:]); err != nil {
		if errors.Is(err, ErrPRP) {
			return statusInvalidField, nil
		}
		return 0, fmt.Errorf("write NVMe identify data: %w", err)
	}
	return 0, nil
}

// firmwareLog implements the firmware-slot information log only. We do not
// synthesize SMART health or error history for the backing disk.
func (q *AdminQueue) firmwareLog(command []byte) (byte, error) {
	d10 := binary.LittleEndian.Uint32(command[40:44])
	nsid := binary.LittleEndian.Uint32(command[4:8])
	// This controller does not advertise extended NUMD or log offsets.
	if command[1]&0xc3 != 0 || (nsid != 0 && nsid != math.MaxUint32) || d10&0x00007f00 != 0 ||
		d10&0xf0000000 != 0 || d10&0xff != 3 || binary.LittleEndian.Uint64(command[16:24]) != 0 ||
		binary.LittleEndian.Uint64(command[44:52]) != 0 || binary.LittleEndian.Uint64(command[52:60]) != 0 ||
		binary.LittleEndian.Uint32(command[60:64]) != 0 {
		return statusInvalidField, nil
	}
	length := int((d10>>16&0xfff)+1) * 4
	data := make([]byte, length)
	data[0] = 1 // Active slot 1; no pending activation.
	if length > 8 {
		var revision [8]byte
		version := "1.0"
		if q.identity.Provider == GCE {
			version = "2"
		}
		padASCII(revision[:], version)
		copy(data[8:], revision[:])
	}
	if err := WritePRP(q.mem, q.pageSize, binary.LittleEndian.Uint64(command[24:32]), binary.LittleEndian.Uint64(command[32:40]), data); err != nil {
		if errors.Is(err, ErrPRP) {
			return statusInvalidField, nil
		}
		return 0, fmt.Errorf("write NVMe firmware log: %w", err)
	}
	return 0, nil
}
