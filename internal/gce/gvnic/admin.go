// SPDX-License-Identifier: MIT OR Apache-2.0

package gvnic

// Interface reference: DPDK gVNIC admin queue definitions, MIT:
// https://github.com/DPDK/dpdk/blob/main/drivers/net/gve/base/gve_adminq.h

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	AdminEntrySize             = 64
	AdminRingDepth             = 64
	StatusPassed        uint32 = 1
	StatusInvalid       uint32 = 0xfffffff7
	StatusAlreadyExists uint32 = 0xfffffff1
	StatusPrecondition  uint32 = 0xfffffff5
	StatusNotFound      uint32 = 0xfffffff8
	StatusUnimplemented uint32 = 0xfffffffe
)

var ErrAdmin = errors.New("invalid gVNIC admin queue")

// AdminMemory accesses normal guest RAM. Operations are complete-or-error,
// ordered, and aligned four-byte writes are atomic. The transport must reject
// MMIO and ROM and serialize calls with device reset and other queue activity.
type AdminMemory interface {
	Memory
	WriteGuest(address uint64, data []byte) error
}

// AdminQueue implements bounded big-endian command processing. Packet queue
// lifecycle is available only when explicitly enabled by the transport.
type AdminQueue struct {
	mem        AdminMemory
	pages      *PageLists
	base       uint64
	descriptor *DeviceDescriptor
	gqi        *GQIManager
	qplOnly    bool
	head, tail uint32
}

// EnableGQI opts into the experimental QPL queue lifecycle. The transport must
// implement the doorbell indices and MSI-X notifications returned to the guest.
func (q *AdminQueue) EnableGQI(vectors uint32) (*GQIManager, error) {
	if q.gqi != nil || vectors < 3 || vectors > 2048 || q.pages.limit < 3 || q.head != 0 || q.tail != 0 {
		return nil, ErrAdmin
	}
	q.gqi = &GQIManager{mem: q.mem, pages: q.pages, adminBase: q.base, vectors: vectors, queueCount: queueLimitForPages(vectors, q.pages.limit), qplOnly: q.qplOnly}
	q.gqi.mtu = q.gqi.maximumMTU()
	return q.gqi, nil
}

func NewAdminQueue(mem AdminMemory, pageLimit uint32, base uint64) (*AdminQueue, error) {
	if mem == nil || base == 0 || base&(PageSize-1) != 0 || base > ^uint64(0)-PageSize {
		return nil, ErrAdmin
	}
	pages, err := NewPageLists(pageLimit)
	if err != nil {
		return nil, err
	}
	return &AdminQueue{mem: mem, pages: pages, base: base}, nil
}

// DeviceDescriptor is the immutable prototype discovery response. Its queue
// values are planning limits, not evidence that queues or packets are supported.
type DeviceDescriptor struct{ mac [6]byte }

// EnableDiscovery configures a synthetic MAC before a PCI transport is active.
func (q *AdminQueue) EnableDiscovery(mac [6]byte) error {
	if mac == [6]byte{} || mac[0]&1 != 0 || q.descriptor != nil {
		return ErrAdmin
	}
	q.descriptor = &DeviceDescriptor{mac: mac}
	return nil
}

func (q *AdminQueue) deviceDescription() [80]byte {
	var out [80]byte
	binary.BigEndian.PutUint64(out[0:8], uint64(q.pages.limit))
	binary.BigEndian.PutUint16(out[10:12], 256)
	binary.BigEndian.PutUint16(out[12:14], 256)
	queues := uint32(1)
	if q.gqi != nil {
		queues = q.gqi.queueLimit()
	}
	binary.BigEndian.PutUint16(out[14:16], uint16(queues))
	binary.BigEndian.PutUint16(out[16:18], 1500)
	binary.BigEndian.PutUint16(out[18:20], uint16(2*queues))
	txPages, rxPages := uint32(1), uint32(0)
	if q.gqi != nil {
		txPages, rxPages = gqiPageBudgets(q.pages.limit / queues)
		// In QPL mode each receive slot must have a backing page.
		binary.BigEndian.PutUint16(out[12:14], uint16(rxPages))
	} else {
		for n := uint32(1); n <= 256 && n <= q.pages.limit-txPages; n <<= 1 {
			rxPages = n
		}
	}
	binary.BigEndian.PutUint16(out[20:22], uint16(txPages))
	binary.BigEndian.PutUint16(out[22:24], uint16(rxPages))
	copy(out[24:30], q.descriptor.mac[:])
	binary.BigEndian.PutUint16(out[32:34], 40)
	if q.gqi != nil && q.gqi.maximumMTU() == MaxMTU {
		// QPL feature mask and the separate jumbo-frame discovery option.
		binary.BigEndian.PutUint16(out[30:32], 3)
		binary.BigEndian.PutUint16(out[32:34], uint16(len(out)))
		binary.BigEndian.PutUint16(out[40:42], 3)
		binary.BigEndian.PutUint16(out[42:44], 4)
		binary.BigEndian.PutUint32(out[48:52], 1<<2)
		binary.BigEndian.PutUint16(out[52:54], 8)
		binary.BigEndian.PutUint16(out[54:56], 8)
		binary.BigEndian.PutUint32(out[60:64], 1<<2)
		binary.BigEndian.PutUint16(out[64:66], MaxMTU)
		if q.qplOnly {
			binary.BigEndian.PutUint16(out[30:32], 2)
			binary.BigEndian.PutUint16(out[32:34], 68)
		} else {
			binary.BigEndian.PutUint16(out[68:70], 2) // GQI raw DMA
			binary.BigEndian.PutUint16(out[70:72], 4)
			binary.BigEndian.PutUint32(out[76:80], 1<<2)
		}
	} else if q.gqi != nil {
		binary.BigEndian.PutUint16(out[30:32], 1)
		binary.BigEndian.PutUint16(out[32:34], 52)
		option := uint16(2) // GQI raw DMA
		if q.qplOnly {
			option = 3 // GQI queue page lists
		}
		binary.BigEndian.PutUint16(out[40:42], option)
		binary.BigEndian.PutUint16(out[42:44], 4)
	}
	return out
}

// Doorbell receives the cumulative 32-bit producer counter. One ring slot is
// reserved, and invalid advances do not alter the current producer counter.
func (q *AdminQueue) Doorbell(tail uint32) error {
	pending := q.tail - q.head
	added := tail - q.tail
	if added > (AdminRingDepth-1)-pending {
		return ErrAdmin
	}
	q.tail = tail
	return nil
}

// EventCounter reports the number of commands whose status was published.
func (q *AdminQueue) EventCounter() uint32 { return q.head }

// PageLists returns the device-owned page registry. The transport must serialize
// access; active queue references prevent unregistration.
func (q *AdminQueue) PageLists() *PageLists { return q.pages }

// Process handles at most budget commands. On a guest-memory error, the failing
// command stays pending; prior completions stay visible. Status publication is
// an atomic ordered four-byte write before the event counter advances.
func (q *AdminQueue) Process(budget int) (int, error) {
	if budget < 0 || budget > AdminRingDepth-1 {
		return 0, ErrAdmin
	}
	done := 0
	for done < budget && q.head != q.tail {
		address := q.base + uint64(q.head&(AdminRingDepth-1))*AdminEntrySize
		var cmd [AdminEntrySize]byte
		if err := q.mem.ReadGuest(address, cmd[:]); err != nil {
			return done, fmt.Errorf("read gVNIC admin command: %w", err)
		}
		status := StatusUnimplemented
		var rollback func()
		var finish func()
		switch binary.BigEndian.Uint32(cmd[:4]) {
		case 1:
			if q.descriptor == nil {
				break
			}
			addr := binary.BigEndian.Uint64(cmd[8:16])
			version := binary.BigEndian.Uint32(cmd[16:20])
			available := binary.BigEndian.Uint32(cmd[20:24])
			out := q.deviceDescription()
			length := uint64(40)
			declared := uint64(binary.BigEndian.Uint16(out[32:34]))
			if binary.BigEndian.Uint16(out[30:32]) != 0 && uint64(available) >= declared {
				length = declared
			}
			if declared == 80 && available >= 68 && available < 80 {
				length = 68
				binary.BigEndian.PutUint16(out[30:32], 2)
				binary.BigEndian.PutUint16(out[32:34], 68)
			}
			if length == 40 {
				binary.BigEndian.PutUint16(out[30:32], 0)
				binary.BigEndian.PutUint16(out[32:34], 40)
			}
			if version != 1 || available < 40 || addr == 0 || addr > ^uint64(0)-length ||
				(addr < q.base+PageSize && q.base < addr+length) ||
				(q.gqi != nil && !q.gqi.freeRanges([]guestRange{{addr, length}})) {
				status = StatusInvalid
				break
			}
			if err := q.mem.WriteGuest(addr, out[:length]); err != nil {
				return done, fmt.Errorf("write gVNIC device description: %w", err)
			}
			status = StatusPassed
		case 3:
			id := binary.BigEndian.Uint32(cmd[8:12])
			count := binary.BigEndian.Uint32(cmd[12:16])
			list := binary.BigEndian.Uint64(cmd[16:24])
			err := q.pages.Register(q.mem, id, count, list)
			switch {
			case err == nil:
				status = StatusPassed
				rollback = func() { _ = q.pages.Unregister(id) }
			case errors.Is(err, ErrPageListExists):
				status = StatusAlreadyExists
			case errors.Is(err, ErrPageList):
				status = StatusInvalid
			default:
				return done, err
			}
		case 4:
			id := binary.BigEndian.Uint32(cmd[8:12])
			old, ok := q.pages.lists[id]
			if !ok {
				status = StatusNotFound
			} else if q.pages.refs[id] != 0 {
				status = StatusPrecondition
			} else {
				_ = q.pages.Unregister(id)
				status = StatusPassed
				rollback = func() { q.pages.lists[id] = old; q.pages.total += uint32(len(old)) }
			}
		case 2, 5, 6, 7, 8, 9, 10, 11, 12, 13:
			if q.gqi != nil {
				var err error
				status, rollback, finish, err = q.gqi.prepare(cmd[:])
				if err != nil {
					return done, err
				}
			}
		}
		var raw [4]byte
		binary.BigEndian.PutUint32(raw[:], status)
		if err := q.mem.WriteGuest(address+4, raw[:]); err != nil {
			if rollback != nil {
				rollback()
			}
			return done, fmt.Errorf("write gVNIC admin status: %w", err)
		}
		if finish != nil {
			finish()
		}
		q.head++
		done++
	}
	return done, nil
}

// Reset requires all transport and queue operations to have been quiesced.
func (q *AdminQueue) Reset() {
	q.head, q.tail = 0, 0
	if q.gqi != nil {
		q.gqi.reset()
	}
	q.pages.Reset()
}
