// SPDX-License-Identifier: MIT OR Apache-2.0

package gvnic

// Admin and queue resource formats: DPDK gVNIC base, MIT:
// https://github.com/DPDK/dpdk/blob/main/drivers/net/gve/base/gve_adminq.h

import (
	"encoding/binary"
	"fmt"
	"os"
)

// BAR doorbell indices assigned by this experimental implementation.
const (
	GQIIRQDoorbellBase = 0
	GQITXDoorbell      = 2
	GQIRXDoorbell      = 3
	DefaultMTU         = 9000
	MaxMTU             = 9000
	MinMTU             = 68
	ethernetOverhead   = 22
)

type guestRange struct{ base, size uint64 }

func (a guestRange) valid(alignment uint64) bool {
	return a.base != 0 && a.size != 0 && a.base%alignment == 0 && a.base <= ^uint64(0)-a.size
}
func (a guestRange) overlaps(b guestRange) bool {
	return a.base < b.base+b.size && b.base < a.base+a.size
}

type gqiResources struct {
	counters, irqs                         guestRange
	numCounters, numIRQs, stride, msixBase uint32
	raw                                    bool
}

// MaxQueuePairs is the model's maximum number of GQI TX/RX queue pairs.
const MaxQueuePairs = 8

const maxGQIQueues = MaxQueuePairs

type txState struct {
	queue        *GQITxQueue
	vector       uint32
	regions      []guestRange
	pending      bool
	sendBlocked  bool
	blockedFrame [32]byte
}
type rxState struct {
	queue         *GQIRxQueue
	vector        uint32
	regions       []guestRange
	pending       bool
	oversizeDrops uint64
	noBufferDrops uint64
}

// GQIManager serializes queue, admin, packet, and interrupt operations.
type GQIManager struct {
	mem        AdminMemory
	pages      *PageLists
	adminBase  uint64
	vectors    uint32
	queueCount uint32
	qplOnly    bool
	resources  *gqiResources
	stats      *gqiStats
	rss        *rssConfig
	mtu        uint32
	nextTX     uint32
	tx         [maxGQIQueues]txState
	rx         [maxGQIQueues]rxState
	interrupts InterruptSink
	irqArmed   [2 * maxGQIQueues]bool
}

func queueLimit(vectors uint32) uint32 {
	if vectors < 3 {
		return 1
	}
	return min(uint32(maxGQIQueues), (vectors-1)/2)
}

// Reserve one TX page and two RX pages per advertised queue pair.
func queueLimitForPages(vectors, pages uint32) uint32 {
	return min(queueLimit(vectors), pages/3)
}
func (m *GQIManager) queueLimit() uint32 {
	if m.queueCount != 0 {
		return m.queueCount
	}
	return queueLimit(m.vectors)
}

func (m *GQIManager) txDoorbell(id uint32) uint32 { return 2*m.queueLimit() + id }
func (m *GQIManager) rxDoorbell(id uint32) uint32 { return 3*m.queueLimit() + id }
func (m *GQIManager) hasQueues() bool {
	for i := range m.tx {
		if m.tx[i].queue != nil || m.rx[i].queue != nil {
			return true
		}
	}
	return false
}
func (m *GQIManager) TX() *GQITxQueue          { return m.tx[0].queue }
func (m *GQIManager) RX() *GQIRxQueue          { return m.rx[0].queue }
func (m *GQIManager) TXVector() (uint32, bool) { return m.tx[0].vector, m.tx[0].queue != nil }
func (m *GQIManager) RXVector() (uint32, bool) { return m.rx[0].vector, m.rx[0].queue != nil }

// IRQVector maps an interrupt doorbell index to its configured MSI-X vector.
func (m *GQIManager) IRQVector(index uint32) (uint32, bool) {
	if m.resources == nil || index-GQIIRQDoorbellBase >= m.resources.numIRQs {
		return 0, false
	}
	return m.resources.msixBase + index - GQIIRQDoorbellBase, true
}

// ManagementVector identifies the MSI-X vector immediately outside the
// configured data notification range. Before resource configuration no
// guest vector assignment has been established.
func (m *GQIManager) ManagementVector() (uint32, bool) {
	if m.resources == nil {
		return 0, false
	}
	end := m.resources.msixBase + m.resources.numIRQs
	if end < m.vectors {
		return end, true
	}
	if m.resources.msixBase != 0 {
		return m.resources.msixBase - 1, true
	}
	return 0, false
}

func (m *GQIManager) reset() {
	m.tx, m.rx = [maxGQIQueues]txState{}, [maxGQIQueues]rxState{}
	m.resources = nil
	m.stats, m.rss = nil, nil
	m.mtu = m.maximumMTU()
	m.nextTX = 0
	m.irqArmed = [2 * maxGQIQueues]bool{}
}

// freeRanges validates all regions against the admin ring, configured shared
// resources, live queues and each other. Actual mappings are checked by DMA.
func (m *GQIManager) freeRanges(regions []guestRange) bool {
	occupied := []guestRange{{m.adminBase, PageSize}}
	if m.resources != nil {
		occupied = append(occupied, m.resources.counters, m.resources.irqs)
	}
	if m.stats != nil {
		occupied = append(occupied, m.stats.region)
	}
	for i := range m.tx {
		occupied = append(occupied, m.tx[i].regions...)
		occupied = append(occupied, m.rx[i].regions...)
		if q := m.rx[i].queue; q != nil && q.pageID == RawAddressingID && q.pending != nil {
			for _, frag := range q.pending.fragments {
				for _, seg := range frag.segments {
					occupied = append(occupied, guestRange{seg.Address, seg.Length})
				}
			}
		}
	}
	for _, r := range regions {
		for _, old := range occupied {
			if r.overlaps(old) {
				return false
			}
		}
		occupied = append(occupied, r)
	}
	return true
}

func (m *GQIManager) queueRanges(id uint32, regions ...guestRange) ([]guestRange, bool) {
	if id == RawAddressingID {
		return regions, m.freeRanges(regions)
	}
	pages, ok := m.pages.lists[id]
	if !ok {
		return nil, false
	}
	for _, page := range pages {
		regions = append(regions, guestRange{page, PageSize})
	}
	return regions, m.freeRanges(regions)
}

func (m *GQIManager) writeWord(addr uint64, value uint32) error {
	var word [4]byte
	binary.BigEndian.PutUint32(word[:], value)
	if err := m.mem.WriteGuest(addr, word[:]); err != nil {
		return fmt.Errorf("write gVNIC queue resources: %w", err)
	}
	return nil
}

// prepare applies a reversible state transition before status publication.
// finish releases removed resources only after that publication succeeds.
func (m *GQIManager) prepare(cmd []byte) (status uint32, rollback, finish func(), err error) {
	u32 := func(off int) uint32 { return binary.BigEndian.Uint32(cmd[off:]) }
	u64 := func(off int) uint64 { return binary.BigEndian.Uint64(cmd[off:]) }
	u16 := func(off int) uint16 { return binary.BigEndian.Uint16(cmd[off:]) }
	switch u32(0) {
	case 10:
		return m.prepareRSS(cmd)
	case 11: // set driver parameter: MTU
		value := u64(16)
		if u32(8) != 1 || u32(12) != 0 || value < MinMTU || value > uint64(m.maximumMTU()) {
			return StatusInvalid, nil, nil, nil
		}
		for i := range m.tx {
			if (m.tx[i].queue != nil && (m.tx[i].queue.tso != nil || m.tx[i].queue.pending != 0)) || (m.rx[i].queue != nil && m.rx[i].queue.pending != nil) {
				return StatusPrecondition, nil, nil, nil
			}
		}
		old := m.mtu
		m.mtu = uint32(value)
		return StatusPassed, func() { m.mtu = old }, nil, nil
	case 13: // report synthetic link speed in Mbps
		r := guestRange{u64(8), 8}
		if !r.valid(8) || !m.freeRanges([]guestRange{r}) {
			return StatusInvalid, nil, nil, nil
		}
		var speed [8]byte
		binary.BigEndian.PutUint64(speed[:], 10000)
		if err := m.mem.WriteGuest(r.base, speed[:]); err != nil {
			return 0, nil, nil, fmt.Errorf("write gVNIC link speed: %w", err)
		}
		return StatusPassed, nil, nil, nil
	case 12:
		return m.prepareStats(cmd)
	case 2: // configure device resources
		if m.resources != nil {
			return StatusAlreadyExists, nil, nil, nil
		}
		nc, ni, stride, base := u32(24), u32(28), u32(32), u32(36)
		if nc < 2*m.queueLimit() || nc > 4096 || ni == 0 || ni > 2*m.queueLimit() || stride < 4 || stride > PageSize || stride&3 != 0 ||
			base >= m.vectors || ni > m.vectors-base || (cmd[40] != 0 && cmd[40] != 1 && cmd[40] != 2) || (m.qplOnly && cmd[40] == 1) {
			return StatusInvalid, nil, nil, nil
		}
		r := &gqiResources{counters: guestRange{u64(8), uint64(nc) * 4}, irqs: guestRange{u64(16), uint64(ni-1)*uint64(stride) + 4}, numCounters: nc, numIRQs: ni, stride: stride, msixBase: base, raw: cmd[40] == 1}
		if !r.counters.valid(4) || !r.irqs.valid(4) || !m.freeRanges([]guestRange{r.counters, r.irqs}) {
			return StatusInvalid, nil, nil, nil
		}
		for i := uint32(0); i < ni; i++ {
			if err := m.writeWord(r.irqs.base+uint64(i)*uint64(stride), GQIIRQDoorbellBase+i); err != nil {
				return 0, nil, nil, err
			}
		}
		m.resources = r
		if os.Getenv("POUF_GVE_TRACE") != "" {
			fmt.Fprintf(os.Stderr, "gve queue format %d\n", cmd[40])
		}
		return StatusPassed, func() { m.resources = nil }, nil, nil
	case 9: // deconfigure resources
		if m.resources == nil {
			return StatusPrecondition, nil, nil, nil
		}
		if m.hasQueues() {
			return StatusPrecondition, nil, nil, nil
		}
		old := m.resources
		armed := m.irqArmed
		m.resources = nil
		m.irqArmed = [2 * maxGQIQueues]bool{}
		return StatusPassed, func() { m.resources = old; m.irqArmed = armed }, func() { m.stats = nil }, nil
	case 5: // create TX queue
		if m.resources == nil {
			return StatusPrecondition, nil, nil, nil
		}
		id := u32(8)
		if id >= m.queueLimit() || u32(12) != 0 || u32(36) >= m.resources.numIRQs || u64(40) != 0 || u16(50) != 0 {
			return StatusInvalid, nil, nil, nil
		}
		if m.tx[id].queue != nil {
			return StatusAlreadyExists, nil, nil, nil
		}
		depth := uint32(u16(48))
		if depth == 0 {
			depth = 256
		}
		qres, ring := guestRange{u64(16), 64}, guestRange{u64(24), uint64(depth) * 16}
		if !qres.valid(64) || !ring.valid(16) {
			return StatusInvalid, nil, nil, nil
		}
		if (u32(32) == RawAddressingID) != m.resources.raw {
			return StatusInvalid, nil, nil, nil
		}
		regions, ok := m.queueRanges(u32(32), qres, ring)
		if !ok {
			return StatusInvalid, nil, nil, nil
		}
		queue, e := NewGQITxQueue(m.mem, m.pages, u32(32), ring.base, m.resources.counters.base+uint64(id)*4, depth)
		if e != nil {
			return StatusInvalid, nil, nil, nil
		}
		queue.queueID = id
		if m.resources.raw {
			queue.dmaAllowed = func(r guestRange) bool { return m.freeRanges([]guestRange{r}) }
		}
		if e = m.writeWord(qres.base, m.txDoorbell(id)); e == nil {
			e = m.writeWord(qres.base+4, id)
		}
		if e != nil {
			_ = queue.Close()
			return 0, nil, nil, e
		}
		m.tx[id] = txState{queue: queue, regions: regions, vector: m.resources.msixBase + u32(36)}
		return StatusPassed, func() { m.tx[id] = txState{}; _ = queue.Close() }, nil, nil
	case 6: // create RX queue
		if m.resources == nil {
			return StatusPrecondition, nil, nil, nil
		}
		id := u32(8)
		if id >= m.queueLimit() || u32(12) != id || u32(16) != 0 || u32(20) >= m.resources.numIRQs || u16(56) != 0 || cmd[58] != 0 {
			return StatusInvalid, nil, nil, nil
		}
		if m.rx[id].queue != nil {
			return StatusAlreadyExists, nil, nil, nil
		}
		depth := uint32(u16(52))
		if depth == 0 {
			depth = 256
		}
		bufSize := u16(54)
		if bufSize == 0 {
			bufSize = 2048
		}
		qres, desc, slots := guestRange{u64(24), 64}, guestRange{u64(32), uint64(depth) * 64}, guestRange{u64(40), uint64(depth) * 8}
		if !qres.valid(64) || !desc.valid(64) || !slots.valid(8) {
			return StatusInvalid, nil, nil, nil
		}
		if (u32(48) == RawAddressingID) != m.resources.raw {
			return StatusInvalid, nil, nil, nil
		}
		regions, ok := m.queueRanges(u32(48), qres, desc, slots)
		if !ok {
			return StatusInvalid, nil, nil, nil
		}
		queue, e := NewGQIRxQueue(m.mem, m.pages, u32(48), desc.base, slots.base, depth, bufSize)
		if e != nil {
			return StatusInvalid, nil, nil, nil
		}
		if m.resources.raw {
			queue.dmaAllowed = func(r guestRange) bool { return m.freeRanges([]guestRange{r}) }
		}
		if e = m.writeWord(qres.base, m.rxDoorbell(id)); e == nil {
			e = m.writeWord(qres.base+4, m.queueLimit()+id)
		}
		if e != nil {
			_ = queue.Close()
			return 0, nil, nil, e
		}
		m.rx[id] = rxState{queue: queue, regions: regions, vector: m.resources.msixBase + u32(20)}
		return StatusPassed, func() { m.rx[id] = rxState{}; _ = queue.Close() }, nil, nil
	case 7: // destroy TX queue
		id := u32(8)
		if id >= m.queueLimit() {
			return StatusInvalid, nil, nil, nil
		}
		old := m.tx[id]
		if old.queue == nil {
			return StatusNotFound, nil, nil, nil
		}
		if old.queue.pending != 0 || old.queue.tso != nil || old.queue.head != old.queue.tail {
			return StatusPrecondition, nil, nil, nil
		}
		m.tx[id] = txState{}
		return StatusPassed, func() { m.tx[id] = old }, func() {
			_ = old.queue.Close()
			if !m.hasQueues() {
				m.stats = nil
			}
		}, nil
	case 8: // destroy RX queue
		id := u32(8)
		if id >= m.queueLimit() {
			return StatusInvalid, nil, nil, nil
		}
		old := m.rx[id]
		if old.queue == nil {
			return StatusNotFound, nil, nil, nil
		}
		if old.queue.pending != nil {
			return StatusPrecondition, nil, nil, nil
		}
		m.rx[id] = rxState{}
		return StatusPassed, func() { m.rx[id] = old }, func() {
			_ = old.queue.Close()
			if !m.hasQueues() {
				m.stats = nil
			}
		}, nil
	}
	return StatusUnimplemented, nil, nil, nil
}

// Queue discovery reserves at least two RX pages, and eight for jumbo frames.
// Eight 2048-byte RX buffers accommodate a maximum-size frame and its padding.
func gqiPageBudgets(perQueue uint32) (tx, rx uint32) {
	if perQueue < 3 {
		return 0, 0
	}
	reserveRX := uint32(2)
	if perQueue >= 11 {
		reserveRX = 8
	}
	tx = min(uint32(16), perQueue-reserveRX)
	for n := uint32(1); n <= 256 && n <= perQueue-tx; n <<= 1 {
		rx = n
	}
	return tx, rx
}

func (m *GQIManager) maximumMTU() uint32 {
	if m.pages == nil {
		return 1500
	}
	tx, rx := gqiPageBudgets(m.pages.limit / m.queueLimit())
	if tx < 3 || rx < 8 {
		return 1500
	}
	return MaxMTU
}

// frameLimit includes Ethernet plus up to two VLAN tags.
func (m *GQIManager) frameLimit() uint32 {
	if m.mtu == 0 {
		return m.maximumMTU() + ethernetOverhead
	}
	return m.mtu + ethernetOverhead
}
