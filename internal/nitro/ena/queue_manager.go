// SPDX-License-Identifier: MIT OR Apache-2.0

package ena

import "encoding/binary"

const (
	// MaxQueuePairs is the number of balanced transmit/receive queue pairs.
	MaxQueuePairs = 8
	// MaxIOQueues is the number of implemented I/O queue IDs. Submission and
	// completion queues share this ID space, which TX and RX split evenly.
	MaxIOQueues         = 2 * MaxQueuePairs
	maxIOQueues         = MaxIOQueues
	AdminStatusResource = 1
	AdminStatusIllegal  = 5
	AdminStatusBusy     = 7
	// Experimental register layout reserved for the future PCI transport.
	SQDoorbellBase = 0x1000
	CQUnmaskBase   = 0x2000
)

type completionQueue struct {
	config QueueConfig
	owner  int // -1 means no submission queue is attached
}

type submissionQueue struct {
	config QueueConfig
	queue  *IOQueue
}

// QueueManager owns bounded queue pairs. Calls must be serialized with all
// admin, doorbell, packet, and reset operations by the eventual transport.
// This prototype requires one CQ per SQ, matching depths and host-memory queues.
type QueueManager struct {
	adminSQ, adminCQ, adminSize uint64
	eventBase, eventSize        uint64
	vectorCount                 uint32
	eventGroups                 uint32
	rxOffloads                  uint32
	mtu                         uint32
	rssTable                    [128]uint16
	rssKey                      [40]byte
	rssInit                     uint32
	rssFields                   [16]uint16
	rssSort                     uint16
	rssConfigured               bool
	host                        *hostAttributes
	stats                       basicStats
	mem                         AdminMemory
	cq                          [maxIOQueues]*completionQueue
	sq                          [maxIOQueues]*submissionQueue
}

func NewQueueManager(mem AdminMemory) (*QueueManager, error) {
	if mem == nil {
		return nil, ErrQueueConfig
	}
	return &QueueManager{mem: mem, rxOffloads: 15, mtu: 1500, rssKey: rssKey, rssFields: rssSupportedFields}, nil
}

// Queue returns a live queue for the PCI transport to service.
func (m *QueueManager) Queue(id uint16) (*IOQueue, bool) {
	if id >= maxIOQueues || m.sq[id] == nil {
		return nil, false
	}
	return m.sq[id].queue, true
}

// CompletionConfig returns the interrupt and vector configuration for a CQ.
func (m *QueueManager) CompletionConfig(id uint16) (QueueConfig, bool) {
	if id >= maxIOQueues || m.cq[id] == nil {
		return QueueConfig{}, false
	}
	return m.cq[id].config, true
}

// Reset drops all queues. The transport must quiesce all work before calling.
func (m *QueueManager) Reset() {
	for i := range m.sq {
		if m.sq[i] != nil {
			m.sq[i].queue.Reset()
		}
		m.sq[i], m.cq[i] = nil, nil
	}
	m.rxOffloads = 15
	m.mtu = 1500
	m.rssTable, m.rssConfigured = [128]uint16{}, false
	m.rssKey, m.rssInit = rssKey, 0
	m.rssFields, m.rssSort = rssSupportedFields, 0
	m.host = nil
	m.stats = basicStats{}
}

func overlaps(a, alen, b, blen uint64) bool { return a < b+blen && b < a+alen }
func (m *QueueManager) occupied(base, size uint64) bool {
	if m.eventSize != 0 && overlaps(base, size, m.eventBase, m.eventSize) {
		return true
	}
	if m.adminSize != 0 && (overlaps(base, size, m.adminSQ, m.adminSize) || overlaps(base, size, m.adminCQ, m.adminSize)) {
		return true
	}
	for i := 0; i < maxIOQueues; i++ {
		if c := m.cq[i]; c != nil && overlaps(base, size, c.config.Base, uint64(c.config.Depth)*uint64(c.config.EntrySize)) {
			return true
		}
		if s := m.sq[i]; s != nil && overlaps(base, size, s.config.Base, uint64(s.config.Depth)*PacketDescriptorSize) {
			return true
		}
	}
	return false
}

// prepare builds a response and a reversible in-memory state transition.
// Nothing changes until commit is called. Rollback reverses that transition.
func (m *QueueManager) prepare(request []byte, response *[AdminCompletionSize]byte) (commit, rollback func()) {
	if request[3]&6 != 0 {
		return nil, nil
	}
	switch request[2] {
	case 8: // GET_FEATURE
		if request[17] != 2 && request[17] != 3 && request[17] != 7 && request[17] != 11 && request[17] != 26 && request[17] != 27 {
			return nil, nil
		}
		if request[16]&^byte(3) != 0 || request[19] != 0 {
			response[2] = AdminStatusMalformed
			return nil, nil
		}
		response[2] = 0
		if request[17] == 7 {
			// Version 1 has separate TX/RX queue and depth limits. The
			// device shares SQ and CQ IDs between TX and RX, so each
			// direction can use half of the available IDs concurrently.
			if request[18] < 1 {
				response[2] = AdminStatusUnsupported
				return nil, nil
			}
			response[8] = 1
			for off := 12; off < 28; off += 4 {
				binary.LittleEndian.PutUint32(response[off:off+4], maxIOQueues/2)
			}
			for off := 28; off < 44; off += 4 {
				binary.LittleEndian.PutUint32(response[off:off+4], 4096)
			}
			binary.LittleEndian.PutUint32(response[44:48], 255)
			binary.LittleEndian.PutUint16(response[48:50], 32)
			binary.LittleEndian.PutUint16(response[50:52], 32)
			return nil, nil
		}
		if request[17] == 3 {
			if request[18] != 0 {
				response[2] = AdminStatusUnsupported
				return nil, nil
			}
			// Zero timeout hints request the driver's own defaults. Both
			// TX and RX support at most 32 descriptors per packet.
			clear(response[8:40])
			binary.LittleEndian.PutUint16(response[20:22], 32)
			binary.LittleEndian.PutUint16(response[22:24], 32)
			return nil, nil
		}
		if request[17] == 27 {
			if request[18] != 0 {
				response[2] = AdminStatusUnsupported
				return nil, nil
			}
			binary.LittleEndian.PutUint32(response[8:12], 10000) // synthetic Mbps
			binary.LittleEndian.PutUint32(response[12:16], 1<<3) // 10 Gbit/s
			binary.LittleEndian.PutUint32(response[16:20], 1<<1) // full duplex
			return nil, nil
		}
		if request[17] == 26 {
			binary.LittleEndian.PutUint32(response[8:12], 1|1<<4) // link change and keep-alive
			binary.LittleEndian.PutUint32(response[12:16], m.eventGroups)
			return nil, nil
		}
		if request[17] != 2 {
			// IPv4 header and IPv4/IPv6 full and partial transport
			// checksums, plus IPv4/IPv6 TSO including ECN.
			binary.LittleEndian.PutUint32(response[8:12], 0xff)
			binary.LittleEndian.PutUint32(response[12:16], 15)
			binary.LittleEndian.PutUint32(response[16:20], m.rxOffloads)
			return nil, nil
		}
		binary.LittleEndian.PutUint32(response[8:12], maxIOQueues)
		binary.LittleEndian.PutUint32(response[12:16], 4096)
		binary.LittleEndian.PutUint32(response[16:20], maxIOQueues)
		binary.LittleEndian.PutUint32(response[20:24], 4096)
		// No LLQ support. Header-length hints are accepted up to 255 bytes.
		binary.LittleEndian.PutUint32(response[32:36], 255)
		binary.LittleEndian.PutUint16(response[36:38], 32)
		binary.LittleEndian.PutUint16(response[38:40], 32)
		return nil, nil
	case 9: // SET_FEATURE
		if request[17] == 14 {
			mtu := binary.LittleEndian.Uint32(request[20:24])
			if request[16]&^byte(3) != 0 || request[19] != 0 || mtu < 68 || mtu > MaxMTU {
				response[2] = AdminStatusIllegal
				return nil, nil
			}
			for _, entry := range m.sq {
				if entry != nil && (entry.queue.pending != nil || entry.queue.tso != nil) {
					response[2] = AdminStatusBusy
					return nil, nil
				}
			}
			old := m.mtu
			response[2] = 0
			return func() { m.mtu = mtu }, func() { m.mtu = old }
		}
		if request[17] != 26 {
			return nil, nil
		}
		groups := binary.LittleEndian.Uint32(request[24:28])
		if request[16]&^byte(3) != 0 || request[19] != 0 || groups & ^uint32(1|1<<4) != 0 {
			response[2] = AdminStatusIllegal
			return nil, nil
		}
		response[2] = 0
		previous := m.eventGroups
		return func() { m.eventGroups = groups }, func() { m.eventGroups = previous }
	case 3: // create completion queue
		cfg, err := ParseCreateCQ(request)
		if err != nil {
			response[2] = AdminStatusMalformed
			return nil, nil
		}
		if cfg.Interrupt && m.vectorCount != 0 && cfg.Vector >= m.vectorCount {
			response[2] = AdminStatusIllegal
			return nil, nil
		}
		if m.occupied(cfg.Base, uint64(cfg.Depth)*uint64(cfg.EntrySize)) {
			response[2] = AdminStatusIllegal
			return nil, nil
		}
		id := -1
		for i := range m.cq {
			if m.cq[i] == nil {
				id = i
				break
			}
		}
		if id < 0 {
			response[2] = AdminStatusResource
			return nil, nil
		}
		entry := &completionQueue{config: cfg, owner: -1}
		response[2] = 0
		binary.LittleEndian.PutUint16(response[8:10], uint16(id))
		binary.LittleEndian.PutUint16(response[10:12], cfg.Depth)
		binary.LittleEndian.PutUint32(response[20:24], CQUnmaskBase+uint32(id)*4)
		return func() { m.cq[id] = entry }, func() { m.cq[id] = nil }
	case 1: // create submission queue
		cfg, err := ParseCreateSQ(request)
		if err != nil {
			response[2] = AdminStatusMalformed
			return nil, nil
		}
		if cfg.CompletionID >= maxIOQueues || m.cq[cfg.CompletionID] == nil {
			response[2] = AdminStatusIllegal
			return nil, nil
		}
		cq := m.cq[cfg.CompletionID]
		if cq.owner >= 0 {
			response[2] = AdminStatusBusy
			return nil, nil
		}
		if cfg.Depth != cq.config.Depth || m.occupied(cfg.Base, uint64(cfg.Depth)*PacketDescriptorSize) {
			response[2] = AdminStatusIllegal
			return nil, nil
		}
		id := -1
		for i := range m.sq {
			if m.sq[i] == nil {
				id = i
				break
			}
		}
		if id < 0 {
			response[2] = AdminStatusResource
			return nil, nil
		}
		io, err := NewIOQueue(m.mem, cfg.Depth, cfg.Base, cq.config.Base, cq.config.EntrySize, uint16(id), cfg.Direction == 1)
		if err != nil {
			response[2] = AdminStatusIllegal
			return nil, nil
		}
		io.stats = &m.stats
		if !io.tx {
			io.rxOffloads = m.rxOffloads
			io.occupied = m.occupied
		}
		entry := &submissionQueue{config: cfg, queue: io}
		response[2] = 0
		binary.LittleEndian.PutUint16(response[8:10], uint16(id))
		binary.LittleEndian.PutUint32(response[12:16], SQDoorbellBase+uint32(id)*4)
		return func() { m.sq[id] = entry; cq.owner = id }, func() { m.sq[id] = nil; cq.owner = -1 }
	case 2: // destroy submission queue
		id := binary.LittleEndian.Uint16(request[4:6])
		direction := request[6]
		if request[7] != 0 || id >= maxIOQueues || m.sq[id] == nil || direction != m.sq[id].config.Direction<<5 {
			response[2] = AdminStatusIllegal
			return nil, nil
		}
		entry := m.sq[id]
		// Posted RX descriptors are empty buffers, not in-flight packets. The
		// serialized transport can discard them when the guest closes a queue.
		if entry.queue.pending != nil || (entry.queue.tx && entry.queue.sq.head != entry.queue.sq.tail) {
			response[2] = AdminStatusBusy
			return nil, nil
		}
		cq := m.cq[entry.config.CompletionID]
		response[2] = 0
		return func() { m.sq[id] = nil; cq.owner = -1 }, func() { m.sq[id] = entry; cq.owner = int(id) }
	case 4: // destroy completion queue
		id := binary.LittleEndian.Uint16(request[4:6])
		if request[6] != 0 || request[7] != 0 || id >= maxIOQueues || m.cq[id] == nil {
			response[2] = AdminStatusIllegal
			return nil, nil
		}
		entry := m.cq[id]
		if entry.owner >= 0 {
			response[2] = AdminStatusBusy
			return nil, nil
		}
		response[2] = 0
		return func() { m.cq[id] = nil }, func() { m.cq[id] = entry }
	}
	return nil, nil
}
