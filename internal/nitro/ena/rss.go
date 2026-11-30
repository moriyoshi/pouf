// SPDX-License-Identifier: MIT OR Apache-2.0

package ena

// ENA RSS admin format: DPDK ENA definitions, BSD-3-Clause:
// https://github.com/DPDK/dpdk/blob/main/drivers/net/ena/base/ena_defs/ena_admin_defs.h

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

const rssLogSize = 7
const rssEntries = 1 << rssLogSize

// Default Toeplitz key, restored on device reset.
var rssKey = [40]byte{
	0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2,
	0x41, 0x67, 0x25, 0x3d, 0x43, 0xa3, 0x8f, 0xb0,
	0xd0, 0xca, 0x2b, 0xcb, 0xae, 0x7b, 0x30, 0xb4,
	0x77, 0xcb, 0x2d, 0xa3, 0x80, 0x30, 0xf2, 0x0c,
	0x6a, 0x42, 0xb7, 0x3b, 0xbe, 0xac, 0x01, 0xfa,
}

func rssHash(tuple []byte) uint32 { return rssHashWithKey(tuple, &rssKey) }

func rssHashWithKey(tuple []byte, key *[40]byte) uint32 {
	if len(tuple) > len(key)-4 {
		return 0
	}
	window := binary.BigEndian.Uint32(key[:4])
	var result uint32
	bit := 32
	for _, octet := range tuple {
		for mask := byte(0x80); mask != 0; mask >>= 1 {
			if octet&mask != 0 {
				result ^= window
			}
			window = window<<1 | uint32(key[bit/8]>>(7-bit%8)&1)
			bit++
		}
	}
	return result
}

// Supported input fields for TCP4, UDP4, TCP6, UDP6, IP4, IP6,
// fragmented IPv4, non-IP, TCP6 with extensions, and other IPv6 extensions.
var rssSupportedFields = [16]uint16{0x3c, 0x3c, 0x3c, 0x3c, 0x0c, 0x0c, 0x0c, 0x03, 0x3c, 0x0c}

func rssPacketHash(packet []byte) uint32 { return rssPacketHashWithKey(packet, &rssKey) }

func rssPacketHashWithKey(packet []byte, key *[40]byte) uint32 {
	return rssPacketHashConfigured(packet, key, &rssSupportedFields, 0)
}

// rssPacketHashConfigured selects only the configured fields for the packet's
// protocol. Malformed or incomplete headers never read beyond the frame.
func rssPacketHashConfigured(packet []byte, key *[40]byte, fields *[16]uint16, sort uint16) uint32 {
	if len(packet) < 14 {
		return 0
	}
	etherType := binary.BigEndian.Uint16(packet[12:14])
	off := 14
	for tags := 0; etherType == 0x8100 || etherType == 0x88a8; tags++ {
		if tags == 2 || off+4 > len(packet) {
			return 0
		}
		etherType = binary.BigEndian.Uint16(packet[off+2:])
		off += 4
	}
	proto := 7
	var src, dst, sport, dport []byte
	src, dst = packet[6:12], packet[:6]
	switch etherType {
	case 0x0800:
		if off+20 > len(packet) || packet[off]>>4 != 4 {
			return 0
		}
		length := int(packet[off]&15) * 4
		total := int(binary.BigEndian.Uint16(packet[off+2:]))
		if length < 20 || total < length || total > len(packet)-off {
			return 0
		}
		src, dst = packet[off+12:off+16], packet[off+16:off+20]
		proto = 4
		if binary.BigEndian.Uint16(packet[off+6:])&0x3fff != 0 {
			proto = 6
		} else if off+length+4 <= off+total {
			switch packet[off+9] {
			case 6:
				proto = 0
			case 17:
				proto = 1
			}
			if proto < 2 {
				sport, dport = packet[off+length:off+length+2], packet[off+length+2:off+length+4]
			}
		}
	case 0x86dd:
		if off+40 > len(packet) || packet[off]>>4 != 6 {
			return 0
		}
		length := int(binary.BigEndian.Uint16(packet[off+4:]))
		if length > len(packet)-off-40 {
			return 0
		}
		src, dst = packet[off+8:off+24], packet[off+24:off+40]
		next, pos, end := packet[off+6], off+40, off+40+length
		extended, fragment := false, false
		for count := 0; ; count++ {
			if next != 0 && next != 43 && next != 60 && next != 51 && next != 44 {
				break
			}
			if count == 8 || pos+2 > end {
				return 0
			}
			extended = true
			size := (int(packet[pos+1]) + 1) * 8
			if next == 51 {
				size = (int(packet[pos+1]) + 2) * 4
			}
			if next == 44 {
				size, fragment = 8, true
			}
			if size < 8 || size > end-pos {
				return 0
			}
			next, pos = packet[pos], pos+size
			if fragment {
				break
			}
		}
		proto = 5
		if extended {
			proto = 9
		}
		if !fragment && pos+4 <= end {
			if next == 6 {
				if extended {
					proto = 8
				} else {
					proto = 2
				}
			}
			if next == 17 && !extended {
				proto = 3
			}
			if proto == 2 || proto == 3 || proto == 8 {
				sport, dport = packet[pos:pos+2], packet[pos+2:pos+4]
			}
		}
	}
	mask := fields[proto]
	if proto != 7 && sort&2 != 0 && bytes.Compare(dst, src) < 0 {
		src, dst = dst, src
	}
	if sport != nil && sort&4 != 0 && bytes.Compare(dport, sport) < 0 {
		sport, dport = dport, sport
	}
	var tuple []byte
	if proto == 7 {
		if mask&2 != 0 {
			tuple = append(tuple, src...)
		}
		if mask&1 != 0 {
			tuple = append(tuple, dst...)
		}
	} else {
		if mask&8 != 0 {
			tuple = append(tuple, src...)
		}
		if mask&4 != 0 {
			tuple = append(tuple, dst...)
		}
		if mask&32 != 0 {
			tuple = append(tuple, sport...)
		}
		if mask&16 != 0 {
			tuple = append(tuple, dport...)
		}
	}
	return rssHashWithKey(tuple, key)
}

func (m *QueueManager) rxQueueForCQ(cq uint16) (uint16, bool) {
	if cq >= maxIOQueues || m.cq[cq] == nil {
		return 0, false
	}
	owner := m.cq[cq].owner
	if owner < 0 || owner >= maxIOQueues || m.sq[owner] == nil || m.sq[owner].queue.tx {
		return 0, false
	}
	return uint16(owner), true
}

// rssDefaultTable describes the first receive queue selected by the fallback
// path. It provides a coherent starting table for a first inline update.
func (m *QueueManager) rssDefaultTable() ([rssEntries]uint16, bool) {
	var table [rssEntries]uint16
	bestOwner := maxIOQueues
	var bestCQ uint16
	for cq := range m.cq {
		owner, ok := m.rxQueueForCQ(uint16(cq))
		if ok && int(owner) < bestOwner {
			bestOwner, bestCQ = int(owner), uint16(cq)
		}
	}
	if bestOwner == maxIOQueues {
		return table, false
	}
	for i := range table {
		table[i] = bestCQ
	}
	return table, true
}

// prepareRSS supports a fixed 128-entry indirection table. A full-table update
// snapshots its control buffer; an inline update replaces exactly one entry.
func (m *QueueManager) prepareRSS(req []byte, resp *[AdminCompletionSize]byte) (commit, rollback func(), err error) {
	if req[16]&^byte(3) != 0 || req[18] > 1 || req[19] != 0 {
		resp[2] = AdminStatusMalformed
		return nil, nil, nil
	}
	mode := req[3] & 6
	if req[2] == 8 {
		binary.LittleEndian.PutUint16(resp[8:10], rssLogSize)
		binary.LittleEndian.PutUint16(resp[10:12], rssLogSize)
		binary.LittleEndian.PutUint16(resp[12:14], rssLogSize)
		resp[14] = 1 // single-entry updates supported
		binary.LittleEndian.PutUint32(resp[16:20], ^uint32(0))
		if mode == 0 {
			resp[2] = 0
			return nil, nil, nil
		}
	} else {
		index := binary.LittleEndian.Uint32(req[28:32])
		if binary.LittleEndian.Uint16(req[24:26]) != rssLogSize || req[26]&^byte(1) != 0 || req[27] != 0 {
			resp[2] = AdminStatusIllegal
			return nil, nil, nil
		}
		if index != ^uint32(0) {
			cq := binary.LittleEndian.Uint16(req[32:34])
			_, queueOK := m.rxQueueForCQ(cq)
			if mode != 0 || index >= rssEntries || !queueOK || binary.LittleEndian.Uint16(req[34:36]) != 0 ||
				binary.LittleEndian.Uint64(req[4:12]) != 0 || binary.LittleEndian.Uint32(req[12:16]) != 0 {
				resp[2] = AdminStatusIllegal
				return nil, nil, nil
			}
			table := m.rssTable
			if !m.rssConfigured {
				var ok bool
				table, ok = m.rssDefaultTable()
				if !ok {
					resp[2] = AdminStatusIllegal
					return nil, nil, nil
				}
			}
			table[index] = cq
			old, wasConfigured := m.rssTable, m.rssConfigured
			resp[2] = 0
			return func() { m.rssTable, m.rssConfigured = table, true }, func() { m.rssTable, m.rssConfigured = old, wasConfigured }, nil
		}
		if mode != 4 {
			resp[2] = AdminStatusIllegal
			return nil, nil, nil
		}
	}
	length := binary.LittleEndian.Uint32(req[4:8])
	addr := uint64(binary.LittleEndian.Uint32(req[8:12])) | uint64(binary.LittleEndian.Uint16(req[12:14]))<<32
	if mode != 4 || length != rssEntries*4 || binary.LittleEndian.Uint16(req[14:16]) != 0 ||
		addr == 0 || addr&3 != 0 || addr >= 1<<48 || uint64(length) > (1<<48)-addr || m.occupied(addr, uint64(length)) {
		resp[2] = AdminStatusIllegal
		return nil, nil, nil
	}
	var raw [rssEntries * 4]byte
	if req[2] == 8 {
		table := m.rssTable
		if !m.rssConfigured {
			if defaults, ok := m.rssDefaultTable(); ok {
				table = defaults
			}
		}
		for i, cq := range table {
			binary.LittleEndian.PutUint16(raw[i*4:], cq)
		}
		if err := m.mem.WriteGuest(addr, raw[:]); err != nil {
			return nil, nil, fmt.Errorf("write table: %w", err)
		}
		resp[2] = 0
		return nil, nil, nil
	}
	if err := m.mem.ReadGuest(addr, raw[:]); err != nil {
		return nil, nil, fmt.Errorf("read table: %w", err)
	}
	var table [rssEntries]uint16
	for i := range table {
		table[i] = binary.LittleEndian.Uint16(raw[i*4:])
		if binary.LittleEndian.Uint16(raw[i*4+2:]) != 0 {
			resp[2] = AdminStatusIllegal
			return nil, nil, nil
		}
		if _, ok := m.rxQueueForCQ(table[i]); !ok {
			resp[2] = AdminStatusIllegal
			return nil, nil, nil
		}
	}
	old, wasConfigured := m.rssTable, m.rssConfigured
	resp[2] = 0
	return func() { m.rssTable, m.rssConfigured = table, true }, func() { m.rssTable, m.rssConfigured = old, wasConfigured }, nil
}

// prepareRSSHash supports a programmable Toeplitz key in the ENA control buffer.
// The ENA wire key is reversed relative to the Toeplitz byte stream. The
// initialization value is retained for readback; Toeplitz does not use it.
func (m *QueueManager) prepareRSSHash(req []byte, resp *[AdminCompletionSize]byte) (commit, rollback func(), err error) {
	if req[16]&^byte(3) != 0 || req[18] > 1 || req[19] != 0 {
		resp[2] = AdminStatusMalformed
		return nil, nil, nil
	}
	mode := req[3] & 6
	if req[2] == 8 {
		binary.LittleEndian.PutUint32(resp[8:12], 2)
		binary.LittleEndian.PutUint32(resp[12:16], 2)
		binary.LittleEndian.PutUint32(resp[16:20], m.rssInit)
		if mode == 0 {
			resp[2] = 0
			return nil, nil, nil
		}
	} else if mode != 4 || (binary.LittleEndian.Uint32(req[24:28]) != 2 && binary.LittleEndian.Uint32(req[24:28]) != 1) {
		resp[2] = AdminStatusIllegal
		return nil, nil, nil
	}
	length := binary.LittleEndian.Uint32(req[4:8])
	addr := uint64(binary.LittleEndian.Uint32(req[8:12])) | uint64(binary.LittleEndian.Uint16(req[12:14]))<<32
	if mode != 4 || length != 48 || binary.LittleEndian.Uint16(req[14:16]) != 0 ||
		addr == 0 || addr&3 != 0 || addr >= 1<<48 || uint64(length) > (1<<48)-addr || m.occupied(addr, uint64(length)) {
		resp[2] = AdminStatusIllegal
		return nil, nil, nil
	}
	var raw [48]byte
	if req[2] == 8 {
		binary.LittleEndian.PutUint32(raw[:4], 10)
		for i := range m.rssKey {
			raw[8+i] = m.rssKey[len(m.rssKey)-1-i]
		}
		if err := m.mem.WriteGuest(addr, raw[:]); err != nil {
			return nil, nil, fmt.Errorf("write hash key: %w", err)
		}
		resp[2] = 0
		return nil, nil, nil
	}
	if err := m.mem.ReadGuest(addr, raw[:]); err != nil {
		return nil, nil, fmt.Errorf("read hash key: %w", err)
	}
	if binary.LittleEndian.Uint32(raw[:4]) != 10 || binary.LittleEndian.Uint32(raw[4:8]) != 0 {
		resp[2] = AdminStatusIllegal
		return nil, nil, nil
	}
	var key [40]byte
	for i := range key {
		key[i] = raw[8+len(key)-1-i]
	}
	init := binary.LittleEndian.Uint32(req[28:32])
	if binary.LittleEndian.Uint32(req[24:28]) == 1 {
		// NetBSD 10's ENA driver may reapply its unchanged key with the
		// reserved bit 0 selected after its preferred CRC32 is rejected.
		// Preserve the active Toeplitz configuration only for that no-op;
		// do not advertise or implement an additional hash function.
		// Guest driver (BSD-3-Clause):
		// https://github.com/NetBSD/src/blob/netbsd-10/sys/external/bsd/ena-com/ena_com.c
		if key != m.rssKey || init != m.rssInit {
			resp[2] = AdminStatusIllegal
			return nil, nil, nil
		}
		resp[2] = 0
		return nil, nil, nil
	}
	old, oldInit := m.rssKey, m.rssInit
	resp[2] = 0
	return func() { m.rssKey, m.rssInit = key, init }, func() { m.rssKey, m.rssInit = old, oldInit }, nil
}

// prepareRSSInput snapshots the protocol masks and sort flags before committing.
func (m *QueueManager) prepareRSSInput(req []byte, resp *[AdminCompletionSize]byte) (commit, rollback func(), err error) {
	if req[16]&^byte(3) != 0 || req[18] > 1 || req[19] != 0 {
		resp[2] = AdminStatusMalformed
		return nil, nil, nil
	}
	mode := req[3] & 6
	if req[2] == 8 {
		binary.LittleEndian.PutUint16(resp[8:10], 6)
		binary.LittleEndian.PutUint16(resp[10:12], m.rssSort)
		if mode == 0 {
			resp[2] = 0
			return nil, nil, nil
		}
	} else if mode != 4 || binary.LittleEndian.Uint16(req[22:24]) & ^uint16(6) != 0 {
		resp[2] = AdminStatusIllegal
		return nil, nil, nil
	}
	length := binary.LittleEndian.Uint32(req[4:8])
	addr := uint64(binary.LittleEndian.Uint32(req[8:12])) | uint64(binary.LittleEndian.Uint16(req[12:14]))<<32
	if mode != 4 || length != 256 || binary.LittleEndian.Uint16(req[14:16]) != 0 ||
		addr == 0 || addr&3 != 0 || addr >= 1<<48 || uint64(length) > (1<<48)-addr || m.occupied(addr, uint64(length)) {
		resp[2] = AdminStatusIllegal
		return nil, nil, nil
	}
	var raw [256]byte
	if req[2] == 8 {
		for i := range m.rssFields {
			binary.LittleEndian.PutUint16(raw[i*4:], rssSupportedFields[i])
			binary.LittleEndian.PutUint16(raw[64+i*4:], m.rssFields[i])
		}
		if err := m.mem.WriteGuest(addr, raw[:]); err != nil {
			return nil, nil, fmt.Errorf("write hash input: %w", err)
		}
		resp[2] = 0
		return nil, nil, nil
	}
	if err := m.mem.ReadGuest(addr, raw[:]); err != nil {
		return nil, nil, fmt.Errorf("read hash input: %w", err)
	}
	var fields [16]uint16
	for i := range fields {
		fields[i] = binary.LittleEndian.Uint16(raw[64+i*4:])
		if fields[i] & ^rssSupportedFields[i] != 0 || binary.LittleEndian.Uint16(raw[64+i*4+2:]) != 0 {
			resp[2] = AdminStatusIllegal
			return nil, nil, nil
		}
	}
	sort := binary.LittleEndian.Uint16(req[22:24])
	old, oldSort := m.rssFields, m.rssSort
	resp[2] = 0
	return func() { m.rssFields, m.rssSort = fields, sort }, func() { m.rssFields, m.rssSort = old, oldSort }, nil
}
