// SPDX-License-Identifier: MIT OR Apache-2.0

package gvnic

// RSS control: DPDK gVNIC admin interface (MIT) and RSS type definitions
// (BSD-3-Clause), respectively:
// https://github.com/DPDK/dpdk/blob/main/drivers/net/gve/base/gve_adminq.h
// https://github.com/DPDK/dpdk/blob/main/drivers/net/gve/gve_rss.h

import (
	"encoding/binary"
	"fmt"
)

const rssKeySize = 40
const rssTableSize = 128

type rssConfig struct {
	key   [rssKeySize]byte
	table [rssTableSize]uint32
	types uint16
}

func (m *GQIManager) prepareRSS(cmd []byte) (uint32, func(), func(), error) {
	types := binary.BigEndian.Uint16(cmd[8:10])
	keySize, count := binary.BigEndian.Uint16(cmd[12:14]), binary.BigEndian.Uint16(cmd[14:16])
	keyAddr, tableAddr := binary.BigEndian.Uint64(cmd[16:24]), binary.BigEndian.Uint64(cmd[24:32])
	if types & ^uint16(0x1ff) != 0 || cmd[10] != 1 || cmd[11] != 0 || keySize != rssKeySize || count != rssTableSize {
		return StatusInvalid, nil, nil, nil
	}
	keyRange, tableRange := guestRange{keyAddr, rssKeySize}, guestRange{tableAddr, rssTableSize * 4}
	if !keyRange.valid(4) || !tableRange.valid(4) || !m.freeRanges([]guestRange{keyRange, tableRange}) {
		return StatusInvalid, nil, nil, nil
	}
	var next rssConfig
	next.types = types
	if err := m.mem.ReadGuest(keyAddr, next.key[:]); err != nil {
		return 0, nil, nil, fmt.Errorf("read gVNIC RSS key: %w", err)
	}
	var raw [rssTableSize * 4]byte
	if err := m.mem.ReadGuest(tableAddr, raw[:]); err != nil {
		return 0, nil, nil, fmt.Errorf("read gVNIC RSS table: %w", err)
	}
	for i := range next.table {
		next.table[i] = binary.BigEndian.Uint32(raw[i*4:])
		if next.table[i] >= m.queueLimit() {
			return StatusInvalid, nil, nil, nil
		}
	}
	old := m.rss
	m.rss = &next
	return StatusPassed, func() { m.rss = old }, nil, nil
}

func toeplitz(key *[rssKeySize]byte, tuple []byte) uint32 {
	if len(tuple) > len(key)-4 {
		return 0
	}
	window := binary.BigEndian.Uint32(key[:4])
	var result uint32
	bit := 32
	for _, value := range tuple {
		for mask := byte(0x80); mask != 0; mask >>= 1 {
			if value&mask != 0 {
				result ^= window
			}
			window = window<<1 | uint32(key[bit/8]>>(7-bit%8)&1)
			bit++
		}
	}
	return result
}

// rssPacket returns a Toeplitz hash and GQI protocol flags for a safely parsed
// packet. The returned flags are zero when the selected types do not apply.
func rssPacket(frame []byte, cfg *rssConfig) (uint32, uint16) {
	if len(frame) < 14 {
		return 0, 0
	}
	typ, off := binary.BigEndian.Uint16(frame[12:14]), 14
	for n := 0; typ == 0x8100 || typ == 0x88a8; n++ {
		if n == 2 || off+4 > len(frame) {
			return 0, 0
		}
		typ, off = binary.BigEndian.Uint16(frame[off+2:]), off+4
	}
	var tuple []byte
	var flags, ipType, tcpType, udpType uint16
	var next byte
	var pos, end int
	fragment := false
	switch typ {
	case 0x0800:
		if off+20 > len(frame) || frame[off]>>4 != 4 {
			return 0, 0
		}
		hlen, total := int(frame[off]&15)*4, int(binary.BigEndian.Uint16(frame[off+2:]))
		if hlen < 20 || total < hlen || total > len(frame)-off {
			return 0, 0
		}
		tuple = append(tuple, frame[off+12:off+20]...)
		flags, ipType, tcpType, udpType = 1<<7, 1<<0, 1<<1, 1<<6
		next, pos, end = frame[off+9], off+hlen, off+total
		fragment = binary.BigEndian.Uint16(frame[off+6:])&0x3fff != 0
	case 0x86dd:
		if off+40 > len(frame) || frame[off]>>4 != 6 {
			return 0, 0
		}
		n := int(binary.BigEndian.Uint16(frame[off+4:]))
		if n > len(frame)-off-40 {
			return 0, 0
		}
		tuple = append(tuple, frame[off+8:off+40]...)
		flags, ipType, tcpType, udpType = 1<<8, 1<<2, 1<<4, 1<<7
		next, pos, end = frame[off+6], off+40, off+40+n
		extended := false
		for count := 0; next == 0 || next == 43 || next == 60 || next == 51 || next == 44; count++ {
			if count == 8 || pos+2 > end {
				return 0, 0
			}
			extended = true
			size := (int(frame[pos+1]) + 1) * 8
			if next == 51 {
				size = (int(frame[pos+1]) + 2) * 4
			}
			if next == 44 {
				size, fragment = 8, true
			}
			if size < 8 || size > end-pos {
				return 0, 0
			}
			next, pos = frame[pos], pos+size
			if fragment {
				break
			}
		}
		if extended {
			ipType, tcpType, udpType = 1<<3, 1<<5, 1<<8
		}
	default:
		return 0, 0
	}
	if fragment {
		flags |= 1 << 6
	}
	if !fragment {
		if next == 6 && pos+20 <= end {
			tcpLen := int(frame[pos+12]>>4) * 4
			if tcpLen >= 20 && pos+tcpLen <= end {
				flags |= 1 << 9
				if cfg.types&tcpType != 0 {
					tuple = append(tuple, frame[pos:pos+4]...)
					return toeplitz(&cfg.key, tuple), flags
				}
			}
		}
		if next == 17 && pos+8 <= end {
			udpLen := int(binary.BigEndian.Uint16(frame[pos+4:]))
			if udpLen >= 8 && udpLen <= end-pos {
				flags |= 1 << 10
				if cfg.types&udpType != 0 {
					tuple = append(tuple, frame[pos:pos+4]...)
					return toeplitz(&cfg.key, tuple), flags
				}
			}
		}
	}
	if cfg.types&ipType == 0 {
		return 0, 0
	}
	return toeplitz(&cfg.key, tuple), flags
}
