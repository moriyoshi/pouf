// SPDX-License-Identifier: MIT OR Apache-2.0

package ena

import "encoding/binary"

const (
	rxIPv4HeaderChecksum    = 1 << 0
	rxIPv4TransportChecksum = 1 << 1
	rxIPv6TransportChecksum = 1 << 2
)

// receiveChecksumStatus only reports a verified checksum when the complete
// network and transport headers and payload are present. Unknown protocols,
// unsupported extensions and malformed packets remain unchecked.
func receiveChecksumStatus(packet []byte, enabled uint32) uint32 {
	if len(packet) < 14 || enabled == 0 {
		return 0
	}
	etherType := binary.BigEndian.Uint16(packet[12:14])
	l3, tags := 14, uint32(0)
	for etherType == 0x8100 || etherType == 0x88a8 {
		if tags == 2 || l3+4 > len(packet) {
			return 0
		}
		etherType = binary.BigEndian.Uint16(packet[l3+2 : l3+4])
		l3 += 4
		tags++
	}
	status := tags << 5
	var l4, end int
	var protocol uint8
	var pseudo uint32
	var canCheck bool
	switch etherType {
	case 0x0800:
		if l3+20 > len(packet) || packet[l3]>>4 != 4 {
			return 0
		}
		length := int(packet[l3]&15) * 4
		if length < 20 || length > len(packet)-l3 {
			return 0
		}
		total := int(binary.BigEndian.Uint16(packet[l3+2:]))
		if total < length || total > len(packet)-l3 {
			return 0
		}
		l4, end, protocol = l3+length, l3+total, packet[l3+9]
		status |= 8
		if enabled&rxIPv4HeaderChecksum == 0 || checksumFold(checksumWords(0, packet[l3:l4])) != 0 {
			status |= 1 << 13
		}
		if binary.BigEndian.Uint16(packet[l3+6:])&0x3fff != 0 {
			status |= 1 << 15
			return status
		}
		if !rxIPv4OptionsSafe(packet, l3, l4) {
			return status
		}
		pseudo = checksumWords(0, packet[l3+12:l3+20]) + uint32(protocol)
		canCheck = enabled&rxIPv4TransportChecksum != 0
	case 0x86dd:
		if l3+40 > len(packet) || packet[l3]>>4 != 6 {
			return 0
		}
		length := int(binary.BigEndian.Uint16(packet[l3+4:]))
		if length > len(packet)-l3-40 {
			return 0
		}
		end = l3 + 40 + length
		status |= 11
		var ok bool
		l4, protocol, ok = rxIPv6Transport(packet, l3, end)
		if !ok {
			return status
		}
		pseudo = checksumWords(0, packet[l3+8:l3+40]) + uint32(protocol)
		canCheck = enabled&rxIPv6TransportChecksum != 0
	default:
		return 0
	}
	if l4 > end {
		return status
	}
	length := end - l4
	switch protocol {
	case 6:
		status |= 12 << 8
		if length < 20 || int(packet[l4+12]>>4)*4 < 20 || int(packet[l4+12]>>4)*4 > length {
			return status
		}
	case 17:
		status |= 13 << 8
		if length < 8 {
			return status
		}
		udpLength := int(binary.BigEndian.Uint16(packet[l4+4:]))
		if udpLength < 8 || udpLength > length {
			return status
		}
		length = udpLength
		if binary.BigEndian.Uint16(packet[l4+6:]) == 0 {
			if etherType == 0x0800 || !canCheck {
				return status
			}
			return status | 1<<16 | 1<<14
		}
	default:
		return status
	}
	if !canCheck {
		return status
	}
	status |= 1 << 16
	pseudo += uint32(length>>16) + uint32(length&0xffff)
	if checksumFold(checksumWords(pseudo, packet[l4:l4+length])) != 0 {
		status |= 1 << 14
	}
	return status
}

// Source routing can change the pseudo-header destination. Malformed options
// also remain unchecked rather than claiming a verified transport checksum.
func rxIPv4OptionsSafe(packet []byte, l3, l4 int) bool {
	for i := l3 + 20; i < l4; {
		kind := packet[i]
		switch kind {
		case 0:
			return true
		case 1:
			i++
			continue
		case 0x83, 0x89:
			return false
		}
		if i+2 > l4 || packet[i+1] < 2 || int(packet[i+1]) > l4-i {
			return false
		}
		i += int(packet[i+1])
	}
	return true
}

// Follow bounded extension headers only where the TCP/UDP pseudo-header can
// safely use the addresses in the IPv6 base header. Fragments and jumbograms
// stay unchecked; so do active routing and Mobile IPv6 home-address options.
func rxIPv6Transport(packet []byte, l3, end int) (int, uint8, bool) {
	if end == l3+40 {
		return 0, 0, false
	}
	next, pos := packet[l3+6], l3+40
	for count := 0; next != 6 && next != 17; count++ {
		if count >= 8 || pos+2 > end || (next != 0 && next != 43 && next != 60 && next != 51) {
			return 0, 0, false
		}
		if next == 0 && pos != l3+40 {
			return 0, 0, false
		}
		size := (int(packet[pos+1]) + 1) * 8
		if next == 51 {
			size = (int(packet[pos+1]) + 2) * 4
			if size < 12 {
				return 0, 0, false
			}
		}
		if size > end-pos {
			return 0, 0, false
		}
		if next == 43 {
			if packet[pos+3] != 0 {
				return 0, 0, false
			}
		} else if next == 0 || next == 60 {
			for i := pos + 2; i < pos+size; {
				kind := packet[i]
				if kind == 0 {
					i++
					continue
				}
				if i+2 > pos+size || int(packet[i+1])+2 > pos+size-i || kind == 0xc2 || kind == 0xc9 {
					return 0, 0, false
				}
				i += int(packet[i+1]) + 2
			}
		}
		next, pos = packet[pos], pos+size
	}
	return pos, next, true
}
