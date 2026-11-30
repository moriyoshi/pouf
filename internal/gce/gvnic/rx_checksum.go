// SPDX-License-Identifier: MIT OR Apache-2.0

package gvnic

// GQI RX checksum field: DPDK gVNIC descriptor definitions, MIT:
// https://github.com/DPDK/dpdk/blob/main/drivers/net/gve/base/gve_desc.h

import "encoding/binary"

// receiveChecksum supplies the folded partial sum over all bytes
// after the Ethernet header. Only validated unfragmented TCP/UDP packets get
// a nonzero value: some guests interpret a nonzero field as verification.
// Unsupported protocols, fragments, active routing, and jumbograms stay unchecked.
func receiveChecksum(frame []byte) uint16 {
	if len(frame) < 14 {
		return 0
	}
	l3 := 14
	etherType := binary.BigEndian.Uint16(frame[12:14])
	for tags := 0; etherType == 0x8100 || etherType == 0x88a8; tags++ {
		if tags == 2 || l3+4 > len(frame) {
			return 0
		}
		etherType = binary.BigEndian.Uint16(frame[l3+2:])
		l3 += 4
	}
	var l4, end int
	var protocol byte
	var pseudo uint32
	switch etherType {
	case 0x0800:
		if len(frame) < l3+20 || frame[l3]>>4 != 4 {
			return 0
		}
		header := int(frame[l3]&15) * 4
		total := int(binary.BigEndian.Uint16(frame[l3+2:]))
		if header < 20 || total < header || total > len(frame)-l3 || binary.BigEndian.Uint16(frame[l3+6:])&0x3fff != 0 {
			return 0
		}
		l4, end, protocol = l3+header, l3+total, frame[l3+9]
		if !ipv4OptionsSafe(frame, l3, l4) || checksumResult(checksumSum(0, frame[l3:l4])) != 0 {
			return 0
		}
		pseudo = checksumSum(0, frame[l3+12:l3+20]) + uint32(protocol)
	case 0x86dd:
		if len(frame) < l3+40 || frame[l3]>>4 != 6 {
			return 0
		}
		length := int(binary.BigEndian.Uint16(frame[l3+4:]))
		if length == 0 || length > len(frame)-l3-40 {
			return 0
		}
		end = l3 + 40 + length
		var ok bool
		l4, protocol, ok = receiveIPv6Transport(frame, l3, end)
		if !ok {
			return 0
		}
		pseudo = checksumSum(0, frame[l3+8:l3+40]) + uint32(protocol)
	default:
		return 0
	}
	length := end - l4
	switch protocol {
	case 6:
		if length < 20 {
			return 0
		}
		header := int(frame[l4+12]>>4) * 4
		if header < 20 || header > length {
			return 0
		}
	case 17:
		if length < 8 {
			return 0
		}
		udpLength := int(binary.BigEndian.Uint16(frame[l4+4:]))
		if udpLength < 8 || udpLength > length || binary.BigEndian.Uint16(frame[l4+6:]) == 0 {
			return 0
		}
		length = udpLength
	default:
		return 0
	}
	pseudo += uint32(length>>16) + uint32(length&0xffff)
	if checksumResult(checksumSum(pseudo, frame[l4:l4+length])) != 0 {
		return 0
	}
	// The guest receives the Ethernet payload, including any VLAN headers.
	return ^checksumResult(checksumSum(0, frame[14:]))
}

// receiveIPv6Transport finds the transport header without interpreting
// fragments or active routing, where the pseudo-header destination may differ.
func receiveIPv6Transport(frame []byte, l3, end int) (int, byte, bool) {
	next, pos := frame[l3+6], l3+40
	for count := 0; next != 6 && next != 17; count++ {
		if count >= 8 || pos+2 > end || (next != 0 && next != 43 && next != 60 && next != 51) {
			return 0, 0, false
		}
		if next == 0 && pos != l3+40 {
			return 0, 0, false
		}
		size := (int(frame[pos+1]) + 1) * 8
		if next == 51 {
			size = (int(frame[pos+1]) + 2) * 4
			if size < 12 {
				return 0, 0, false
			}
		}
		if size > end-pos {
			return 0, 0, false
		}
		if next == 43 {
			if frame[pos+3] != 0 {
				return 0, 0, false
			}
		} else if next == 0 || next == 60 {
			for i := pos + 2; i < pos+size; {
				kind := frame[i]
				if kind == 0 {
					i++
					continue
				}
				if i+2 > pos+size || int(frame[i+1])+2 > pos+size-i || kind == 0xc2 || kind == 0xc9 {
					return 0, 0, false
				}
				i += int(frame[i+1]) + 2
			}
		}
		next, pos = frame[pos], pos+size
	}
	return pos, next, true
}

// Source-route options can change the transport pseudo-header destination.
// Leave those and malformed option lists unchecked.
func ipv4OptionsSafe(frame []byte, l3, l4 int) bool {
	for i := l3 + 20; i < l4; {
		kind := frame[i]
		if kind == 0 {
			return true
		}
		if kind == 1 {
			i++
			continue
		}
		if i+2 > l4 || frame[i+1] < 2 || int(frame[i+1]) > l4-i || kind == 0x83 || kind == 0x89 {
			return false
		}
		i += int(frame[i+1])
	}
	return true
}
