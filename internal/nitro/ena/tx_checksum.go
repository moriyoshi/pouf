// SPDX-License-Identifier: MIT OR Apache-2.0

package ena

// ENA descriptor layout: DPDK ENA definitions, BSD-3-Clause:
// https://github.com/DPDK/dpdk/blob/main/drivers/net/ena/base/ena_defs/ena_eth_io_defs.h

import "encoding/binary"

type txMetadata struct {
	l3Offset, l3Length, l4Length uint16
	mss                          uint16
	store                        bool
}

func parseTXMetadata(raw []byte, phase bool) (txMetadata, error) {
	var meta txMetadata
	if len(raw) != PacketDescriptorSize {
		return meta, ErrPacketDescriptor
	}
	ctrl := binary.LittleEndian.Uint32(raw[:4])
	if (ctrl&(1<<24) != 0) != phase {
		return meta, ErrPacketPhase
	}
	const allowed = uint32(0x3ff | 1<<14 | 15<<16 | 1<<20 | 1<<21 | 1<<23 | 1<<24 | 1<<26)
	if ctrl & ^allowed != 0 || ctrl&(1<<14|1<<20|1<<23|1<<26) != (1<<14|1<<20|1<<23|1<<26) ||
		binary.LittleEndian.Uint32(raw[4:8])&^uint32(0x3f) != 0 || binary.LittleEndian.Uint32(raw[12:16]) != 0 {
		return meta, ErrPacketUnsupported
	}
	word := binary.LittleEndian.Uint32(raw[8:12])
	meta.l3Length, meta.l3Offset = uint16(word&0xff), uint16(word>>8&0xff)
	meta.mss = uint16(word>>22) | uint16((ctrl>>16)&15)<<10
	meta.l4Length, meta.store = uint16(word>>16&0x3f)*4, ctrl&(1<<21) != 0
	return meta, nil
}

func checksumWords(sum uint32, data []byte) uint32 {
	for i := 0; i < len(data); i += 2 {
		word := uint16(data[i]) << 8
		if i+1 < len(data) {
			word |= uint16(data[i+1])
		}
		sum += uint32(word)
	}
	return sum
}

func checksumFold(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// applyTXChecksum mutates only the local packet snapshot. It validates all
// offsets before touching the packet and never writes back to guest RAM.
func applyTXChecksum(packet []byte, desc TransmitDescriptor, meta txMetadata) error {
	if !desc.L3Checksum && !desc.L4Checksum {
		return nil
	}
	l3, l3len := int(meta.l3Offset), int(meta.l3Length)
	if l3len == 0 || l3 > len(packet) || l3len > len(packet)-l3 {
		return ErrPacketDescriptor
	}
	l4 := l3 + l3len
	var end int
	switch desc.L3Protocol {
	case 8: // IPv4
		if l3len < 20 || packet[l3]>>4 != 4 || int(packet[l3]&15)*4 != l3len {
			return ErrPacketDescriptor
		}
		size := int(binary.BigEndian.Uint16(packet[l3+2:]))
		if size < l3len || size > len(packet)-l3 {
			return ErrPacketDescriptor
		}
		end = l3 + size
		if desc.L4Checksum && binary.BigEndian.Uint16(packet[l3+6:])&0x3fff != 0 {
			return ErrPacketUnsupported
		}
		if desc.L4Checksum && !desc.PartialChecksum && !rxIPv4OptionsSafe(packet, l3, l4) {
			return ErrPacketUnsupported
		}
	case 11: // IPv6
		if desc.L3Checksum || l3len < 40 || packet[l3]>>4 != 6 {
			return ErrPacketDescriptor
		}
		size := int(binary.BigEndian.Uint16(packet[l3+4:])) + 40
		if size < l3len || size > len(packet)-l3 {
			return ErrPacketDescriptor
		}
		end = l3 + size
		if desc.L4Checksum && !desc.PartialChecksum {
			pos, protocol, ok := rxIPv6Transport(packet, l3, end)
			if !ok || pos != l4 || (protocol != 6 && protocol != 17) {
				return ErrPacketUnsupported
			}
			if (protocol == 6 && desc.L4Protocol != 12) || (protocol == 17 && desc.L4Protocol != 13) {
				return ErrPacketDescriptor
			}
		}
	default:
		return ErrPacketUnsupported
	}
	if desc.L3Checksum {
		binary.BigEndian.PutUint16(packet[l3+10:], 0)
		binary.BigEndian.PutUint16(packet[l3+10:], checksumFold(checksumWords(0, packet[l3:l4])))
	}
	if !desc.L4Checksum {
		return nil
	}
	var field, protocol, minHeader int
	switch desc.L4Protocol {
	case 12:
		field, protocol, minHeader = 16, 6, 20
	case 13:
		field, protocol, minHeader = 6, 17, 8
	default:
		return ErrPacketUnsupported
	}
	if l4 > end || end-l4 < minHeader || (meta.l4Length != 0 && int(meta.l4Length) > end-l4) {
		return ErrPacketDescriptor
	}
	if desc.L3Protocol == 8 && int(packet[l3+9]) != protocol {
		return ErrPacketDescriptor
	}
	if desc.L3Protocol == 11 && l3len == 40 && int(packet[l3+6]) != protocol {
		return ErrPacketDescriptor
	}
	if protocol == 17 {
		length := int(binary.BigEndian.Uint16(packet[l4+4:]))
		if length < 8 || length > end-l4 {
			return ErrPacketDescriptor
		}
		end = l4 + length
	}
	var sum uint32
	if !desc.PartialChecksum {
		binary.BigEndian.PutUint16(packet[l4+field:], 0)
		if desc.L3Protocol == 8 {
			sum = checksumWords(0, packet[l3+12:l3+20]) + uint32(protocol) + uint32(end-l4)
		} else {
			sum = checksumWords(0, packet[l3+8:l3+40]) + uint32(protocol) + uint32(end-l4)
		}
	}
	value := checksumFold(checksumWords(sum, packet[l4:end]))
	if value == 0 {
		value = 0xffff
	}
	binary.BigEndian.PutUint16(packet[l4+field:], value)
	return nil
}
