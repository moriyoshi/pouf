// SPDX-License-Identifier: MIT OR Apache-2.0

package ena

// Wire layout reference: DPDK ENA definitions, BSD-3-Clause:
// https://github.com/DPDK/dpdk/blob/main/drivers/net/ena/base/ena_defs/ena_eth_io_defs.h

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const PacketDescriptorSize = 16

// ethernetHeaderSize is the shortest frame the device hands to a transport.
const ethernetHeaderSize = 14

var (
	ErrPacketDescriptor  = errors.New("invalid ENA packet descriptor")
	ErrPacketPhase       = errors.New("ENA packet descriptor is not owned by the device")
	ErrPacketUnsupported = errors.New("ENA packet feature is not implemented")
)

// PacketBuffer identifies one DMA buffer in the ENA 48-bit address space.
type PacketBuffer struct {
	Address   uint64
	Length    uint32
	RequestID uint16
}

func packetRange(address uint64, length uint32) bool {
	return address != 0 && length != 0 && address < 1<<48 && uint64(length) <= (1<<48)-address
}

// ReceiveBuffer parses one device-owned RX descriptor. The returned length
// may be 65536 when the wire length is zero. No DMA occurs.
func ReceiveBuffer(raw []byte, phase bool) (PacketBuffer, error) {
	var out PacketBuffer
	if len(raw) != PacketDescriptorSize {
		return out, ErrPacketDescriptor
	}
	if (raw[3]&1 != 0) != phase {
		return out, ErrPacketPhase
	}
	if raw[2] != 0 || raw[3]&0xc2 != 0 ||
		binary.LittleEndian.Uint16(raw[6:8]) != 0 || binary.LittleEndian.Uint16(raw[14:16]) != 0 {
		return out, ErrPacketDescriptor
	}
	// RX buffers must request a completion and represent one complete buffer.
	if raw[3]&0x1c != 0x1c {
		return out, ErrPacketUnsupported
	}
	out.Length = uint32(binary.LittleEndian.Uint16(raw[:2]))
	if out.Length == 0 {
		out.Length = 65536
	}
	out.RequestID = binary.LittleEndian.Uint16(raw[4:6])
	out.Address = uint64(binary.LittleEndian.Uint32(raw[8:12])) | uint64(binary.LittleEndian.Uint16(raw[12:14]))<<32
	if !packetRange(out.Address, out.Length) {
		return PacketBuffer{}, ErrPacketDescriptor
	}
	return out, nil
}

// ReceiveCompletion encodes a basic one-buffer RX completion, without checksum
// or RSS claims. Packet length must fit in the posted buffer and the wire field.
func ReceiveCompletion(buffer PacketBuffer, packetLength int, queueID uint16, phase bool) ([16]byte, error) {
	var out [16]byte
	if packetLength <= 0 || packetLength > 65535 || uint32(packetLength) > buffer.Length ||
		!packetRange(buffer.Address, buffer.Length) {
		return out, ErrPacketDescriptor
	}
	status := uint32(1<<26 | 1<<27 | 1<<30)
	if phase {
		status |= 1 << 24
	}
	binary.LittleEndian.PutUint32(out[:4], status)
	binary.LittleEndian.PutUint16(out[4:6], uint16(packetLength))
	binary.LittleEndian.PutUint16(out[6:8], buffer.RequestID)
	binary.LittleEndian.PutUint16(out[12:14], queueID)
	return out, nil
}

// WriteReceive copies a complete packet to a posted buffer and returns its
// completion. The caller publishes the completion only after this succeeds.
// On error the memory provider must leave guest RAM unchanged.
func WriteReceive(mem AdminMemory, buffer PacketBuffer, packet []byte, queueID uint16, phase bool) ([16]byte, error) {
	var empty [16]byte
	if mem == nil {
		return empty, ErrPacketDescriptor
	}
	completion, err := ReceiveCompletion(buffer, len(packet), queueID, phase)
	if err != nil {
		return empty, err
	}
	if err := mem.WriteGuest(buffer.Address, packet); err != nil {
		return empty, fmt.Errorf("write ENA packet: %w", err)
	}
	return completion, nil
}

// TransmitDescriptor contains a normal TX buffer and its offload controls.
type TransmitDescriptor struct {
	PacketBuffer
	First, Last, Completion                 bool
	L3Protocol, L4Protocol                  uint8
	L3Checksum, L4Checksum, PartialChecksum bool
	TSO                                     bool
}

func ParseTransmit(raw []byte, phase bool) (TransmitDescriptor, error) {
	var out TransmitDescriptor
	if len(raw) != PacketDescriptorSize {
		return out, ErrPacketDescriptor
	}
	control := binary.LittleEndian.Uint32(raw[:4])
	if (control&(1<<24) != 0) != phase {
		return out, ErrPacketPhase
	}
	if control&(1<<22|1<<25|7<<29) != 0 {
		return out, ErrPacketDescriptor
	}
	if control&(1<<23) != 0 {
		return out, ErrPacketUnsupported
	}
	meta := binary.LittleEndian.Uint32(raw[4:8])
	hi := binary.LittleEndian.Uint32(raw[12:16])
	// Protocol and DF hints do not require an offload. The header-length
	// byte is also valid for ordinary host-memory queues.
	if meta&(1<<15) != 0 {
		return out, ErrPacketUnsupported
	}
	if meta&(3<<5|1<<16|15<<18) != 0 || hi&0x00ff0000 != 0 {
		return out, ErrPacketUnsupported
	}
	out.Length = control & 0xffff
	out.RequestID = uint16((control>>16&0x3f)<<10 | meta>>22)
	out.Address = uint64(binary.LittleEndian.Uint32(raw[8:12])) | uint64(hi&0xffff)<<32
	out.First, out.Last, out.Completion = control&(1<<26) != 0, control&(1<<27) != 0, control&(1<<28) != 0
	out.L3Protocol, out.L4Protocol = uint8(meta&15), uint8(meta>>8&31)
	out.L3Checksum, out.L4Checksum, out.PartialChecksum = meta&(1<<13) != 0, meta&(1<<14) != 0, meta&(1<<17) != 0
	out.TSO = meta&(1<<7) != 0
	if out.PartialChecksum && !out.L4Checksum {
		return TransmitDescriptor{}, ErrPacketDescriptor
	}
	if out.TSO && (!out.L4Checksum || out.L4Protocol != 12) {
		return TransmitDescriptor{}, ErrPacketUnsupported
	}
	if !packetRange(out.Address, out.Length) {
		return TransmitDescriptor{}, ErrPacketDescriptor
	}
	return out, nil
}

// ReadTransmit assembles one bounded packet from snapshots of consecutive
// descriptors. The caller supplies the expected phase of each ring slot.
// It does not apply checksum offloads. No descriptor is consumed or sent.
func ReadTransmit(mem AdminMemory, descriptors [][]byte, phases []bool, maxPacket int) ([]byte, uint16, error) {
	return readTransmit(mem, descriptors, phases, maxPacket, false)
}

func readTransmit(mem AdminMemory, descriptors [][]byte, phases []bool, maxPacket int, hasMetadata bool) ([]byte, uint16, error) {
	if mem == nil || len(descriptors) == 0 || len(descriptors) > 32 || len(phases) != len(descriptors) ||
		maxPacket < 1 || maxPacket > 65535 {
		return nil, 0, ErrPacketDescriptor
	}
	parts := make([]TransmitDescriptor, len(descriptors))
	total := 0
	for i, raw := range descriptors {
		part, err := ParseTransmit(raw, phases[i])
		if err != nil {
			return nil, 0, err
		}
		if part.First != (i == 0 && !hasMetadata) || part.Last != (i == len(descriptors)-1) ||
			(i > 0 && (part.Completion || part.L3Checksum || part.L4Checksum || part.PartialChecksum || part.TSO)) || (i == 0 && !part.Completion) {
			return nil, 0, ErrPacketDescriptor
		}
		if int(part.Length) > maxPacket-total {
			return nil, 0, ErrPacketDescriptor
		}
		total += int(part.Length)
		parts[i] = part
	}
	packet := make([]byte, total)
	offset := 0
	for _, part := range parts {
		end := offset + int(part.Length)
		if err := mem.ReadGuest(part.Address, packet[offset:end]); err != nil {
			return nil, 0, fmt.Errorf("read ENA packet: %w", err)
		}
		offset = end
	}
	return packet, parts[0].RequestID, nil
}

// TransmitCompletion encodes an 8-byte completion after successful transmission.
func TransmitCompletion(requestID, queueID, head uint16, phase bool) [8]byte {
	var out [8]byte
	binary.LittleEndian.PutUint16(out[:2], requestID)
	if phase {
		out[3] = 1
	}
	binary.LittleEndian.PutUint16(out[4:6], queueID)
	binary.LittleEndian.PutUint16(out[6:8], head)
	return out
}
