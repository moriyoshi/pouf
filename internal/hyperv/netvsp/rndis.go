// SPDX-License-Identifier: MIT OR Apache-2.0

// Package netvsp contains building blocks for a Hyper-V synthetic NIC.
// RNDIS is not an NVSP transport or a complete guest-facing device.
package netvsp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
)

// Message layouts and state transitions:
// https://learn.microsoft.com/en-us/windows-hardware/drivers/network/remote-ndis-messaging
// OID values (ISC license): https://cgit.freebsd.org/src/tree/sys/net/rndis.h
// VLAN metadata: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ndis/ns-ndis-_ndis_net_buffer_list_8021q_info
// Hyper-V hash metadata (BSD-2-Clause): https://cgit.freebsd.org/src/tree/sys/dev/hyperv/netvsc/if_hnreg.h
const (
	maxControl                = 65536
	mtu                       = 1500
	maxFrame                  = mtu + 14
	maxWireFrame              = maxFrame + 4
	maxPacketInfo             = 256
	packetHeader              = 44
	filterDirected            = 1
	filterMulticast           = 2
	filterAllMulticast        = 4
	filterBroadcast           = 8
	filterPromiscuous         = 32
	allowedFilter             = filterDirected | filterMulticast | filterAllMulticast | filterBroadcast | filterPromiscuous
	statusSuccess      uint32 = 0
	statusNotSupported uint32 = 0xc00000bb
	statusInvalidData  uint32 = 0xc0010015
)

var le = binary.LittleEndian
var ErrMessage = errors.New("invalid RNDIS message")
var ErrState = errors.New("RNDIS device is not initialized")

var supportedOIDs = []uint32{
	0x00010101, 0x00010102, 0x00010103, 0x00010104,
	0x00010105, 0x00010106, 0x00010107, 0x00010108, 0x00010109,
	0x0001010a, 0x0001010b, 0x0001010c, 0x0001010d, 0x0001010e,
	0x0001010f, 0x00010110, 0x00010111, 0x00010114, 0x00010115,
	0x00010116, 0x00020101, 0x00020102,
	0x01010101, 0x01010102, 0x01010103, 0x01010104,
}

type RNDIS struct {
	mu                 sync.Mutex
	mac                [6]byte
	initialized        bool
	filter             uint32
	lookahead          uint32
	multicast          [][6]byte
	maxReceive         uint32
	txFrames, rxFrames uint64
}

// NewRNDIS creates a connectionless Ethernet device with an immutable unicast
// MAC. The caller must serialize transport teardown with calls to this object.
func NewRNDIS(mac [6]byte) (*RNDIS, error) {
	if mac == [6]byte{} || mac[0]&1 != 0 {
		return nil, fmt.Errorf("RNDIS requires a unicast MAC address")
	}
	return &RNDIS{mac: mac, lookahead: mtu}, nil
}

// ResetChannel discards all state at a VMBus channel-lifetime boundary.
func (r *RNDIS) ResetChannel() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.resetChannel()
}
func (r *RNDIS) resetChannel() {
	r.initialized, r.filter, r.lookahead, r.maxReceive = false, 0, mtu, 0
	r.multicast = nil
	r.txFrames, r.rxFrames = 0, 0
}

// recordFrame counts a data frame only after the transport accepts it. The
// counters are channel-scoped and saturate instead of wrapping.
func (r *RNDIS) recordFrame(transmitted bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	counter := &r.rxFrames
	if transmitted {
		counter = &r.txFrames
	}
	if *counter != ^uint64(0) {
		*counter++
	}
}

func msg(kind uint32, length int) []byte {
	out := make([]byte, length)
	le.PutUint32(out, kind)
	le.PutUint32(out[4:], uint32(length))
	return out
}

// Control processes one complete copied message. The caller must reserve
// response delivery capacity first: state changes occur before this returns.
// A nil response is valid for HALT. Errors indicate invalid transport input;
// unsupported OIDs produce a protocol completion rather than an error.
func (r *RNDIS) Control(p []byte) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(p) < 8 || len(p) > maxControl || le.Uint32(p[4:8]) != uint32(len(p)) {
		return nil, ErrMessage
	}
	kind := le.Uint32(p)
	if kind == 2 {
		if len(p) != 24 || r.initialized {
			return nil, ErrMessage
		}
		out := msg(0x80000002, 52)
		le.PutUint32(out[8:], le.Uint32(p[8:]))
		// A syntactically valid request can fail negotiation without
		// faulting the transport. Keep the device uninitialized so the host
		// may retry with a usable version or transfer size.
		// https://learn.microsoft.com/en-us/windows-hardware/drivers/network/remote-ndis-initialize-cmplt
		if le.Uint32(p[12:]) < 1 {
			le.PutUint32(out[12:], statusNotSupported)
			return out, nil
		}
		if le.Uint32(p[20:]) < packetHeader+maxFrame {
			le.PutUint32(out[12:], statusInvalidData)
			return out, nil
		}
		r.initialized = true
		r.maxReceive = le.Uint32(p[20:])
		le.PutUint32(out[16:], 1) // RNDIS 1.0
		le.PutUint32(out[24:], 1) // connectionless Ethernet
		le.PutUint32(out[32:], 1) // one packet per transfer
		le.PutUint32(out[36:], packetHeader+maxWireFrame+maxPacketInfo)
		return out, nil
	}
	if !r.initialized {
		return nil, ErrState
	}
	switch kind {
	case 3: // halt has no response
		if len(p) != 12 {
			return nil, ErrMessage
		}
		r.resetChannel()
		return nil, nil
	case 4, 5:
		if len(p) < 28 || le.Uint32(p[24:]) != 0 {
			return nil, ErrMessage
		}
		size, off := uint64(le.Uint32(p[16:])), uint64(le.Uint32(p[20:]))
		var info []byte
		if size != 0 {
			start := uint64(8) + off
			if off%4 != 0 || start < 28 || start > uint64(len(p)) || size > uint64(len(p))-start {
				return nil, ErrMessage
			}
			info = p[start : start+size]
		}
		id, oid := le.Uint32(p[8:]), le.Uint32(p[12:])
		if kind == 4 {
			data, status := r.query(oid, info)
			out := msg(0x80000004, 24+len(data))
			le.PutUint32(out[8:], id)
			le.PutUint32(out[12:], status)
			if len(data) > 0 {
				le.PutUint32(out[16:], uint32(len(data)))
				le.PutUint32(out[20:], 16)
				copy(out[24:], data)
			}
			return out, nil
		}
		status := r.set(oid, info)
		out := msg(0x80000005, 16)
		le.PutUint32(out[8:], id)
		le.PutUint32(out[12:], status)
		return out, nil
	case 6:
		if len(p) != 12 || le.Uint32(p[8:]) != 0 {
			return nil, ErrMessage
		}
		// No addressing information is lost during this synchronous reset.
		return msg(0x80000006, 16), nil
	case 8:
		if len(p) != 12 {
			return nil, ErrMessage
		}
		out := msg(0x80000008, 16)
		le.PutUint32(out[8:], le.Uint32(p[8:]))
		return out, nil
	default:
		return nil, ErrMessage
	}
}

func word(v uint32) []byte { p := make([]byte, 4); le.PutUint32(p, v); return p }

func (r *RNDIS) query(oid uint32, input []byte) ([]byte, uint32) {
	if oid == 0xfc01020d { // OID_TCP_OFFLOAD_HARDWARE_CAPABILITIES
		// NDIS_OFFLOAD revision 1: no checksum, segmentation or other
		// offloads are implemented. The query may carry an NDIS object.
		if len(input) != 0 {
			if len(input) < 4 || input[0] != 0xa7 {
				return nil, statusInvalidData
			}
			// Accept later NDIS object revisions while reporting the bounded
			// revision-1 capabilities we implement (all offloads disabled).
			var size uint16
			switch input[1] {
			case 1:
				size = 112
			case 2:
				size = 156
			case 3:
				size = 168
			default:
				return nil, statusInvalidData
			}
			if le.Uint16(input[2:]) != size || len(input) < int(size) {
				return nil, statusInvalidData
			}
		}
		out := make([]byte, 112)
		out[0], out[1] = 0xa7, 1
		le.PutUint16(out[2:], uint16(len(out)))
		return out, statusSuccess
	}
	if len(input) != 0 {
		return nil, statusNotSupported
	}
	switch oid {
	case 0x00010101:
		out := make([]byte, len(supportedOIDs)*4)
		for i, v := range supportedOIDs {
			le.PutUint32(out[i*4:], v)
		}
		return out, statusSuccess
	case 0x00010102, 0x00010103, 0x00010104, 0x00010114:
		return word(0), statusSuccess
	case 0x00010105, 0x00010106:
		return word(mtu), statusSuccess
	case 0x00010107:
		return word(100000000), statusSuccess // 10 Gbit/s in 100-bit units
	case 0x00010108, 0x00010109:
		return word(maxFrame * 64), statusSuccess
	case 0x0001010a, 0x0001010b, 0x00010111:
		return word(maxFrame), statusSuccess
	case 0x0001010c:
		return word(uint32(r.mac[0])<<16 | uint32(r.mac[1])<<8 | uint32(r.mac[2])), statusSuccess
	case 0x0001010d:
		return []byte("Pouf synthetic Ethernet\x00"), statusSuccess
	case 0x0001010e:
		return word(r.filter), statusSuccess
	case 0x0001010f:
		return word(r.lookahead), statusSuccess
	case 0x00010110:
		return []byte{0, 6}, statusSuccess
	case 0x00010115, 0x00010116:
		return word(1), statusSuccess
	case 0x00020101, 0x00020102:
		value := r.txFrames
		if oid == 0x00020102 {
			value = r.rxFrames
		}
		out := make([]byte, 8)
		le.PutUint64(out, value)
		return out, statusSuccess
	case 0x01010101, 0x01010102:
		return append([]byte(nil), r.mac[:]...), statusSuccess
	case 0x01010103:
		out := make([]byte, 0, len(r.multicast)*6)
		for _, mac := range r.multicast {
			out = append(out, mac[:]...)
		}
		return out, statusSuccess
	case 0x01010104:
		return word(32), statusSuccess
	default:
		return nil, statusNotSupported
	}
}

func (r *RNDIS) set(oid uint32, p []byte) uint32 {
	switch oid {
	case 0xfc01020c: // OID_TCP_OFFLOAD_PARAMETERS
		// Accept only no-change/disabled settings. Offloads are not implemented.
		if len(p) < 20 || len(p) > 22 || p[0] != 0x80 || p[1] < 1 || p[1] > 3 || int(le.Uint16(p[2:])) != len(p) {
			return statusInvalidData
		}
		for _, i := range []int{4, 5, 6, 7, 8, 9, 11, 12} {
			if p[i] > 1 {
				return statusNotSupported
			}
		}
		for _, i := range []int{10, 13, 14, 15} {
			if p[i] != 0 {
				return statusNotSupported
			}
		}
		for _, b := range p[16:] {
			if b != 0 {
				return statusNotSupported
			}
		}
		return statusSuccess
	case 0x0001010e:
		if len(p) != 4 || le.Uint32(p)&^uint32(allowedFilter) != 0 {
			return statusInvalidData
		}
		r.filter = le.Uint32(p)
		return statusSuccess
	case 0x0001010f:
		if len(p) != 4 || le.Uint32(p) > mtu {
			return statusInvalidData
		}
		r.lookahead = le.Uint32(p)
		return statusSuccess
	case 0x01010103:
		if len(p)%6 != 0 || len(p) > 32*6 {
			return statusInvalidData
		}
		entries := make([][6]byte, len(p)/6)
		for i := range entries {
			copy(entries[i][:], p[i*6:])
			if entries[i][0]&1 == 0 || bytes.Equal(entries[i][:], []byte{255, 255, 255, 255, 255, 255}) {
				return statusInvalidData
			}
		}
		r.multicast = entries
		return statusSuccess
	default:
		return statusNotSupported
	}
}

// WrapFrame copies an Ethernet frame for the guest. It returns nil for a frame
// excluded by the guest's current packet filter or too large for its negotiated
// receive transfer. Offloads are not supported.
func (r *RNDIS) WrapFrame(frame []byte) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.initialized {
		return nil, ErrState
	}
	if !validWireFrame(frame) {
		return nil, ErrMessage
	}
	if !r.accept(frame[:6]) {
		return nil, nil
	}
	if uint32(packetHeader+len(frame)) > r.maxReceive {
		return nil, nil
	}
	out := msg(1, packetHeader+len(frame))
	le.PutUint32(out[8:], packetHeader-8)
	le.PutUint32(out[12:], uint32(len(frame)))
	copy(out[packetHeader:], frame)
	return out, nil
}

func (r *RNDIS) accept(dst []byte) bool {
	if r.filter&filterPromiscuous != 0 {
		return true
	}
	if bytes.Equal(dst, []byte{255, 255, 255, 255, 255, 255}) {
		return r.filter&filterBroadcast != 0
	}
	if dst[0]&1 == 0 {
		return r.filter&filterDirected != 0 && bytes.Equal(dst, r.mac[:])
	}
	if r.filter&filterAllMulticast != 0 {
		return true
	}
	if r.filter&filterMulticast != 0 {
		for _, m := range r.multicast {
			if bytes.Equal(dst, m[:]) {
				return true
			}
		}
	}
	return false
}

// validWireFrame permits a full-sized 802.1Q frame while retaining the
// advertised MTU for untagged Ethernet traffic.
func validWireFrame(frame []byte) bool {
	if len(frame) < 14 || len(frame) > maxWireFrame {
		return false
	}
	if len(frame) <= maxFrame {
		return true
	}
	etherType := binary.BigEndian.Uint16(frame[12:14])
	return etherType == 0x8100 || etherType == 0x88a8
}

// UnwrapFrame returns an owned Ethernet frame from a single guest packet.
// It supports transmit hash hints and IEEE 802.1Q metadata. Checksum and large
// send metadata are rejected because those offloads are not advertised. The
// RNDIS packet filter controls receive indications, not guest transmission.
func (r *RNDIS) UnwrapFrame(p []byte) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.initialized {
		return nil, ErrState
	}
	if len(p) < packetHeader || len(p) > packetHeader+maxWireFrame+maxPacketInfo || le.Uint32(p) != 1 || le.Uint32(p[4:]) != uint32(len(p)) {
		return nil, ErrMessage
	}
	for _, off := range []int{16, 20, 24, 36, 40} {
		if le.Uint32(p[off:]) != 0 {
			return nil, ErrMessage
		}
	}
	start := uint64(le.Uint32(p[8:])) + 8
	n := uint64(le.Uint32(p[12:]))
	if start < packetHeader || start%4 != 0 || start > uint64(len(p)) || n < 14 || n > maxWireFrame || n > uint64(len(p))-start {
		return nil, ErrMessage
	}
	infoOffset, infoLength := uint64(le.Uint32(p[28:])), uint64(le.Uint32(p[32:]))
	var vlan uint32
	var hasVLAN, hasHash bool
	if infoLength == 0 {
		// Some guest drivers retain the empty metadata area's offset.
		if infoOffset != 0 && (infoOffset%4 != 0 || infoOffset+8 < packetHeader || infoOffset+8 > uint64(len(p))) {
			return nil, ErrMessage
		}
	} else {
		infoStart := infoOffset + 8
		if infoOffset%4 != 0 || infoLength%4 != 0 || infoLength > maxPacketInfo || infoStart < packetHeader || infoStart > uint64(len(p)) || infoLength > uint64(len(p))-infoStart ||
			(infoStart < start+n && start < infoStart+infoLength) {
			return nil, ErrMessage
		}
		info := p[infoStart : infoStart+infoLength]
		for len(info) != 0 {
			if len(info) < 16 {
				return nil, ErrMessage
			}
			size, kind, offset := uint64(le.Uint32(info)), le.Uint32(info[4:]), uint64(le.Uint32(info[8:]))
			if size < 16 || size%4 != 0 || size > uint64(len(info)) || offset < 12 || offset%4 != 0 || offset > size-4 {
				return nil, ErrMessage
			}
			value := le.Uint32(info[offset:])
			switch kind {
			case 6: // NDIS 802.1Q information
				if hasVLAN || value>>16 != 0 {
					return nil, ErrMessage
				}
				vlan, hasVLAN = value, true
			case 8: // Hyper-V transmit hash hint; no steering is needed here.
				if hasHash {
					return nil, ErrMessage
				}
				hasHash = true
			default:
				return nil, ErrMessage
			}
			info = info[size:]
		}
	}
	frame := p[start : start+n]
	if !validWireFrame(frame) {
		return nil, ErrMessage
	}
	if !hasVLAN {
		return append([]byte(nil), frame...), nil
	}
	if len(frame)+4 > maxWireFrame {
		return nil, ErrMessage
	}
	out := make([]byte, len(frame)+4)
	copy(out, frame[:12])
	binary.BigEndian.PutUint16(out[12:14], 0x8100)
	// NDIS stores priority, CFI, and VLAN ID in the opposite bit order
	// from an on-wire 802.1Q tag.
	tci := uint16((vlan&7)<<13 | (vlan&8)<<9 | (vlan>>4)&0xfff)
	binary.BigEndian.PutUint16(out[14:16], tci)
	copy(out[16:], frame[12:])
	return out, nil
}
