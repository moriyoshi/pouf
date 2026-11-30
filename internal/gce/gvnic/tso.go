// SPDX-License-Identifier: MIT OR Apache-2.0

package gvnic

import "encoding/binary"

// tsoWork owns a snapshot of one accepted descriptor chain. It holds no list of
// generated frames, so guest-controlled MSS cannot cause unbounded allocation.
type tsoWork struct {
	frame                       []byte
	count                       uint32
	l3, l4, header, mss, cursor int
	ipv6                        bool
	seq                         uint32
	ipID                        uint16
	dontFragment                bool
}

func newTSOWork(frame []byte, count uint32, l3, l4, checksumOffset, mss int, ipv6 bool, maxFrame int) (*tsoWork, error) {
	if l3 < 0 || l4 <= l3 || l4+20 > len(frame) || checksumOffset != 16 || mss <= 0 {
		return nil, ErrDescriptor
	}
	var id uint16
	var df bool
	if ipv6 {
		if !validIPv6TSOHeaders(frame, l3, l4) {
			return nil, ErrDescriptor
		}
	} else {
		if l3+20 > l4 || frame[l3]>>4 != 4 || int(frame[l3]&15)*4 != l4-l3 || frame[l3+9] != 6 {
			return nil, ErrDescriptor
		}
		if !ipv4OptionsSafe(frame, l3, l4) {
			return nil, ErrDescriptor
		}
		frag := binary.BigEndian.Uint16(frame[l3+6:])
		if frag&0x3fff != 0 {
			return nil, ErrDescriptor
		}
		df = frag&0x4000 != 0
		id = binary.BigEndian.Uint16(frame[l3+4:])
	}
	tcpSize := int(frame[l4+12]>>4) * 4
	if tcpSize < 20 || l4+tcpSize >= len(frame) || frame[l4+13]&0x26 != 0 {
		return nil, ErrDescriptor
	}
	header := l4 + tcpSize
	payload := len(frame) - header
	if header+min(mss, payload) > maxFrame || (payload+mss-1)/mss > 1024 {
		return nil, ErrDescriptor
	}
	return &tsoWork{frame: frame, count: count, l3: l3, l4: l4, header: header, mss: mss,
		ipv6: ipv6, seq: binary.BigEndian.Uint32(frame[l4+4:]), ipID: id, dontFragment: df}, nil
}

// validIPv6TSOHeaders checks the extension chain up to the descriptor's TCP
// offset. Fragment and authentication headers cannot be copied unchanged to
// independently generated segments. A routing header with remaining hops can
// change the TCP pseudo-header destination, so it is rejected as well.
func validIPv6TSOHeaders(frame []byte, l3, l4 int) bool {
	if l3 < 0 || l3+40 > l4 || l4 > len(frame) || frame[l3]>>4 != 6 {
		return false
	}
	next, pos := frame[l3+6], l3+40
	for count := 0; next != 6; count++ {
		if count >= 8 || pos+2 > l4 || (next != 0 && next != 43 && next != 60) {
			return false
		}
		if next == 0 && pos != l3+40 { // Hop-by-Hop must be first.
			return false
		}
		size := (int(frame[pos+1]) + 1) * 8
		if size > l4-pos {
			return false
		}
		if next == 43 {
			if frame[pos+3] != 0 {
				return false
			}
		} else {
			// Reject malformed options and jumbograms. Generated segments use
			// the ordinary 16-bit IPv6 payload length, not a Jumbo option.
			for i := pos + 2; i < pos+size; {
				kind := frame[i]
				if kind == 0 {
					i++
					continue
				}
				if i+2 > pos+size || int(frame[i+1])+2 > pos+size-i || kind == 0xc2 || kind == 0xc9 {
					return false
				}
				i += int(frame[i+1]) + 2
			}
		}
		next, pos = frame[pos], pos+size
	}
	return pos == l4
}

func checksumSum(sum uint32, data []byte) uint32 {
	for i := 0; i < len(data); i += 2 {
		word := uint16(data[i]) << 8
		if i+1 < len(data) {
			word |= uint16(data[i+1])
		}
		sum += uint32(word)
	}
	return sum
}

func checksumResult(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// segment constructs one frame without advancing cursor. A failed backend
// send can therefore retry the identical segment without replaying earlier ones.
func (w *tsoWork) segment() ([]byte, int) {
	remaining := len(w.frame) - w.header - w.cursor
	n := min(w.mss, remaining)
	out := make([]byte, w.header+n)
	copy(out, w.frame[:w.header])
	copy(out[w.header:], w.frame[w.header+w.cursor:w.header+w.cursor+n])
	binary.BigEndian.PutUint32(out[w.l4+4:], w.seq+uint32(w.cursor))
	if w.cursor != 0 {
		out[w.l4+13] &^= 0x80
	} // CWR belongs to the first segment
	if n != remaining {
		out[w.l4+13] &^= 0x09
	} // FIN and PSH belong to the last
	tcpLen := len(out) - w.l4
	var sum uint32
	if w.ipv6 {
		binary.BigEndian.PutUint16(out[w.l3+4:], uint16(len(out)-w.l3-40))
		sum = checksumSum(0, out[w.l3+8:w.l3+40])
		sum += uint32(tcpLen>>16) + uint32(tcpLen&0xffff) + 6
	} else {
		binary.BigEndian.PutUint16(out[w.l3+2:], uint16(len(out)-w.l3))
		if !w.dontFragment {
			binary.BigEndian.PutUint16(out[w.l3+4:], w.ipID+uint16(w.cursor/w.mss))
		}
		binary.BigEndian.PutUint16(out[w.l3+10:], 0)
		binary.BigEndian.PutUint16(out[w.l3+10:], checksumResult(checksumSum(0, out[w.l3:w.l4])))
		sum = checksumSum(0, out[w.l3+12:w.l3+20]) + uint32(tcpLen) + 6
	}
	binary.BigEndian.PutUint16(out[w.l4+16:], 0)
	checksum := checksumResult(checksumSum(sum, out[w.l4:]))
	if checksum == 0 {
		checksum = 0xffff
	}
	binary.BigEndian.PutUint16(out[w.l4+16:], checksum)
	return out, n
}

func (q *GQITxQueue) transmitTSO(sender PacketSender) (bool, error) {
	for q.tso != nil {
		frame, n := q.tso.segment()
		if err := sender.SendPacket(frame); err != nil {
			return false, err
		}
		q.tso.cursor += n
		if q.tso.header+q.tso.cursor == len(q.tso.frame) {
			q.pending = q.tso.count
			q.tso = nil
			return true, q.Flush()
		}
	}
	return false, ErrQueue
}
