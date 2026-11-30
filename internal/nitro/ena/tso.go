// SPDX-License-Identifier: MIT OR Apache-2.0

package ena

import "encoding/binary"

// txTSO owns a bounded packet snapshot while the backend accepts its segments.
type txTSO struct {
	packet                      []byte
	metadata                    txMetadata
	store                       bool
	requestID, consumed         uint16
	l3, l4, header, mss, cursor int
	ipv6, partial, dontFragment bool
	seed, ipID                  uint16
	seq                         uint32
}

func newTXTSO(packet []byte, d TransmitDescriptor, m txMetadata, store bool, requestID, consumed uint16, maxFrame int) (*txTSO, error) {
	l3, l3len, mss := int(m.l3Offset), int(m.l3Length), int(m.mss)
	if mss == 0 || l3len == 0 || l3 > len(packet) || l3len > len(packet)-l3 {
		return nil, ErrPacketDescriptor
	}
	l4 := l3 + l3len
	if l4+20 > len(packet) || d.L4Protocol != 12 || !d.L4Checksum {
		return nil, ErrPacketDescriptor
	}
	var ipv6, df bool
	var id uint16
	switch d.L3Protocol {
	case 8:
		if l3len < 20 || packet[l3]>>4 != 4 || int(packet[l3]&15)*4 != l3len || packet[l3+9] != 6 {
			return nil, ErrPacketDescriptor
		}
		frag := binary.BigEndian.Uint16(packet[l3+6:])
		if frag&0x3fff != 0 {
			return nil, ErrPacketUnsupported
		}
		if !d.PartialChecksum && !rxIPv4OptionsSafe(packet, l3, l4) {
			return nil, ErrPacketUnsupported
		}
		df, id = frag&0x4000 != 0, binary.BigEndian.Uint16(packet[l3+4:])
	case 11:
		ipv6 = true
		if l3len < 40 || packet[l3]>>4 != 6 {
			return nil, ErrPacketDescriptor
		}
		next, pos := packet[l3+6], l3+40
		for n := 0; pos < l4 && n < 8; n++ {
			if (next != 0 && next != 43 && next != 60) || pos+2 > l4 {
				return nil, ErrPacketUnsupported
			}
			size := (int(packet[pos+1]) + 1) * 8
			if size > l4-pos {
				return nil, ErrPacketDescriptor
			}
			next, pos = packet[pos], pos+size
		}
		if pos != l4 || next != 6 {
			return nil, ErrPacketUnsupported
		}
		if !d.PartialChecksum {
			pos, protocol, ok := rxIPv6Transport(packet, l3, len(packet))
			if !ok || pos != l4 || protocol != 6 {
				return nil, ErrPacketUnsupported
			}
		}
	default:
		return nil, ErrPacketUnsupported
	}
	tcpLen := int(packet[l4+12]>>4) * 4
	if tcpLen < 20 || l4+tcpLen >= len(packet) || (m.l4Length != 0 && int(m.l4Length) != tcpLen) || packet[l4+13]&0x26 != 0 {
		return nil, ErrPacketDescriptor
	}
	header := l4 + tcpLen
	payload := len(packet) - header
	if header+min(mss, payload) > maxFrame || (payload+mss-1)/mss > 1024 {
		return nil, ErrPacketDescriptor
	}
	return &txTSO{packet: packet, metadata: m, store: store, requestID: requestID, consumed: consumed,
		l3: l3, l4: l4, header: header, mss: mss, ipv6: ipv6, partial: d.PartialChecksum,
		dontFragment: df, seed: binary.BigEndian.Uint16(packet[l4+16:]), ipID: id,
		seq: binary.BigEndian.Uint32(packet[l4+4:])}, nil
}

// segment leaves cursor unchanged so a rejected send can be retried exactly.
func (w *txTSO) segment() ([]byte, int) {
	remaining := len(w.packet) - w.header - w.cursor
	n := min(w.mss, remaining)
	out := make([]byte, w.header+n)
	copy(out, w.packet[:w.header])
	copy(out[w.header:], w.packet[w.header+w.cursor:w.header+w.cursor+n])
	binary.BigEndian.PutUint32(out[w.l4+4:], w.seq+uint32(w.cursor))
	if w.cursor != 0 {
		out[w.l4+13] &^= 0x80
	}
	if n != remaining {
		out[w.l4+13] &^= 0x09
	}
	tcpLen := len(out) - w.l4
	var sum uint32
	if w.ipv6 {
		binary.BigEndian.PutUint16(out[w.l3+4:], uint16(len(out)-w.l3-40))
		if !w.partial {
			sum = checksumWords(0, out[w.l3+8:w.l3+40]) + 6
		}
	} else {
		binary.BigEndian.PutUint16(out[w.l3+2:], uint16(len(out)-w.l3))
		if !w.dontFragment {
			binary.BigEndian.PutUint16(out[w.l3+4:], w.ipID+uint16(w.cursor/w.mss))
		}
		binary.BigEndian.PutUint16(out[w.l3+10:], 0)
		binary.BigEndian.PutUint16(out[w.l3+10:], checksumFold(checksumWords(0, out[w.l3:w.l4])))
		if !w.partial {
			sum = checksumWords(0, out[w.l3+12:w.l3+20]) + 6
		}
	}
	if w.partial {
		sum = uint32(w.seed)
	}
	sum += uint32(tcpLen)
	binary.BigEndian.PutUint16(out[w.l4+16:], 0)
	value := checksumFold(checksumWords(sum, out[w.l4:]))
	if value == 0 {
		value = 0xffff
	}
	binary.BigEndian.PutUint16(out[w.l4+16:], value)
	return out, n
}

func (q *IOQueue) transmitTSO(sender PacketSender) (bool, error) {
	for q.tso != nil {
		work := q.tso
		frame, n := work.segment()
		if err := sender.SendPacket(frame); err != nil {
			return false, err
		}
		if q.stats != nil {
			q.stats.txPackets++
			q.stats.txBytes += uint64(len(frame))
		}
		work.cursor += n
		if work.header+work.cursor == len(work.packet) {
			if work.store {
				q.txMeta, q.txMetaValid = work.metadata, true
			}
			phase := q.completed&q.sq.depth == 0
			cqe := TransmitCompletion(work.requestID, q.queueID, q.sq.head+work.consumed, phase)
			data := make([]byte, q.cqSize)
			copy(data, cqe[:])
			q.pending = &pendingCompletion{bytes: data, consumed: work.consumed}
			q.tso = nil
			if err := q.Flush(); err != nil {
				return true, err
			}
			return true, nil
		}
	}
	return false, ErrQueueConfig
}
