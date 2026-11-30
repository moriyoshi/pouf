// SPDX-License-Identifier: MIT OR Apache-2.0

package vmbus

import (
	"bytes"
	"fmt"
)

// Packet contains a channel message. Received Data includes alignment padding;
// device protocols must use their own inner length field. DirectData is an
// owned snapshot of all guest GPA-direct ranges in order. Direct permits bounded
// writeback while the channel generation remains open. TransferRanges and
// TransferPageID describe a host-to-guest transfer-page packet.
type Packet struct {
	Type           uint16
	Flags          uint16
	TransactionID  uint64
	Data           []byte
	DirectData     []byte
	Direct         *DirectBuffer
	TransferPageID uint16
	TransferRanges []TransferRange
	directSegments []directSegment
}

// TransferRange is a byte range within the guest's registered transfer page set.
type TransferRange struct{ Offset, Length uint32 }

const maxPacketRanges = 256
const MaxDirectData = 128 * 1024

type directSegment struct {
	gpa  uint64
	size int
}

type ring struct {
	mem         Memory
	pages       []uint64
	size        uint32
	directCheck func([]directSegment) error
}

func newRing(mem Memory, pages []uint64) (*ring, error) {
	if len(pages) < 2 || len(pages) > MaxGPADLPages {
		return nil, ErrCorrupt
	}
	for _, gpa := range pages {
		if gpa%PageSize != 0 {
			return nil, ErrCorrupt
		}
		if err := mem.Validate(gpa, PageSize); err != nil {
			return nil, err
		}
	}
	return &ring{mem: mem, pages: append([]uint64(nil), pages...), size: uint32(len(pages)-1) * PageSize}, nil
}
func (r *ring) load(offset uint64) (uint32, error) { return r.mem.Load32(r.pages[0] + offset) }
func (r *ring) store(offset uint64, value uint32) error {
	return r.mem.Store32(r.pages[0]+offset, value)
}
func (r *ring) indices() (write, read uint32, err error) {
	write, err = r.load(0)
	if err != nil {
		return
	}
	read, err = r.load(4)
	if err != nil {
		return
	}
	if write >= r.size || read >= r.size || write%8 != 0 || read%8 != 0 {
		err = ErrCorrupt
	}
	return
}
func (r *ring) available(write, read uint32) uint32 { return (write + r.size - read) % r.size }
func (r *ring) copyData(offset uint32, data []byte, write bool) error {
	for len(data) > 0 {
		page := int(offset/PageSize) + 1
		inPage := offset % PageSize
		n := min(len(data), PageSize-int(inPage))
		gpa := r.pages[page] + uint64(inPage)
		var err error
		if write {
			err = r.mem.Write(gpa, data[:n])
		} else {
			err = r.mem.Read(gpa, data[:n])
		}
		if err != nil {
			return err
		}
		data = data[n:]
		offset = (offset + uint32(n)) % r.size
	}
	return nil
}
func validPacket(kind, flags uint16) error {
	if kind != PacketInband && kind != PacketCompletion {
		return ErrUnsupportedPacket
	}
	if flags & ^CompletionRequested != 0 {
		return ErrCorrupt
	}
	return nil
}

// copyDirect parses a copied GPA-direct descriptor and snapshots all referenced
// guest bytes before the ring consumer index advances. Format reference:
// FreeBSD VMBus definitions (BSD-2-Clause), sys/dev/hyperv/vmbus/vmbus_reg.h.
func (r *ring) copyDirect(desc []byte) ([]byte, []directSegment, error) {
	if len(desc) < 8 || le.Uint32(desc) != 0 {
		return nil, nil, ErrCorrupt
	}
	count := le.Uint32(desc[4:])
	if count == 0 || count > maxPacketRanges {
		return nil, nil, ErrCorrupt
	}
	segments := make([]directSegment, 0, count)
	pos, total := 8, uint64(0)
	for i := uint32(0); i < count; i++ {
		if len(desc)-pos < 8 {
			return nil, nil, ErrCorrupt
		}
		n, offset := uint64(le.Uint32(desc[pos:])), uint64(le.Uint32(desc[pos+4:]))
		pos += 8
		if n == 0 || offset >= PageSize || n > MaxDirectData-total {
			return nil, nil, ErrCorrupt
		}
		total += n
		pages := (offset + n + PageSize - 1) / PageSize
		if pages > uint64((len(desc)-pos)/8) {
			return nil, nil, ErrCorrupt
		}
		for j := uint64(0); j < pages; j++ {
			pfn := le.Uint64(desc[pos:])
			pos += 8
			if pfn > ^uint64(0)/PageSize {
				return nil, nil, ErrCorrupt
			}
			amount := min(n, uint64(PageSize)-offset)
			gpa := pfn*PageSize + offset
			if err := r.mem.Validate(gpa, amount); err != nil {
				return nil, nil, fmt.Errorf("%w: GPA range: %v", ErrCorrupt, err)
			}
			segments = append(segments, directSegment{gpa, int(amount)})
			n -= amount
			offset = 0
		}
	}
	if pos != len(desc) {
		return nil, nil, ErrCorrupt
	}
	if r.directCheck != nil {
		if err := r.directCheck(segments); err != nil {
			return nil, nil, err
		}
	}
	out := make([]byte, int(total))
	pos = 0
	for _, seg := range segments {
		if err := r.mem.Read(seg.gpa, out[pos:pos+seg.size]); err != nil {
			return nil, nil, err
		}
		pos += seg.size
	}
	return out, segments, nil
}

// write publishes bytes before the producer index, then checks the interrupt
// mask before resampling the consumer index to avoid losing a wakeup.
func (r *ring) write(p Packet) (notify bool, err error) {
	if p.Type != PacketTransferPage {
		if err = validPacket(p.Type, p.Flags); err != nil {
			return
		}
		if p.TransferPageID != 0 || len(p.TransferRanges) != 0 || len(p.DirectData) != 0 || p.Direct != nil {
			return false, ErrCorrupt
		}
	} else if p.Flags & ^CompletionRequested != 0 || len(p.TransferRanges) == 0 || len(p.TransferRanges) > maxPacketRanges || len(p.DirectData) != 0 || p.Direct != nil {
		return false, ErrCorrupt
	}
	headerSize := 16
	if p.Type == PacketTransferPage {
		headerSize = 24 + 8*len(p.TransferRanges)
	}
	if len(p.Data) > MaxPacketSize-headerSize {
		return false, ErrCorrupt
	}
	length := (headerSize + len(p.Data) + 7) &^ 7
	if length+8 > int(r.size) {
		return false, ErrFull
	}
	write, read, err := r.indices()
	if err != nil {
		return false, err
	}
	if r.size-r.available(write, read) <= uint32(length+8) {
		return false, ErrFull
	}
	raw := make([]byte, length+8)
	le.PutUint16(raw, p.Type)
	le.PutUint16(raw[2:], uint16(headerSize/8))
	le.PutUint16(raw[4:], uint16(length/8))
	le.PutUint16(raw[6:], p.Flags)
	le.PutUint64(raw[8:], p.TransactionID)
	if p.Type == PacketTransferPage {
		le.PutUint16(raw[16:], p.TransferPageID)
		le.PutUint32(raw[20:], uint32(len(p.TransferRanges)))
		for i, rg := range p.TransferRanges {
			if rg.Length == 0 || uint64(rg.Offset)+uint64(rg.Length) > 1<<32 {
				return false, ErrCorrupt
			}
			le.PutUint32(raw[24+i*8:], rg.Length)
			le.PutUint32(raw[28+i*8:], rg.Offset)
		}
	}
	copy(raw[headerSize:], p.Data)
	// The trailer holds the previous producer index in its high 32 bits.
	le.PutUint64(raw[length:], uint64(write)<<32)
	if err = r.copyData(write, raw, true); err != nil {
		return
	}
	if err = r.store(0, (write+uint32(len(raw)))%r.size); err != nil {
		return
	}
	mask, err := r.load(8)
	if err != nil {
		return false, err
	}
	if mask != 0 {
		return false, nil
	}
	currentRead, err := r.load(4)
	if err != nil {
		return false, err
	}
	if currentRead >= r.size || currentRead%8 != 0 {
		return false, ErrCorrupt
	}
	return write == currentRead, nil
}

// read copies untrusted shared bytes before parsing, validates the copied
// descriptor again, and only then commits the consumer index.
func (r *ring) read() (p Packet, notify bool, err error) {
	write, read, err := r.indices()
	if err != nil {
		return p, false, err
	}
	available := r.available(write, read)
	if available == 0 {
		return p, false, ErrEmpty
	}
	if available < 24 {
		return p, false, ErrCorrupt
	}
	var header [16]byte
	if err = r.copyData(read, header[:], false); err != nil {
		return
	}
	length := uint32(le.Uint16(header[4:])) * 8
	offset := uint32(le.Uint16(header[2:])) * 8
	if offset < 16 || length < offset || length > MaxPacketSize || length+8 > available {
		return p, false, ErrCorrupt
	}
	raw := make([]byte, length)
	if err = r.copyData(read, raw, false); err != nil {
		return
	}
	if !bytes.Equal(raw[:16], header[:]) {
		return p, false, ErrCorrupt
	}
	p.Type = le.Uint16(raw)
	p.Flags = le.Uint16(raw[6:])
	p.TransactionID = le.Uint64(raw[8:])
	if p.Type == PacketGPADirect {
		if p.Flags & ^CompletionRequested != 0 {
			return Packet{}, false, ErrCorrupt
		}
		p.DirectData, p.directSegments, err = r.copyDirect(raw[16:offset])
		if err != nil {
			return Packet{}, false, err
		}
	} else {
		if err = validPacket(p.Type, p.Flags); err != nil {
			return
		}
		if offset != 16 {
			return Packet{}, false, ErrCorrupt
		}
	}
	p.Data = raw[offset:]
	if err = r.store(4, (read+length+8)%r.size); err != nil {
		return
	}
	// Linux writers can sleep after setting pending_send_sz. Notify on the
	// full->available transition requested by the guest, using a fresh producer
	// index after publishing the read index (a full barrier via Memory).
	features, err := r.load(64)
	if err != nil {
		return
	}
	if features&1 == 0 {
		return p, false, nil
	}
	pending, err := r.load(12)
	if err != nil {
		return
	}
	if pending == 0 {
		return p, false, nil
	}
	currentWrite, err := r.load(0)
	if err != nil {
		return
	}
	if currentWrite >= r.size || currentWrite%8 != 0 {
		return p, false, fmt.Errorf("%w: producer index", ErrCorrupt)
	}
	currentRead := (read + length + 8) % r.size
	free := r.size - r.available(currentWrite, currentRead)
	consumed := length + 8
	return p, free > pending && free >= consumed && free-consumed <= pending, nil
}
