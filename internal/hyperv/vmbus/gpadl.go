// SPDX-License-Identifier: MIT OR Apache-2.0

package vmbus

// Fragmented GPADL control messages are assembled incrementally. Reservation
// happens at the header, preventing incomplete streams from bypassing quota.
func (b *Bus) gpadlHeader(p []byte) ([]Message, Status) {
	if len(p) < 28 || (len(p)-28)%8 != 0 && len(p) != MaxPayload {
		return nil, InvalidParameter
	}
	id, handle := le.Uint32(p[8:]), le.Uint32(p[12:])
	c := b.find(id)
	if c == nil || !c.offered || c.rescinded || c.released || handle == 0 || b.maps[handle] != nil {
		return nil, InvalidParameter
	}
	length, count := le.Uint16(p[16:]), le.Uint16(p[18:])
	if count > 1 {
		return b.multiGPADLHeader(p, id, handle, length, count)
	}
	size, offset := le.Uint32(p[20:]), le.Uint32(p[24:])
	if count != 1 || offset >= PageSize || size == 0 {
		return nil, InvalidParameter
	}
	pages := int((uint64(offset) + uint64(size) + PageSize - 1) / PageSize)
	if pages > MaxGPADLPages {
		return nil, InvalidParameter
	}
	if int(length) != 8+pages*8 || len(p) == 28 {
		return nil, InvalidParameter
	}
	// Firmware can send a full-size message even when the range is shorter.
	// Only full-size messages may contain extra bytes; bound all PFNs to the
	// advertised range length before allocating or validating the mapping.
	available := (len(p) - 28) / 8
	if available > pages && len(p) != MaxPayload {
		return nil, InvalidParameter
	}
	available = min(available, pages)
	if available == 0 {
		return nil, InvalidParameter
	}
	if len(b.maps) >= MaxGPADLs || b.reservedPages+pages > MaxTotalPages {
		return nil, InsufficientMemory
	}
	m := &mapping{channel: id, expected: pages, offset: offset, size: size, seen: map[uint64]bool{}}
	if !b.addPages(m, p[28:28+available*8]) {
		return nil, InvalidParameter
	}
	b.maps[handle] = m
	b.reservedPages += pages
	return b.gpadlReady(handle, m), Success
}
func (b *Bus) gpadlBody(p []byte) ([]Message, Status) {
	if len(p) < 24 || (len(p)-16)%8 != 0 {
		return nil, InvalidParameter
	}
	// Linux 6.1 leaves the reserved message-number field zero for every body.
	if le.Uint32(p[8:]) != 0 {
		return nil, InvalidParameter
	}
	handle := le.Uint32(p[12:])
	m := b.maps[handle]
	if m == nil || len(m.pages) == m.expected {
		return nil, InvalidParameter
	}
	if m.multi != nil {
		return b.multiGPADLBody(handle, m, p)
	}
	available := (len(p) - 16) / 8
	remaining := m.expected - len(m.pages)
	if available > remaining && len(p) != MaxPayload {
		return nil, InvalidParameter
	}
	available = min(available, remaining)
	// Validate into a temporary mapping so a rejected body cannot change state.
	next := &mapping{channel: m.channel, expected: m.expected, offset: m.offset, size: m.size, pages: append([]uint64(nil), m.pages...), seen: map[uint64]bool{}}
	for pfn := range m.seen {
		next.seen[pfn] = true
	}
	if !b.addPages(next, p[16:16+available*8]) {
		return nil, InvalidParameter
	}
	b.maps[handle] = next
	return b.gpadlReady(handle, next), Success
}
func (b *Bus) addPages(m *mapping, p []byte) bool {
	for len(p) > 0 {
		pfn := le.Uint64(p)
		p = p[8:]
		if pfn > ^uint64(0)/PageSize {
			return false
		}
		gpa := pfn * PageSize
		if m.seen[gpa] || !b.gpadlPage(gpa) {
			return false
		}
		m.pages = append(m.pages, gpa)
		m.seen[gpa] = true
	}
	return true
}
func (b *Bus) gpadlReady(handle uint32, m *mapping) []Message {
	if len(m.pages) != m.expected {
		return nil
	}
	out := message(GPADLCreated, 20)
	le.PutUint32(out[8:], m.channel)
	le.PutUint32(out[12:], handle)
	return b.reply(out)
}
