// SPDX-License-Identifier: MIT OR Apache-2.0

package vmbus

// The range buffer contains a byte-count/offset pair followed by PFNs for
// each range. Reference: OpenVMM VMBus range definitions (MIT license):
// https://github.com/microsoft/openvmm/blob/main/vm/devices/vmbus/vmbus_ring/src/gparange.rs
type gpadlRange struct {
	offset, size uint32
	pages        []uint64
}

type multiMapping struct {
	count  uint16
	length int
	data   []byte
	ranges []gpadlRange
}

func (b *Bus) multiGPADLHeader(p []byte, id, handle uint32, length, count uint16) ([]Message, Status) {
	// One 8-byte header and at least one PFN per range. The declared wire
	// length bounds memory and determines the complete reservation up front.
	if length%8 != 0 || int(length)/8 < 2*int(count) {
		return nil, InvalidParameter
	}
	pages := int(length)/8 - int(count)
	if pages > MaxGPADLPages {
		return nil, InvalidParameter
	}
	if len(b.maps) >= MaxGPADLs || b.reservedPages+pages > MaxTotalPages {
		return nil, InsufficientMemory
	}
	m := &mapping{channel: id, expected: pages, multi: &multiMapping{count: count, length: int(length)}}
	if !b.appendMultiGPADL(m, p[20:], len(p) == MaxPayload) {
		return nil, InvalidParameter
	}
	b.maps[handle] = m
	b.reservedPages += pages
	return b.gpadlReady(handle, m), Success
}

func (b *Bus) multiGPADLBody(handle uint32, m *mapping, p []byte) ([]Message, Status) {
	// A rejected body must leave the previous partial mapping intact.
	next := *m
	copyMulti := *m.multi
	copyMulti.data = append([]byte(nil), m.multi.data...)
	next.multi = &copyMulti
	if !b.appendMultiGPADL(&next, p[16:], len(p) == MaxPayload) {
		return nil, InvalidParameter
	}
	b.maps[handle] = &next
	return b.gpadlReady(handle, &next), Success
}

func (b *Bus) appendMultiGPADL(m *mapping, input []byte, full bool) bool {
	g := m.multi
	available := len(input) &^ 7
	remaining := g.length - len(g.data)
	if available == 0 || (available > remaining && !full) {
		return false
	}
	available = min(available, remaining)
	g.data = append(g.data, input[:available]...)
	if len(g.data) != g.length {
		return true
	}
	seen := make(map[uint64]bool, m.expected)
	ranges := make([]gpadlRange, 0, int(g.count))
	pages := make([]uint64, 0, m.expected)
	for pos, i := 0, 0; i < int(g.count); i++ {
		if len(g.data)-pos < 8 {
			return false
		}
		size, offset := le.Uint32(g.data[pos:]), le.Uint32(g.data[pos+4:])
		pos += 8
		if size == 0 || offset >= PageSize {
			return false
		}
		n := (uint64(offset) + uint64(size) + PageSize - 1) / PageSize
		if n > uint64((len(g.data)-pos)/8) || n > uint64(m.expected-len(pages)) {
			return false
		}
		r := gpadlRange{offset: offset, size: size, pages: make([]uint64, 0, int(n))}
		rangeSeen := make(map[uint64]bool, int(n))
		for range int(n) {
			pfn := le.Uint64(g.data[pos:])
			pos += 8
			if pfn > ^uint64(0)/PageSize {
				return false
			}
			gpa := pfn * PageSize
			if rangeSeen[gpa] || !b.gpadlPage(gpa) {
				return false
			}
			rangeSeen[gpa] = true
			seen[gpa] = true
			r.pages = append(r.pages, gpa)
			pages = append(pages, gpa)
		}
		ranges = append(ranges, r)
		if i+1 == int(g.count) && pos != len(g.data) {
			return false
		}
	}
	if len(pages) != m.expected {
		return false
	}
	m.pages, m.seen = pages, seen
	g.ranges = ranges
	g.data = nil
	return true
}
