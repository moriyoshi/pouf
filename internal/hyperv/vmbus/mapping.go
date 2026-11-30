// SPDX-License-Identifier: MIT OR Apache-2.0

package vmbus

import (
	"fmt"
	"io"
)

// GPADL is a pinned, channel-scoped guest buffer. It never exposes host
// pointers. ReadAt and WriteAt serialize with channel lifecycle changes and
// may report partial I/O if the underlying guest memory operation fails.
type GPADL struct {
	bus        *Bus
	mapping    *mapping
	handle     uint32
	channel    uint32
	generation uint64
	size       uint32
	offset     uint32
	pages      []uint64
	rangeCount int
	closed     bool
}

// PinGPADL pins a completed non-ring mapping belonging to the currently open
// channel. A matching generation is required to prevent a previous open from
// accessing the next open's mappings. The caller must Close every successful
// pin. A teardown request prevents new pins and completes after the last close.
func (b *Bus) PinGPADL(channelID, handle uint32, generation uint64) (*GPADL, error) {
	return b.pinGPADL(channelID, handle, generation, -1)
}

// PinGPADLRange pins one independently addressed range from a completed
// multi-range GPADL. Existing single-buffer consumers must use PinGPADL,
// which rejects multiple ranges instead of silently joining them.
func (b *Bus) PinGPADLRange(channelID, handle uint32, generation uint64, index int) (*GPADL, error) {
	if index < 0 {
		return nil, ErrClosed
	}
	return b.pinGPADL(channelID, handle, generation, index)
}

func (b *Bus) pinGPADL(channelID, handle uint32, generation uint64, index int) (*GPADL, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, m := b.find(channelID), b.maps[handle]
	if !b.connected || c == nil || !c.open || c.rescinded || c.released || generation == 0 || c.generation != generation || m == nil || m.channel != channelID || m.teardown || handle == c.gpadl || len(m.pages) != m.expected || m.pins >= MaxGPADLs {
		return nil, ErrClosed
	}
	r := gpadlRange{offset: m.offset, size: m.size, pages: m.pages}
	rangeCount := 1
	if m.multi != nil {
		rangeCount = len(m.multi.ranges)
		if index < 0 || index >= len(m.multi.ranges) {
			return nil, ErrClosed
		}
		r = m.multi.ranges[index]
	} else if index > 0 {
		return nil, ErrClosed
	}
	m.pins++
	return &GPADL{bus: b, mapping: m, handle: handle, channel: channelID, generation: generation, size: r.size, offset: r.offset, pages: r.pages, rangeCount: rangeCount}, nil
}

func (g *GPADL) Size() uint32 { return g.size }

// RangeCount reports how many ranges were declared when this pin was created.
func (g *GPADL) RangeCount() int { return g.rangeCount }

func (g *GPADL) Close() error {
	g.bus.mu.Lock()
	defer g.bus.mu.Unlock()
	if g.closed {
		return ErrClosed
	}
	g.closed = true
	if g.mapping.pins == 0 {
		return fmt.Errorf("GPADL pin count underflow")
	}
	g.mapping.pins--
	return nil
}

func (g *GPADL) ReadAt(p []byte, off int64) (int, error)  { return g.transfer(p, off, false) }
func (g *GPADL) WriteAt(p []byte, off int64) (int, error) { return g.transfer(p, off, true) }
func (g *GPADL) transfer(p []byte, off int64, write bool) (int, error) {
	b := g.bus
	b.mu.Lock()
	defer b.mu.Unlock()
	c := b.find(g.channel)
	if g.closed || !b.connected || c == nil || !c.open || c.rescinded || c.released || c.generation != g.generation || b.maps[g.handle] != g.mapping {
		return 0, ErrClosed
	}
	if off < 0 || uint64(off) > uint64(g.size) || uint64(len(p)) > uint64(g.size)-uint64(off) {
		return 0, io.EOF
	}
	pos, done := uint64(g.offset)+uint64(off), 0
	for done < len(p) {
		page := pos / PageSize
		inPage := pos % PageSize
		count := min(len(p)-done, PageSize-int(inPage))
		addr := g.pages[page] + inPage
		var err error
		if write {
			err = b.memory.Write(addr, p[done:done+count])
		} else {
			err = b.memory.Read(addr, p[done:done+count])
		}
		if err != nil {
			return done, err
		}
		done += count
		pos += uint64(count)
	}
	return done, nil
}
