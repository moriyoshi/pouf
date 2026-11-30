// SPDX-License-Identifier: MIT OR Apache-2.0

// Package gvnic implements components of an experimental GCE gVNIC device.
// A QEMU PCI transport exposes its experimental GQI implementation.
package gvnic

// Interface reference: DPDK gVNIC admin queue definitions, MIT:
// https://github.com/DPDK/dpdk/blob/main/drivers/net/gve/base/gve_adminq.h

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const PageSize = 4096
const maxPages = 4096

// RawAddressingID selects guest DMA addresses instead of QPL offsets.
const RawAddressingID = ^uint32(0)

var (
	ErrPageList        = errors.New("invalid gVNIC page list")
	ErrPageListExists  = errors.New("gVNIC page list already exists")
	ErrPageListMissing = errors.New("gVNIC page list not found")
	ErrPageListBusy    = errors.New("gVNIC page list is in use")
)

// Memory reads checked guest RAM. Implementations must reject MMIO and ROM.
type Memory interface {
	ReadGuest(address uint64, out []byte) error
}

type Segment struct {
	Address uint64
	Length  uint64
}

// PageLists owns a bounded set of registered QPLs. The caller serializes
// access; active queues hold references that prevent unregistration.
type PageLists struct {
	lists      map[uint32][]uint64
	total      uint32
	limit      uint32
	refs       map[uint32]uint32
	generation uint64
}

func NewPageLists(limit uint32) (*PageLists, error) {
	if limit == 0 || limit > maxPages {
		return nil, ErrPageList
	}
	return &PageLists{lists: make(map[uint32][]uint64), refs: make(map[uint32]uint32), limit: limit}, nil
}

// Register consumes the big-endian address array described by an admin
// command. It snapshots the list and commits only after all checks succeed.
// The transport must check that each referenced page is RAM before DMA.
func (p *PageLists) Register(mem Memory, id uint32, count uint32, listAddress uint64) error {
	if _, ok := p.lists[id]; ok {
		return ErrPageListExists
	}
	if mem == nil || id == ^uint32(0) || count == 0 || count > p.limit-p.total ||
		listAddress == 0 || listAddress&7 != 0 || listAddress > ^uint64(0)-uint64(count)*8 {
		return ErrPageList
	}
	raw := make([]byte, int(count)*8)
	if err := mem.ReadGuest(listAddress, raw); err != nil {
		return fmt.Errorf("read gVNIC page list: %w", err)
	}
	pages := make([]uint64, count)
	seen := make(map[uint64]struct{}, count)
	for i := range pages {
		addr := binary.BigEndian.Uint64(raw[i*8:])
		if addr == 0 || addr&(PageSize-1) != 0 || addr > ^uint64(0)-(PageSize-1) {
			return ErrPageList
		}
		if _, ok := seen[addr]; ok {
			return ErrPageList
		}
		seen[addr] = struct{}{}
		pages[i] = addr
	}
	p.lists[id] = pages
	p.total += count
	return nil
}

func (p *PageLists) Unregister(id uint32) error {
	pages, ok := p.lists[id]
	if !ok {
		return ErrPageListMissing
	}
	if p.refs[id] != 0 {
		return ErrPageListBusy
	}
	delete(p.lists, id)
	p.total -= uint32(len(pages))
	return nil
}

// Segments translates a bounded logical range, splitting it at page edges.
// The returned slice is independent of the registered list.
func (p *PageLists) Segments(id uint32, offset, length uint64) ([]Segment, error) {
	pages, ok := p.lists[id]
	if !ok {
		return nil, ErrPageListMissing
	}
	size := uint64(len(pages)) * PageSize
	if length == 0 || offset >= size || length > size-offset {
		return nil, ErrPageList
	}
	result := make([]Segment, 0, (offset%PageSize+length+PageSize-1)/PageSize)
	for length > 0 {
		within := offset % PageSize
		n := uint64(PageSize) - within
		if n > length {
			n = length
		}
		result = append(result, Segment{Address: pages[offset/PageSize] + within, Length: n})
		offset += n
		length -= n
	}
	return result, nil
}

func (p *PageLists) acquire(id uint32) (uint64, error) {
	if _, ok := p.lists[id]; !ok {
		return 0, ErrPageListMissing
	}
	if p.refs[id] == maxPages {
		return 0, ErrPageListBusy
	}
	p.refs[id]++
	return p.generation, nil
}

func (p *PageLists) release(id uint32, generation uint64) {
	if generation != p.generation || p.refs[id] == 0 {
		return
	}
	p.refs[id]--
	if p.refs[id] == 0 {
		delete(p.refs, id)
	}
}

func (p *PageLists) Reset() {
	clear(p.lists)
	clear(p.refs)
	p.total = 0
	p.generation++
}
