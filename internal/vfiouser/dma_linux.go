// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package vfiouser

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"os"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	dmaReadCommand  = 11
	dmaWriteCommand = 12
	dmaReadable     = uint32(1)
	dmaWritable     = uint32(2)
)

// These bounds must also be enforced in the owner's capability negotiation.
const (
	MaxDMAMaps     = 4096
	MaxDMATransfer = 1 << 20
)

type dmaMapping struct {
	address, size uint64
	flags         uint32
	shared        []byte
	accessMu      sync.Mutex
	users         uint32
	draining      bool
	idle          chan struct{}
}

// DMASpace tracks the client's message and shared-memory DMA mappings. Its owner must
// negotiate a maximum transfer no greater than limit and continue receiving
// protocol messages concurrently with DMA calls and unmaps. The client must
// keep shared backing files at their advertised size until unmap completes.
// All methods are safe for concurrent use. Close or Unmap must complete before
// the owner replies to a DMA_UNMAP or releases device state.
//
// The supplied context bounds each transfer. Cancellation of an in-flight DMA
// closes the peer before releasing its mapping lease: a write may already have
// committed, so the owner must treat transfer errors as fatal to the device.
type DMASpace struct {
	ctx    context.Context
	peer   *Peer
	limit  uint64
	mu     sync.Mutex
	maps   []*dmaMapping
	closed bool
}

func NewDMASpace(ctx context.Context, peer *Peer, limit uint64) (*DMASpace, error) {
	if ctx == nil || peer == nil || limit == 0 || limit > MaxDMATransfer {
		return nil, unix.EINVAL
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &DMASpace{ctx: ctx, peer: peer, limit: limit}, nil
}

// Map validates one DMA_MAP payload. The caller retains ownership of the
// descriptor; shared-memory mappings remain valid until Unmap or Close.
func (d *DMASpace) Map(message Message) error {
	if d == nil || len(message.Data) != 32 || len(message.FDs) > 1 {
		return unix.EINVAL
	}
	b := message.Data
	flags := binary.LittleEndian.Uint32(b[4:])
	offset, address, size := binary.LittleEndian.Uint64(b[8:]), binary.LittleEndian.Uint64(b[16:]), binary.LittleEndian.Uint64(b[24:])
	if binary.LittleEndian.Uint32(b) != 32 || flags&(dmaReadable|dmaWritable) == 0 || flags & ^uint32(dmaReadable|dmaWritable|4) != 0 || size == 0 || size > ^uint64(0)-address {
		return unix.EINVAL
	}
	if len(message.FDs) == 0 && (flags&4 != 0 || offset != 0) {
		return unix.EINVAL
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return ErrClosed
	}
	if len(d.maps) >= MaxDMAMaps {
		return unix.ENOSPC
	}
	for _, old := range d.maps {
		if address < old.address+old.size && old.address < address+size {
			return unix.EEXIST
		}
	}
	mapping := &dmaMapping{address: address, size: size, flags: flags}
	if len(message.FDs) == 1 {
		if offset%uint64(os.Getpagesize()) != 0 || address%4 != 0 || size%4 != 0 || offset > math.MaxInt64 || size > uint64(math.MaxInt) || size > math.MaxInt64-offset {
			return unix.EINVAL
		}
		var stat unix.Stat_t
		if err := unix.Fstat(message.FDs[0], &stat); err != nil {
			return err
		}
		if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Size < 0 || offset+size > uint64(stat.Size) {
			return unix.EINVAL
		}
		prot := 0
		if flags&dmaReadable != 0 {
			prot |= unix.PROT_READ
		}
		if flags&dmaWritable != 0 {
			// Publication of an aligned 16-bit value uses an atomic 32-bit
			// read-modify-write. API permissions still reject guest reads.
			prot |= unix.PROT_READ | unix.PROT_WRITE
		}
		shared, err := unix.Mmap(message.FDs[0], int64(offset), int(size), prot, unix.MAP_SHARED)
		if err != nil {
			return err
		}
		mapping.shared = shared
	}
	d.maps = append(d.maps, mapping)
	return nil
}

// parseDMAUnmap validates the whole request before any quiescence or mapping
// state changes. The caller must not mutate message.Data concurrently.
func parseDMAUnmap(message Message) (uint64, uint64, error) {
	if len(message.Data) != 24 || len(message.FDs) != 0 {
		return 0, 0, unix.EINVAL
	}
	b := message.Data
	address, size := binary.LittleEndian.Uint64(b[8:]), binary.LittleEndian.Uint64(b[16:])
	if binary.LittleEndian.Uint32(b) < 24 || binary.LittleEndian.Uint32(b[4:]) != 0 || size == 0 || size > ^uint64(0)-address {
		return 0, 0, unix.EINVAL
	}
	return address, size, nil
}

// checkUnmapMapping determines whether an unmap could affect a retained mapping.
// Even a draining mapping must count, because an active transfer may still need
// to be fenced. Callers must still use Unmap and handle races.
func (d *DMASpace) checkUnmapMapping(address, size uint64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, mapping := range d.maps {
		if mapping.address == address && mapping.size == size {
			return nil
		}
	}
	return unix.ENOENT
}

// Unmap removes one exact DMA_UNMAP range after all leased transfers finish.
// Once unmapping begins, new transfers to that range are rejected. A canceled
// wait leaves the range draining; the owner can retry or close the connection.
func (d *DMASpace) Unmap(ctx context.Context, message Message) ([]byte, error) {
	if d == nil || ctx == nil {
		return nil, unix.EINVAL
	}
	address, size, err := parseDMAUnmap(message)
	if err != nil {
		return nil, err
	}
	b := message.Data
	d.mu.Lock()
	var mapping *dmaMapping
	for _, m := range d.maps {
		if m.address == address && m.size == size {
			mapping = m
			break
		}
	}
	if mapping == nil {
		d.mu.Unlock()
		return nil, unix.ENOENT
	}
	if d.closed {
		d.mu.Unlock()
		return nil, ErrClosed
	}
	mapping.draining = true
	if mapping.users != 0 {
		if mapping.idle == nil {
			mapping.idle = make(chan struct{})
		}
		idle := mapping.idle
		d.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-idle:
		}
		d.mu.Lock()
	}
	for i, m := range d.maps {
		if m == mapping {
			if m.shared != nil {
				if err := unix.Munmap(m.shared); err != nil {
					d.mu.Unlock()
					return nil, err
				}
				m.shared = nil
			}
			d.maps = append(d.maps[:i], d.maps[i+1:]...)
			d.mu.Unlock()
			return append([]byte(nil), b...), nil
		}
	}
	d.mu.Unlock()
	return nil, unix.ENOENT
}

func (d *DMASpace) acquire(address uint64, size int, write bool) (*dmaMapping, error) {
	if size <= 0 || uint64(size) > d.limit || uint64(size) > ^uint64(0)-address {
		return nil, unix.EINVAL
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil, ErrClosed
	}
	permission := dmaReadable
	if write {
		permission = dmaWritable
	}
	for _, m := range d.maps {
		if !m.draining && m.flags&permission != 0 && address >= m.address && uint64(size) <= m.size && address-m.address <= m.size-uint64(size) {
			m.users++
			return m, nil
		}
	}
	return nil, unix.EFAULT
}

// IsShared reports whether address belongs to a live descriptor-backed map.
// It is diagnostic only; an unmap may begin immediately after this returns.
func (d *DMASpace) IsShared(address uint64) bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return false
	}
	for _, m := range d.maps {
		if !m.draining && m.shared != nil && address >= m.address && address-m.address < m.size {
			return true
		}
	}
	return false
}

func (d *DMASpace) release(m *dmaMapping) {
	d.mu.Lock()
	defer d.mu.Unlock()
	m.users--
	if m.users == 0 && m.idle != nil {
		close(m.idle)
		m.idle = nil
	}
}

func (d *DMASpace) transfer(address uint64, data []byte, write bool) error {
	if d == nil {
		return ErrClosed
	}
	mapping, err := d.acquire(address, len(data), write)
	if err != nil {
		return err
	}
	defer d.release(mapping)
	if mapping.shared != nil {
		if err := d.ctx.Err(); err != nil {
			return err
		}
		mapping.accessMu.Lock()
		defer mapping.accessMu.Unlock()
		start := int(address - mapping.address)
		if write {
			if len(data) == 2 && address&1 == 0 {
				base := start &^ 3
				word := (*uint32)(unsafe.Pointer(&mapping.shared[base]))
				for {
					old := atomic.LoadUint32(word)
					var bytes [4]byte
					binary.NativeEndian.PutUint32(bytes[:], old)
					copy(bytes[start-base:start-base+2], data)
					if atomic.CompareAndSwapUint32(word, old, binary.NativeEndian.Uint32(bytes[:])) {
						break
					}
				}
			} else {
				copy(mapping.shared[start:start+len(data)], data)
			}
		} else {
			copy(data, mapping.shared[start:start+len(data)])
		}
		return nil
	}
	body := make([]byte, 16)
	binary.LittleEndian.PutUint64(body, address)
	binary.LittleEndian.PutUint64(body[8:], uint64(len(data)))
	command := uint16(dmaReadCommand)
	if write {
		command = dmaWriteCommand
		body = append(body, data...)
	}
	reply, err := d.peer.Call(d.ctx, command, body)
	defer reply.CloseFDs()
	if err != nil {
		if d.ctx.Err() != nil {
			_ = d.peer.Close()
		}
		return err
	}
	if len(reply.FDs) != 0 || len(reply.Data) < 16 || binary.LittleEndian.Uint64(reply.Data) != address || binary.LittleEndian.Uint64(reply.Data[8:]) != uint64(len(data)) {
		return fmt.Errorf("invalid vfio-user DMA response")
	}
	if write {
		if len(reply.Data) != 16 {
			return fmt.Errorf("invalid vfio-user DMA write response")
		}
		return nil
	}
	if len(reply.Data) != 16+len(data) {
		return io.ErrUnexpectedEOF
	}
	copy(data, reply.Data[16:])
	return nil
}

// ReadGuest and WriteGuest satisfy the ENA and gVNIC memory interfaces.
// Reads leave data unchanged on a short or malformed response. A failed write
// may have partially committed; callers must not retry it as a fresh request.
func (d *DMASpace) ReadGuest(address uint64, data []byte) error {
	return d.transfer(address, data, false)
}
func (d *DMASpace) WriteGuest(address uint64, data []byte) error {
	return d.transfer(address, data, true)
}

// WriteSharedGuestWith holds a writable shared DMA mapping lease while write
// performs an externally mediated transfer. Unmap and Close wait for write to
// return. Calls on the same shared mapping are serialized with direct shared
// accesses. The callback must not unmap or close d or access the same mapping
// through d, and must return only after the transfer finishes or has definitely
// stopped using the mapping.
//
// address is the device I/O virtual address, not necessarily a guest physical
// address. The caller must independently establish any translation required by
// its transport; a valid DMA mapping alone does not establish identity mapping.
// The callback must honor ctx cancellation. An error can mean a partial write.
func (d *DMASpace) WriteSharedGuestWith(address uint64, data []byte, write func(ctx context.Context, address uint64, data []byte) error) error {
	if d == nil {
		return ErrClosed
	}
	if write == nil {
		return unix.EINVAL
	}
	mapping, err := d.acquire(address, len(data), true)
	if err != nil {
		return err
	}
	defer d.release(mapping)
	if mapping.shared == nil {
		return unix.EOPNOTSUPP
	}
	mapping.accessMu.Lock()
	defer mapping.accessMu.Unlock()
	if err := d.ctx.Err(); err != nil {
		return err
	}
	return write(d.ctx, address, data)
}

// Close rejects new transfers and waits for all current transfers to finish.
// A canceled wait can be retried; the peer remains owned by the caller.
func (d *DMASpace) Close(ctx context.Context) error {
	if d == nil || ctx == nil {
		return unix.EINVAL
	}
	for {
		d.mu.Lock()
		d.closed = true
		var wait <-chan struct{}
		for _, m := range d.maps {
			m.draining = true
			if m.users != 0 {
				if m.idle == nil {
					m.idle = make(chan struct{})
				}
				wait = m.idle
				break
			}
		}
		if wait == nil {
			for _, m := range d.maps {
				if m.shared != nil {
					if err := unix.Munmap(m.shared); err != nil {
						d.mu.Unlock()
						return err
					}
					m.shared = nil
				}
			}
			d.maps = nil
			d.mu.Unlock()
			return nil
		}
		d.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-wait:
		}
	}
}
