// SPDX-License-Identifier: MIT OR Apache-2.0

// Package nvme contains independently implemented NVMe controller components.
// It does not yet implement a PCI endpoint or an EBS disk.
package nvme

// PRP layout and chaining follow section 4.3 of the NVMe 1.4b specification:
// https://nvmexpress.org/wp-content/uploads/NVM-Express-1_4b-2020.09.21-Ratified.pdf
import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

const MaxTransfer = 8 << 20

var ErrPRP = errors.New("invalid NVMe physical region page list")

// GuestReader reads guest DMA addresses. Each read must fill the buffer or
// return an error. The caller must ensure the guest keeps list pages stable.
type GuestReader interface {
	ReadGuest(address uint64, data []byte) error
}

// GuestMemory provides checked DMA to and from guest RAM.
type GuestMemory interface {
	GuestReader
	WriteGuest(address uint64, data []byte) error
}

// Segment describes one contiguous portion of a command's data buffer.
type Segment struct {
	Address uint64
	Length  uint32
}

// ResolvePRP resolves the command's two PRP pointers into ordered data
// segments. It supports offsets in PRP1 and the first PRP list, chained lists,
// 4 KiB through 64 KiB controller pages, and transfers up to MaxTransfer.
// It validates all descriptors before returning any segments to the caller.
func ResolvePRP(mem GuestReader, pageSize, prp1, prp2, length uint64) ([]Segment, error) {
	if pageSize < 4096 || pageSize > 65536 || pageSize&(pageSize-1) != 0 || length > MaxTransfer {
		return nil, ErrPRP
	}
	if length == 0 {
		return nil, nil
	}
	if prp1&3 != 0 {
		return nil, ErrPRP
	}
	segments := make([]Segment, 0, 1+(length+pageSize-1)/pageSize)
	appendPage := func(address, n uint64) error {
		if n == 0 || n > pageSize || n > math.MaxUint64-address {
			return ErrPRP
		}
		segments = append(segments, Segment{Address: address, Length: uint32(n)})
		return nil
	}
	first := min(length, pageSize-(prp1&(pageSize-1)))
	if err := appendPage(prp1, first); err != nil {
		return nil, err
	}
	remaining := length - first
	if remaining == 0 {
		return segments, nil
	}
	if remaining <= pageSize {
		if prp2&(pageSize-1) != 0 {
			return nil, ErrPRP
		}
		if err := appendPage(prp2, remaining); err != nil {
			return nil, err
		}
		return segments, nil
	}
	if mem == nil || prp2&7 != 0 {
		return nil, ErrPRP
	}
	list := prp2
	visited := make(map[uint64]struct{})
	for remaining > 0 {
		page := list & ^(pageSize - 1)
		if _, exists := visited[page]; exists {
			return nil, fmt.Errorf("%w: cyclic PRP list", ErrPRP)
		}
		visited[page] = struct{}{}
		slots := (pageSize - (list & (pageSize - 1))) / 8
		for i := uint64(0); i < slots; i++ {
			if list > math.MaxUint64-i*8 || list+i*8 > math.MaxUint64-8 {
				return nil, ErrPRP
			}
			var entry [8]byte
			if err := mem.ReadGuest(list+i*8, entry[:]); err != nil {
				return nil, fmt.Errorf("read PRP list: %w", err)
			}
			address := binary.LittleEndian.Uint64(entry[:])
			if address&(pageSize-1) != 0 {
				return nil, ErrPRP
			}
			if i == slots-1 && remaining > pageSize {
				list = address
				break
			}
			n := min(remaining, pageSize)
			if err := appendPage(address, n); err != nil {
				return nil, err
			}
			remaining -= n
			if remaining == 0 {
				return segments, nil
			}
		}
	}
	return segments, nil
}

// ReadPRP gathers a command payload. On error it returns no partial data.
func ReadPRP(mem GuestMemory, pageSize, prp1, prp2, length uint64) ([]byte, error) {
	if mem == nil {
		return nil, ErrPRP
	}
	segments, err := ResolvePRP(mem, pageSize, prp1, prp2, length)
	if err != nil {
		return nil, err
	}
	data := make([]byte, int(length))
	offset := 0
	for _, segment := range segments {
		n := int(segment.Length)
		if err := mem.ReadGuest(segment.Address, data[offset:offset+n]); err != nil {
			return nil, fmt.Errorf("read PRP data: %w", err)
		}
		offset += n
	}
	return data, nil
}

// WritePRP scatters a command payload. It resolves the entire PRP list before
// writing, but a later DMA failure can leave earlier segments committed; the
// controller must handle that error without replaying the command blindly.
func WritePRP(mem GuestMemory, pageSize, prp1, prp2 uint64, data []byte) error {
	if mem == nil {
		return ErrPRP
	}
	segments, err := ResolvePRP(mem, pageSize, prp1, prp2, uint64(len(data)))
	if err != nil {
		return err
	}
	offset := 0
	for _, segment := range segments {
		n := int(segment.Length)
		if err := mem.WriteGuest(segment.Address, data[offset:offset+n]); err != nil {
			return fmt.Errorf("write PRP data: %w", err)
		}
		offset += n
	}
	return nil
}
