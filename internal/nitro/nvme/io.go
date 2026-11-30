// SPDX-License-Identifier: MIT OR Apache-2.0

package nvme

// I/O command fields follow NVMe 1.4b, sections 6.3, 6.12, 6.15 and 6.16:
// https://nvmexpress.org/wp-content/uploads/NVM-Express-1_4b-2020.09.21-Ratified.pdf
import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

const (
	statusLBAOutOfRange byte = 0x80
	maxIOTransfer            = 1 << 20 // Identify Controller MDTS, measured from 4 KiB MPSMIN.
)

// BlockBackend is a random-access disk. ReadAt and WriteAt must follow the
// io.ReaderAt/io.WriterAt contracts, and Sync must persist completed writes.
// The owner keeps the backend open while commands are executing.
type BlockBackend interface {
	io.ReaderAt
	io.WriterAt
	Sync() error
}

// DiscardBackend supports deallocating a range, with subsequent reads returning
// zero. DiscardSupported must remain stable for the controller's lifetime.
type DiscardBackend interface {
	DiscardSupported() bool
	Discard(offset, length int64) error
}

// IOExecutor executes one namespace's NVM commands. Its caller serializes
// commands and treats returned errors as fatal, because a backend or DMA
// failure may have partially completed a transfer. Protocol errors instead
// return an NVMe status and leave the executor usable.
type IOExecutor struct {
	mem      GuestMemory
	disk     BlockBackend
	pageSize uint64
	identity Identity
	// Nil means no volatile cache. The controller owns and serializes this
	// shared setting across all of its I/O queues.
	volatileEnabled *bool
}

func NewIOExecutor(mem GuestMemory, disk BlockBackend, pageSize uint64, identity Identity) (*IOExecutor, error) {
	if mem == nil || disk == nil || identity.Validate() != nil || identity.CapacityBytes > math.MaxInt64 || pageSize < 4096 || pageSize > 65536 || pageSize&(pageSize-1) != 0 {
		return nil, ErrAdminQueue
	}
	return &IOExecutor{mem: mem, disk: disk, pageSize: pageSize, identity: identity}, nil
}

// Execute accepts a 64-byte submission entry and returns its generic status
// code. It supports PRP-based read/write, flush, write zeroes and, when the
// backend supports it, Dataset Management for one namespace.
func (e *IOExecutor) Execute(command []byte) (byte, error) {
	if e == nil || len(command) != 64 {
		return statusInvalidField, nil
	}
	op := command[0]
	if op != 0 && op != 1 && op != 2 && op != 8 && op != 9 {
		return statusInvalidOpcode, nil
	}
	nsid := binary.LittleEndian.Uint32(command[4:])
	if nsid != 1 && !(op == 0 && nsid == math.MaxUint32) {
		return statusInvalidNamespace, nil
	}
	if command[1]&0xc3 != 0 {
		return statusInvalidField, nil
	}
	if op == 0 {
		if err := e.disk.Sync(); err != nil {
			return 0, fmt.Errorf("flush NVMe backend: %w", err)
		}
		return 0, nil
	}
	if op == 9 {
		return e.datasetManagement(command)
	}
	// Reject metadata and unsupported protection fields. Limited retry is
	// honored by making no recovery retries. FUA and a disabled or absent
	// volatile cache require synchronizing before completion.
	// The lower 16 bits are zero-based.
	control := binary.LittleEndian.Uint32(command[48:])
	invalidControl := uint32(0x3fff0000)
	if op == 8 {
		if d, ok := e.disk.(DiscardBackend); ok && d.DiscardSupported() {
			invalidControl &^= 1 << 25 // DEAC
		}
	}
	if binary.LittleEndian.Uint64(command[16:]) != 0 || control&invalidControl != 0 {
		return statusInvalidField, nil
	}
	lba := binary.LittleEndian.Uint64(command[40:])
	blocks := uint64(control&0xffff) + 1
	totalBlocks := e.identity.CapacityBytes / uint64(e.identity.BlockSize)
	if lba >= totalBlocks || blocks > totalBlocks-lba {
		return statusLBAOutOfRange, nil
	}
	length := blocks * uint64(e.identity.BlockSize)
	if op != 8 && length > maxIOTransfer {
		return statusInvalidField, nil
	}
	offset := int64(lba * uint64(e.identity.BlockSize))
	if op == 8 {
		if control&(1<<25) != 0 {
			disk := e.disk.(DiscardBackend) // Capability was checked above.
			if err := disk.Discard(offset, int64(length)); err != nil {
				return 0, fmt.Errorf("deallocate NVMe write zeroes: %w", err)
			}
			if e.mustSync(control) {
				if err := e.disk.Sync(); err != nil {
					return 0, fmt.Errorf("sync NVMe deallocation: %w", err)
				}
			}
			return 0, nil
		}
		// Write Zeroes carries no data payload. Limit host allocation while
		// allowing the full command range. Protection information is unsupported.
		zeroes := make([]byte, min(length, uint64(maxIOTransfer)))
		for remaining := length; remaining > 0; {
			chunk := zeroes[:min(remaining, uint64(len(zeroes)))]
			n, err := e.disk.WriteAt(chunk, offset)
			if err != nil {
				return 0, fmt.Errorf("zero NVMe backend: %w", err)
			}
			if n != len(chunk) {
				return 0, fmt.Errorf("zero NVMe backend: %w", io.ErrShortWrite)
			}
			offset += int64(n)
			remaining -= uint64(n)
		}
		if e.mustSync(control) {
			if err := e.disk.Sync(); err != nil {
				return 0, fmt.Errorf("sync NVMe zeroes: %w", err)
			}
		}
		return 0, nil
	}
	p1, p2 := binary.LittleEndian.Uint64(command[24:]), binary.LittleEndian.Uint64(command[32:])
	if op == 1 {
		data, err := ReadPRP(e.mem, e.pageSize, p1, p2, length)
		if err != nil {
			if errors.Is(err, ErrPRP) {
				return statusInvalidField, nil
			}
			return 0, fmt.Errorf("read NVMe write payload: %w", err)
		}
		n, err := e.disk.WriteAt(data, offset)
		if err != nil {
			return 0, fmt.Errorf("write NVMe backend: %w", err)
		}
		if n != len(data) {
			return 0, fmt.Errorf("write NVMe backend: %w", io.ErrShortWrite)
		}
		if e.mustSync(control) {
			if err := e.disk.Sync(); err != nil {
				return 0, fmt.Errorf("sync NVMe write: %w", err)
			}
		}
		return 0, nil
	}
	// Validate the whole list before accessing the backend or modifying memory.
	segments, err := ResolvePRP(e.mem, e.pageSize, p1, p2, length)
	if err != nil {
		if errors.Is(err, ErrPRP) {
			return statusInvalidField, nil
		}
		return 0, fmt.Errorf("resolve NVMe read payload: %w", err)
	}
	if control&(1<<30) != 0 {
		if err := e.disk.Sync(); err != nil {
			return 0, fmt.Errorf("sync NVMe FUA read: %w", err)
		}
	}
	data := make([]byte, int(length))
	n, err := e.disk.ReadAt(data, offset)
	if err != nil {
		return 0, fmt.Errorf("read NVMe backend: %w", err)
	}
	if n != len(data) {
		return 0, fmt.Errorf("read NVMe backend: %w", io.ErrUnexpectedEOF)
	}
	pos := 0
	for _, segment := range segments {
		end := pos + int(segment.Length)
		if err := e.mem.WriteGuest(segment.Address, data[pos:end]); err != nil {
			return 0, fmt.Errorf("write NVMe read payload: %w", err)
		}
		pos = end
	}
	return 0, nil
}

func (e *IOExecutor) datasetManagement(command []byte) (byte, error) {
	disk, ok := e.disk.(DiscardBackend)
	if !ok || !disk.DiscardSupported() {
		return statusInvalidOpcode, nil
	}
	cdw10 := binary.LittleEndian.Uint32(command[40:44])
	attributes := binary.LittleEndian.Uint32(command[44:48])
	if cdw10&^uint32(0xff) != 0 || attributes&^uint32(7) != 0 || binary.LittleEndian.Uint64(command[16:24]) != 0 ||
		binary.LittleEndian.Uint64(command[48:56]) != 0 || binary.LittleEndian.Uint64(command[56:64]) != 0 {
		return statusInvalidField, nil
	}
	data, err := ReadPRP(e.mem, e.pageSize, binary.LittleEndian.Uint64(command[24:32]), binary.LittleEndian.Uint64(command[32:40]), uint64(cdw10+1)*16)
	if err != nil {
		if errors.Is(err, ErrPRP) {
			return statusInvalidField, nil
		}
		return 0, fmt.Errorf("read NVMe dataset ranges: %w", err)
	}
	type extent struct{ offset, length int64 }
	var extents []extent
	total := e.identity.CapacityBytes / uint64(e.identity.BlockSize)
	for pos := 0; pos < len(data); pos += 16 {
		blocks := uint64(binary.LittleEndian.Uint32(data[pos+4:]))
		lba := binary.LittleEndian.Uint64(data[pos+8:])
		if blocks == 0 {
			continue
		}
		if lba >= total || blocks > total-lba {
			return statusLBAOutOfRange, nil
		}
		extents = append(extents, extent{int64(lba * uint64(e.identity.BlockSize)), int64(blocks * uint64(e.identity.BlockSize))})
	}
	if attributes&4 == 0 {
		return 0, nil // Read/write hints are advisory.
	}
	for _, extent := range extents {
		if err := disk.Discard(extent.offset, extent.length); err != nil {
			return 0, fmt.Errorf("deallocate NVMe backend: %w", err)
		}
	}
	if len(extents) != 0 && e.mustSync(0) {
		if err := e.disk.Sync(); err != nil {
			return 0, fmt.Errorf("sync NVMe dataset deallocation: %w", err)
		}
	}
	return 0, nil
}

func (e *IOExecutor) mustSync(control uint32) bool {
	return control&(1<<30) != 0 || e.volatileEnabled == nil || !*e.volatileEnabled
}

// NewIOQueue constructs one serialized, contiguous NVM submission/completion
// queue pair. The owner must serialize it with the admin queue and backend.
// Registers can create this queue in response to guest admin commands.
func NewIOQueue(executor *IOExecutor, sqID uint16, sqBase, cqBase uint64, sqDepth, cqDepth uint16, notify func() error) (*AdminQueue, error) {
	if executor == nil || sqID == 0 {
		return nil, ErrAdminQueue
	}
	q, err := NewAdminQueue(executor.mem, executor.identity, executor.pageSize, sqBase, cqBase, sqDepth, cqDepth, notify)
	if err != nil {
		return nil, err
	}
	q.executeIO = executor.Execute
	q.sqID = sqID
	return q, nil
}
