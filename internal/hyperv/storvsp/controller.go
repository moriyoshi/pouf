// SPDX-License-Identifier: MIT OR Apache-2.0

// Package storvsp implements a bounded, single-LUN Hyper-V synthetic SCSI
// controller. The VMBus transport and disposable block backend are supplied by
// the caller. This package never opens host files or interprets guest addresses.
package storvsp

import (
	"encoding/binary"
	"fmt"
	"io"
	"sync"
)

const (
	PacketSize              = 64
	MaxTransfer             = 128 * 1024
	BlockSize               = 512
	OpticalBlockSize        = 2048
	ProtocolVersion         = 0x0602
	FirmwareProtocolVersion = 0x0600
	FirmwareHandshakeSize   = 48

	OpComplete     = 1
	OpExecute      = 3
	OpResetLUN     = 4
	OpResetAdapter = 5
	OpResetBus     = 6
	OpBegin        = 7
	OpEnd          = 8
	OpVersion      = 9
	OpProperties   = 10

	StatusInvalidParameter uint32 = 0xc000000d
	StatusNotSupported     uint32 = 0xc00000bb
	StatusRevisionMismatch uint32 = 0xc0000059
	StatusInvalidState     uint32 = 0xc0000184

	DataWrite   = 0
	DataRead    = 1
	DataUnknown = 2
)

var le = binary.LittleEndian
var be = binary.BigEndian

// Disk must remain the same size throughout a controller's lifetime. Calls are
// serialized. Implementations must report short I/O and honor Sync.
type Disk interface {
	io.ReaderAt
	io.WriterAt
	Capacity() int64
	ReadOnly() bool
	Sync() error
}

// Discarder is an optional disk capability. A successful discard must make
// later reads of the range return zero, without changing disk capacity.
type Discarder interface {
	DiscardSupported() bool
	Discard(offset, length int64) error
}

// Buffer is a borrowed, prevalidated DMA scatter/gather view for one request.
// Len must equal the SRB transfer length. Methods must never retain p.
type Buffer interface {
	io.ReaderAt
	io.WriterAt
	Len() int
}

type Snapshot struct {
	Generation      uint64
	Phase           string
	Version         uint16
	Capacity        int64
	ReadOnly        bool
	Commands        uint64
	Reads           uint64
	Writes          uint64
	Flushes         uint64
	BytesRead       uint64
	BytesWritten    uint64
	CheckConditions uint64
}

type Controller struct {
	mu         sync.Mutex
	disk       Disk
	blockSize  int64
	optical    bool
	serial     string
	properties bool
	sense      [18]byte
	state      Snapshot
}

func New(disk Disk, serial string) (*Controller, error) {
	return NewWithBlockSize(disk, serial, BlockSize)
}

// NewWithBlockSize creates a disk controller with a 512- or 4096-byte logical
// block size. The backend's capacity and all guest I/O must use that geometry.
func NewWithBlockSize(disk Disk, serial string, blockSize int64) (*Controller, error) {
	if blockSize != BlockSize && blockSize != 4096 {
		return nil, fmt.Errorf("unsupported storage logical block size")
	}
	return newController(disk, serial, blockSize, false)
}

// NewOptical creates a fixed, read-only CD-ROM device for an ISO image. Media
// change and eject are not implemented; the backend must remain immutable and
// open for the lifetime of the controller.
func NewOptical(disk Disk, serial string) (*Controller, error) {
	return newController(disk, serial, OpticalBlockSize, true)
}

func newController(disk Disk, serial string, blockSize int64, optical bool) (*Controller, error) {
	if disk == nil || disk.Capacity() < blockSize || disk.Capacity()%blockSize != 0 || optical && !disk.ReadOnly() {
		return nil, fmt.Errorf("invalid storage capacity or optical media is writable")
	}
	if len(serial) == 0 || len(serial) > 32 {
		return nil, fmt.Errorf("serial must contain 1..32 printable ASCII bytes")
	}
	for _, ch := range []byte(serial) {
		if ch < 0x21 || ch > 0x7e {
			return nil, fmt.Errorf("invalid disk serial")
		}
	}
	return &Controller{disk: disk, serial: serial, blockSize: blockSize, optical: optical, state: Snapshot{
		Generation: 1, Phase: "closed", Capacity: disk.Capacity(), ReadOnly: disk.ReadOnly(),
	}}, nil
}

func (c *Controller) Snapshot() Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state
}

// Reset is a channel lifetime boundary. Counters survive; pending sense and
// negotiation do not. A channel must renegotiate before any further disk I/O.
func (c *Controller) Reset() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state.Generation == ^uint64(0) {
		return fmt.Errorf("storage generation exhausted")
	}
	c.state.Generation++
	c.state.Phase = "closed"
	c.state.Version = 0
	c.properties = false
	c.sense = [18]byte{}
	return nil
}

// Process executes exactly once. The caller MUST reserve completion space
// before calling, and must stop the device on a fatal error rather than retry
// a request whose write may have completed. Ordinary SCSI failures are encoded
// in the completion; errors indicate a broken transport/DMA contract.
func (c *Controller) Process(packet []byte, data Buffer) ([PacketSize]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out [PacketSize]byte
	le.PutUint32(out[:4], OpComplete)
	if len(packet) != PacketSize {
		if len(packet) != FirmwareHandshakeSize {
			return out, fmt.Errorf("invalid VSTOR packet size %d", len(packet))
		}
		op := le.Uint32(packet[:4])
		if op != OpBegin && op != OpVersion {
			return out, fmt.Errorf("short VSTOR packet is only valid during handshake")
		}
		var full [PacketSize]byte
		copy(full[:], packet)
		packet = full[:]
	}
	if le.Uint32(packet[4:8]) != 1 || le.Uint32(packet[8:12]) != 0 {
		return out, fmt.Errorf("invalid VSTOR request flags or status")
	}
	op := le.Uint32(packet[:4])
	dataLen := 0
	if data != nil {
		dataLen = data.Len()
	}
	if dataLen < 0 || dataLen > MaxTransfer {
		return out, fmt.Errorf("DMA size exceeds storage limit")
	}
	status := uint32(0)
	if op != OpExecute && dataLen != 0 {
		return out, fmt.Errorf("DMA on storage control request")
	}
	switch op {
	case OpBegin:
		if c.state.Phase != "closed" {
			status = StatusInvalidState
			break
		}
		c.state.Phase = "negotiating"
	case OpVersion:
		if c.state.Phase != "negotiating" {
			status = StatusInvalidState
			break
		}
		version := le.Uint16(packet[12:14])
		le.PutUint16(out[12:14], version)
		if version != ProtocolVersion && version != FirmwareProtocolVersion {
			status = StatusRevisionMismatch
			break
		}
		c.state.Version = version
	case OpProperties:
		if c.state.Phase != "negotiating" || c.state.Version == 0 {
			status = StatusInvalidState
			break
		}
		// No subchannels. Reserved fields and capability flags remain zero.
		le.PutUint32(out[24:28], MaxTransfer)
		c.properties = true
	case OpEnd:
		if c.state.Phase != "negotiating" || !c.properties {
			status = StatusInvalidState
			break
		}
		c.state.Phase = "ready"
	case OpExecute:
		if c.state.Phase != "ready" {
			status = StatusInvalidState
			break
		}
		return c.execute(packet, data, dataLen, out)
	case OpResetLUN, OpResetAdapter, OpResetBus:
		if c.state.Phase != "ready" {
			status = StatusInvalidState
			break
		}
		// Synchronous single-LUN I/O has no outstanding tasks to abort.
		c.sense = [18]byte{}
	default:
		status = StatusNotSupported
	}
	le.PutUint32(out[8:12], status)
	return out, nil
}
