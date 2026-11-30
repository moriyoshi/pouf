// SPDX-License-Identifier: MIT OR Apache-2.0

package netvsp

import (
	"errors"
	"fmt"
	"io"
	"sync"
)

// NVSP v1 message layouts and status values are described by the FreeBSD
// Hyper-V network protocol definitions (BSD-2-Clause):
// https://cgit.freebsd.org/src/tree/sys/dev/hyperv/netvsc/if_hnreg.h
const (
	NVSPVersion1    = 2
	ReceiveBufferID = 0xcafe
	SendBufferID    = 0xface
	receiveSlotSize = 2048
	sendSlotSize    = 2048
	maxBufferSize   = 32 << 20
	// maxAbandoned bounds indications abandoned by receive-buffer revokes
	// whose guest completions are still accepted: one full receive buffer.
	maxAbandoned = maxBufferSize / receiveSlotSize
	// The version-1 envelope includes the largest legacy message union.
	// See the MIT-licensed OpenVMM netvsp_protocol PACKET_SIZE_V1.
	legacyMessageSize = 28
	nvspOK            = 1
	nvspFailed        = 2
)

var (
	ErrNVSP  = errors.New("invalid or unsupported NVSP request")
	ErrBusy  = errors.New("NVSP receive buffer has no free slot")
	ErrFault = errors.New("NVSP device faulted")
)

// Mapping is a pinned GPADL for the lifetime of a registration. The transport
// must validate that all pages belong to the channel, exclude MMIO/ROM, prevent
// teardown while pinned. Close must release the pin on success and retain it
// on failure so Reset can retry. ReadAt and WriteAt must not retain the slices.
type Mapping interface {
	io.ReaderAt
	io.WriterAt
	Size() uint32
	Close() error
}

type Mapper interface {
	Acquire(handle uint32) (Mapping, error)
}

// Indication describes a transfer-page message to send over VMBus. The memory
// range stays reserved until CompleteIndication is called with the transaction
// ID. Bytes are already written to the registered receive buffer.
type Indication struct {
	TransactionID uint64
	PageSetID     uint16
	Offset        uint32
	Length        uint32
	Message       []byte
}

// NVSPResult is owned by the caller. Completion is an NVSP payload for the
// request's VMBus completion; nil means no completion. Indication requires a
// transfer-page packet and a later guest completion. Frame is an owned guest TX
// frame to forward to the isolated backend. This model does not itself publish
// any ring entry or send network traffic.
type NVSPResult struct {
	Completion []byte
	Indication *Indication
	Frame      []byte
}

// NVSP is a bounded single-channel v1 protocol engine. Its transport must
// serialize channel shutdown and reserve room for all resulting ring messages
// and backend frames before calling Process or ReceiveFrame. Any failure to
// publish a result is fatal to the channel: requests must not be retried after
// state, DMA or backend delivery may have committed.
type NVSP struct {
	mu                 sync.Mutex
	mapper             Mapper
	rndis              *RNDIS
	version            uint32
	ndis               bool
	fault              error
	rx, tx             Mapping
	quarantine         []Mapping
	rxHandle, txHandle uint32
	rxID, txID         uint16
	slots              []bool
	pending            map[uint64]uint32
	abandoned          map[uint64]struct{}
	nextID             uint64
}

func NewNVSP(mac [6]byte, mapper Mapper) (*NVSP, error) {
	if mapper == nil {
		return nil, fmt.Errorf("NVSP requires a GPADL mapper")
	}
	r, err := NewRNDIS(mac)
	if err != nil {
		return nil, err
	}
	return &NVSP{mapper: mapper, rndis: r, pending: make(map[uint64]uint32), abandoned: make(map[uint64]struct{}), nextID: 1}, nil
}

func nvspMessage(kind uint32, size int) []byte {
	if size < legacyMessageSize {
		size = legacyMessageSize
	}
	p := make([]byte, size)
	le.PutUint32(p, kind)
	return p
}
func nvspStatus(kind, status uint32) []byte {
	p := nvspMessage(kind, 8)
	le.PutUint32(p[4:], status)
	return p
}

// Reset is a channel-lifetime boundary. Outstanding indications are discarded;
// the caller must first quiesce the channel and invalidate their completions.
// Transaction IDs never restart, so a late completion cannot release a new slot.
func (n *NVSP) Reset() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	var errs []error
	if n.rx != nil {
		if err := n.rx.Close(); err != nil {
			errs = append(errs, err)
		} else {
			n.rx, n.rxHandle, n.rxID = nil, 0, 0
		}
	}
	if n.tx != nil {
		if err := n.tx.Close(); err != nil {
			errs = append(errs, err)
		} else {
			n.tx, n.txHandle, n.txID = nil, 0, 0
		}
	}
	var retained []Mapping
	for _, m := range n.quarantine {
		if err := m.Close(); err != nil {
			errs = append(errs, err)
			retained = append(retained, m)
		}
	}
	n.quarantine = retained
	n.slots = nil
	clear(n.pending)
	clear(n.abandoned)
	n.version = 0
	n.ndis = false
	n.fault = errors.Join(errs...)
	n.rndis.ResetChannel()
	return n.fault
}

func (n *NVSP) fail(err error) error { n.fault = err; return fmt.Errorf("%w: %v", ErrFault, err) }

func (n *NVSP) acquire(handle uint32, minSize, maxSize uint32) (Mapping, error) {
	if handle == 0 || handle == n.rxHandle || handle == n.txHandle {
		return nil, ErrNVSP
	}
	m, err := n.mapper.Acquire(handle)
	if err != nil {
		return nil, err
	}
	if m == nil {
		return nil, ErrNVSP
	}
	if m.Size() < minSize || m.Size() > maxSize {
		if err := m.Close(); err != nil {
			n.quarantine = append(n.quarantine, m)
			return nil, n.fail(err)
		}
		return nil, ErrNVSP
	}
	return m, nil
}

// Process handles one copied NVSP control message. For RNDIS messages, direct
// contains a copied GPA-direct payload, or must be empty when the registered
// send-buffer section is used. Incoming completion IDs are handled separately.
func (n *NVSP) Process(p, direct []byte) (NVSPResult, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	var result NVSPResult
	if n.fault != nil {
		return result, ErrFault
	}
	if len(p) < 12 || len(p) > 256 {
		return result, ErrNVSP
	}
	kind := le.Uint32(p)
	if kind != 107 && len(direct) != 0 {
		return result, ErrNVSP
	}
	if kind == 1 {
		if n.version != 0 {
			return result, ErrNVSP
		}
		min, max := le.Uint32(p[4:]), le.Uint32(p[8:])
		if min > max {
			return result, ErrNVSP
		}
		out := nvspMessage(2, 16)
		le.PutUint32(out[8:], 34) // maximum MDL chain length
		if min <= NVSPVersion1 && NVSPVersion1 <= max {
			n.version = NVSPVersion1
			le.PutUint32(out[4:], NVSPVersion1)
			le.PutUint32(out[12:], nvspOK)
		} else {
			le.PutUint32(out[12:], nvspFailed)
		}
		result.Completion = out
		return result, nil
	}
	if n.version == 0 {
		return result, ErrNVSP
	}
	switch kind {
	case 100: // NDIS version; no completion.
		if n.ndis || le.Uint32(p[4:]) != 6 || le.Uint32(p[8:]) > 30 {
			return result, ErrNVSP
		}
		n.ndis = true
		return result, nil
	case 101: // receive buffer registration
		if n.rx != nil || len(p) < 10 {
			return result, ErrNVSP
		}
		m, err := n.acquire(le.Uint32(p[4:]), receiveSlotSize, maxBufferSize)
		if err != nil {
			return result, err
		}
		count := m.Size() / receiveSlotSize
		n.rx, n.rxHandle, n.rxID = m, le.Uint32(p[4:]), le.Uint16(p[8:])
		n.slots = make([]bool, count)
		out := nvspMessage(102, 28)
		le.PutUint32(out[4:], nvspOK)
		le.PutUint32(out[8:], 1)
		le.PutUint32(out[12:], 0)
		le.PutUint32(out[16:], receiveSlotSize)
		le.PutUint32(out[20:], count)
		le.PutUint32(out[24:], count*receiveSlotSize)
		result.Completion = out
		return result, nil
	case 103: // disconnect receive buffer
		if len(p) < 6 || n.rx == nil || le.Uint16(p[4:]) != n.rxID || len(n.abandoned)+len(n.pending) > maxAbandoned {
			return result, ErrNVSP
		}
		if err := n.rx.Close(); err != nil {
			return result, n.fail(err)
		}
		// A guest can revoke after HALT while indications are still
		// unacknowledged. Their bytes were already written and the host no
		// longer touches the buffer, so the pin is released now. Their IDs
		// are abandoned: a later completion is validated and ignored, and
		// cannot release a slot of a subsequently registered buffer because
		// transaction IDs never restart.
		for id := range n.pending {
			n.abandoned[id] = struct{}{}
		}
		clear(n.pending)
		n.rx = nil
		n.rxHandle, n.rxID = 0, 0
		n.slots = nil
		return result, nil
	case 104: // send buffer registration
		if n.tx != nil || len(p) < 10 {
			return result, ErrNVSP
		}
		m, err := n.acquire(le.Uint32(p[4:]), sendSlotSize, maxBufferSize)
		if err != nil {
			return result, fmt.Errorf("acquire send buffer handle %#x: %w", le.Uint32(p[4:]), err)
		}
		n.tx, n.txHandle, n.txID = m, le.Uint32(p[4:]), le.Uint16(p[8:])
		out := nvspMessage(105, 12)
		le.PutUint32(out[4:], nvspOK)
		le.PutUint32(out[8:], sendSlotSize)
		result.Completion = out
		return result, nil
	case 106:
		if len(p) < 6 || n.tx == nil || le.Uint16(p[4:]) != n.txID {
			return result, ErrNVSP
		}
		if err := n.tx.Close(); err != nil {
			return result, n.fail(err)
		}
		n.tx = nil
		n.txHandle, n.txID = 0, 0
		return result, nil
	case 107:
		if len(p) < 16 || !n.ndis || n.rx == nil {
			return result, ErrNVSP
		}
		payload, err := n.readSend(p, direct)
		if err != nil {
			return result, err
		}
		switch le.Uint32(p[4:]) {
		case 0:
			frame, err := n.rndis.UnwrapFrame(payload)
			if err != nil {
				return result, err
			}
			result.Frame = frame
		case 1:
			// HALT has no RNDIS response. It must not wait for a receive
			// slot, which may be held by indications the guest is tearing
			// down. Published indications remain reserved until acknowledged
			// or the channel is reset.
			if len(payload) >= 4 && le.Uint32(payload) == 3 {
				response, err := n.rndis.Control(payload)
				if err != nil {
					return result, fmt.Errorf("RNDIS HALT: %w", err)
				}
				if response != nil {
					return result, n.fail(errors.New("RNDIS HALT produced a response"))
				}
				break
			}
			slot, err := n.reserve()
			if err != nil {
				return result, err
			}
			response, err := n.rndis.Control(payload)
			if err != nil {
				n.slots[slot] = false
				if len(payload) >= 8 {
					return result, fmt.Errorf("RNDIS control type %#x length %d declared %d: %w", le.Uint32(payload), len(payload), le.Uint32(payload[4:]), err)
				}
				return result, err
			}
			if response == nil {
				n.slots[slot] = false
			} else {
				ind, err := n.indicate(slot, 1, response)
				if err != nil {
					return result, err
				}
				result.Indication = ind
			}
		default:
			return result, ErrNVSP
		}
		result.Completion = nvspStatus(108, nvspOK)
		return result, nil
	default:
		return result, ErrNVSP
	}
}

func (n *NVSP) readSend(p, direct []byte) ([]byte, error) {
	idx, size := le.Uint32(p[8:]), le.Uint32(p[12:])
	if idx == ^uint32(0) {
		if size != 0 || len(direct) == 0 || len(direct) > maxControl {
			return nil, ErrNVSP
		}
		return append([]byte(nil), direct...), nil
	}
	if n.tx == nil || len(direct) != 0 || size == 0 || size > sendSlotSize {
		return nil, ErrNVSP
	}
	offset := uint64(idx) * sendSlotSize
	if offset+uint64(size) > uint64(n.tx.Size()) {
		return nil, ErrNVSP
	}
	p2 := make([]byte, size)
	got, err := n.tx.ReadAt(p2, int64(offset))
	if err != nil || got != len(p2) {
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		return nil, n.fail(fmt.Errorf("send buffer read: %d/%d: %w", got, len(p2), err))
	}
	return p2, nil
}

func (n *NVSP) reserve() (uint32, error) {
	if n.rx == nil {
		return 0, ErrNVSP
	}
	if n.nextID == 0 {
		return 0, n.fail(errors.New("transaction IDs exhausted"))
	}
	for i, used := range n.slots {
		if !used {
			n.slots[i] = true
			return uint32(i), nil
		}
	}
	return 0, ErrBusy
}
func (n *NVSP) indicate(slot uint32, kind uint32, data []byte) (*Indication, error) {
	if len(data) == 0 || len(data) > receiveSlotSize {
		n.slots[slot] = false
		return nil, n.fail(errors.New("RNDIS indication exceeds receive slot"))
	}
	offset := slot * receiveSlotSize
	written, err := n.rx.WriteAt(data, int64(offset))
	if err != nil || written != len(data) {
		n.slots[slot] = false
		if err == nil {
			err = io.ErrShortWrite
		}
		return nil, n.fail(fmt.Errorf("receive buffer write: %d/%d: %w", written, len(data), err))
	}
	id := n.nextID
	n.nextID++
	n.pending[id] = slot
	p := nvspMessage(107, 32)
	le.PutUint32(p[4:], kind)
	le.PutUint32(p[8:], ^uint32(0))
	return &Indication{TransactionID: id, PageSetID: n.rxID, Offset: offset, Length: uint32(len(data)), Message: p}, nil
}

// ReceiveFrame wraps and stages a host frame. A filtered frame or a frame that
// exceeds the guest's negotiated receive transfer size returns nil.
func (n *NVSP) ReceiveFrame(frame []byte) (*Indication, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.fault != nil {
		return nil, ErrFault
	}
	if n.rx == nil {
		return nil, ErrNVSP
	}
	payload, err := n.rndis.WrapFrame(frame)
	if err != nil || payload == nil {
		return nil, err
	}
	slot, err := n.reserve()
	if err != nil {
		return nil, err
	}
	return n.indicate(slot, 0, payload)
}

// CompleteIndication releases a live slot only after a valid NVSP success
// acknowledgement. The caller must also verify the VMBus completion type.
func (n *NVSP) CompleteIndication(id uint64, completion []byte) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.fault != nil {
		return ErrFault
	}
	slot, ok := n.pending[id]
	_, abandoned := n.abandoned[id]
	if !ok && !abandoned {
		return ErrNVSP
	}
	if len(completion) < 8 || len(completion) > 256 || le.Uint32(completion) != 108 || le.Uint32(completion[4:]) != nvspOK {
		return n.fail(errors.New("invalid receive indication completion"))
	}
	if abandoned {
		// Its receive buffer was revoked; there is no slot to release.
		delete(n.abandoned, id)
		return nil
	}
	delete(n.pending, id)
	n.slots[slot] = false
	return nil
}
