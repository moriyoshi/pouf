// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

// Package enavfio adapts the ENA model to vfio-user PCI region messages.
// It is not a complete PCI device or network backend.
package enavfio

import (
	"encoding/binary"
	"errors"
	"sync"

	"golang.org/x/sys/unix"
	"pouf/internal/nitro/ena"
	"pouf/internal/vfiouser"
)

// RegisterRegion serializes access to an ENA register model. Callbacks supplied
// to it must not reenter the adapter. Operations may perform synchronous DMA,
// so the owner must continue to service inbound protocol messages concurrently.
// A transport with uncertain write results must terminate the device after a DMA
// error rather than retrying an operation that may already have reached RAM.
type RegisterRegion struct {
	mu     sync.Mutex
	regs   *ena.Registers
	index  uint32
	irq    ena.InterruptSink
	sender ena.PacketSender
}

func NewRegisterRegion(index uint32, mem ena.AdminMemory, mac [6]byte, irq ena.InterruptSink) (*RegisterRegion, error) {
	regs, err := ena.NewRegisters(mem, mac, irq)
	if err != nil {
		return nil, err
	}
	return &RegisterRegion{regs: regs, index: index, irq: irq}, nil
}

// Handle processes one REGION_READ or REGION_WRITE for a 32-bit aligned ENA
// register. The reply follows the request header and includes read data only
// for a read. Unsupported widths or invalid registers are rejected.
func (r *RegisterRegion) Handle(request vfiouser.Message) ([]byte, error) {
	if r == nil || len(request.FDs) != 0 || len(request.Data) < 16 {
		return nil, unix.EINVAL
	}
	body := request.Data
	offset, index, count := binary.LittleEndian.Uint64(body), binary.LittleEndian.Uint32(body[8:]), binary.LittleEndian.Uint32(body[12:])
	if index != r.index || count != 4 || offset > uint64(^uint32(0)) || offset%4 != 0 {
		return nil, unix.EINVAL
	}
	if (request.Command == 9 && len(body) != 16) || (request.Command == 10 && len(body) != 20) || (request.Command != 9 && request.Command != 10) {
		return nil, unix.EINVAL
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	reply := append([]byte(nil), body[:16]...)
	if request.Command == 9 {
		value, err := r.regs.Read32(uint32(offset))
		if err != nil {
			return nil, err
		}
		return binary.LittleEndian.AppendUint32(reply, value), nil
	}
	value := binary.LittleEndian.Uint32(body[16:])
	if err := r.regs.Write32(uint32(offset), value); err != nil {
		return nil, err
	}
	if offset == ena.RegControl && value&1 != 0 {
		r.resetPending()
	}
	return reply, nil
}

// Reset serializes model reset with packet operations. A network frame already
// being written to the stream may still complete after reset.
func (r *RegisterRegion) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.regs.Reset()
	r.resetPending()
}

// The caller holds mu, which also serializes device packet submission.
func (r *RegisterRegion) resetPending() {
	if resetter, ok := r.irq.(interface{ ResetPending() }); ok {
		resetter.ResetPending()
	}
	if sender, ok := r.sender.(interface{ DiscardPendingPackets() }); ok {
		sender.DiscardPendingPackets()
	}
}

// EnableIO opts in to the ENA model's experimental I/O queues. The owner must
// provide PCI MSI-X handling, an interrupt sink, and a packet sender before
// advertising the device to a guest.
func (r *RegisterRegion) EnableIO(sender ena.PacketSender, vectors uint32) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.regs.EnableIO(sender, vectors); err != nil {
		return err
	}
	r.sender = sender
	return nil
}

// ReceiveAuto delivers a frame through the current RSS or default RX queue.
// An accepted frame must not be resent even if completion publication fails.
func (r *RegisterRegion) ReceiveAuto(frame []byte) (uint16, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.regs.ReceiveAuto(frame)
}

// receiveAutoEpoch checks the stream generation while holding the same lock
// that serializes reset and queue creation with receive DMA.
func (r *RegisterRegion) receiveAutoEpoch(frame []byte, backend *packetBackend, epoch uint64) (uint16, bool, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if backend.rxEpoch.Load() != epoch {
		return 0, false, true, nil
	}
	id, accepted, err := r.regs.ReceiveAuto(frame)
	if !accepted && (errors.Is(err, ena.ErrRegister) || errors.Is(err, ena.ErrNoReceiveBuffer) || errors.Is(err, ena.ErrCompletionPending)) {
		// This transport consumes the stream frame rather than retrying it.
		// Count under the reset lock so a stale epoch cannot affect new stats.
		r.regs.RecordReceiveDrop()
	}
	return id, accepted, false, err
}

// PumpTX resumes transmit queues when the packet backend becomes writable.
func (r *RegisterRegion) PumpTX() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.regs.PumpTX()
}

// PumpCompletions retries pending queue completion publications. Only use it
// when the memory backend guarantees an unsuccessful write did not commit.
func (r *RegisterRegion) PumpCompletions() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.regs.PumpCompletions()
}

// SetLink updates link state and publishes an event when the guest permits it.
func (r *RegisterRegion) SetLink(up bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.regs.SetLink(up)
}

// KeepAliveTick publishes or coalesces the periodic ENA keepalive event.
func (r *RegisterRegion) KeepAliveTick() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.regs.KeepAliveTick()
}
