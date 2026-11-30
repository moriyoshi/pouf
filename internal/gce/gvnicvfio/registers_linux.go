// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

// Package gvnicvfio provides an experimental independent gVNIC transport.
package gvnicvfio

import (
	"encoding/binary"
	"sync"

	"golang.org/x/sys/unix"
	"pouf/internal/gce/gvnic"
	"pouf/internal/vfiouser"
)

// RegisterRegion adapts the gVNIC big-endian register file to vfio-user's
// byte-oriented region protocol. Its control-only model has no packet queues.
// Callers must treat DMA errors as fatal, because a write may have committed.
type RegisterRegion struct {
	mu     sync.Mutex
	regs   *gvnic.Registers
	bound  *gvnic.GQIManager
	irq    gvnic.InterruptSink
	sender gvnic.PacketSender
}

func NewRegisterRegion(memory gvnic.AdminMemory, mac [6]byte) (*RegisterRegion, error) {
	regs, err := gvnic.NewRegisters(memory, 4096, mac)
	if err != nil {
		return nil, err
	}
	return &RegisterRegion{regs: regs}, nil
}

func (r *RegisterRegion) Handle(m vfiouser.Message) ([]byte, error) {
	if r == nil || len(m.FDs) != 0 || len(m.Data) < 16 || (m.Command != 9 && m.Command != 10) {
		return nil, unix.EINVAL
	}
	b := m.Data
	offset, region, size := binary.LittleEndian.Uint64(b), binary.LittleEndian.Uint32(b[8:]), binary.LittleEndian.Uint32(b[12:])
	if region != 0 || offset > uint64(^uint32(0)) || (size != 1 && size != 2 && size != 4) || offset%uint64(size) != 0 ||
		(m.Command == 9 && len(b) != 16) || (m.Command == 10 && len(b) != 16+int(size)) {
		return nil, unix.EINVAL
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := append([]byte(nil), b[:16]...)
	if m.Command == 9 {
		switch size {
		case 1:
			value, err := r.regs.Read8(uint32(offset))
			return append(out, value), err
		case 2:
			value, err := r.regs.Read16(uint32(offset))
			return binary.BigEndian.AppendUint16(out, value), err
		default:
			value, err := r.regs.Read32(uint32(offset))
			return binary.BigEndian.AppendUint32(out, value), err
		}
	}
	var err error
	reset := false
	switch size {
	case 1:
		err = r.regs.Write8(uint32(offset), b[16])
	case 2:
		err = r.regs.Write16(uint32(offset), binary.BigEndian.Uint16(b[16:]))
	case 4:
		value := binary.BigEndian.Uint32(b[16:])
		err = r.regs.Write32(uint32(offset), value)
		reset = (offset == gvnic.RegAdminPFN && value == 0) ||
			(offset == gvnic.RegDriverStatus && value == gvnic.DriverStatusReset)
	}
	if err == nil {
		if reset {
			r.resetPending()
		}
		err = r.bind()
	}
	return out, err
}

// EnableNetwork must be called before the guest activates the admin queue.
func (r *RegisterRegion) EnableNetwork(vectors uint32, irq gvnic.InterruptSink, sender gvnic.PacketSender) error {
	if irq == nil || sender == nil {
		return unix.EINVAL
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.irq != nil {
		return unix.EINVAL
	}
	if err := r.regs.EnableGQI(vectors); err != nil {
		return err
	}
	r.irq, r.sender = irq, sender
	return nil
}
func (r *RegisterRegion) bind() error {
	manager := r.regs.GQI()
	if manager == r.bound {
		return nil
	}
	if manager != nil && r.irq != nil {
		if err := manager.BindInterrupts(r.irq); err != nil {
			return err
		}
	}
	r.bound = manager
	return nil
}

func (r *RegisterRegion) Doorbell(m vfiouser.Message) ([]byte, error) {
	if r == nil || m.Command != 10 || len(m.FDs) != 0 || len(m.Data) != 20 {
		return nil, unix.EINVAL
	}
	offset := binary.LittleEndian.Uint64(m.Data)
	if binary.LittleEndian.Uint32(m.Data[8:]) != 2 || binary.LittleEndian.Uint32(m.Data[12:]) != 4 || offset%4 != 0 || offset >= barSize {
		return nil, unix.EINVAL
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	manager := r.regs.GQI()
	if manager == nil || r.sender == nil {
		return nil, gvnic.ErrQueue
	}
	value := binary.BigEndian.Uint32(m.Data[16:])
	var err error
	if manager.IsInterruptDoorbell(uint32(offset / 4)) {
		err = manager.InterruptDoorbell(uint32(offset/4), value)
	} else {
		err = manager.QueueDoorbell(uint32(offset/4), value, r.sender)
	}
	return append([]byte(nil), m.Data[:16]...), err
}
func (r *RegisterRegion) Receive(frame []byte) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if m := r.regs.GQI(); m != nil {
		return m.Receive(frame)
	}
	return false, gvnic.ErrNoRXQueue
}

// Check the generation under the reset and receive DMA lock.
func (r *RegisterRegion) receiveEpoch(frame []byte, backend *packetBackend, epoch uint64) (bool, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if backend.rxEpoch.Load() != epoch {
		return false, true, nil
	}
	if m := r.regs.GQI(); m != nil {
		accepted, err := m.ReceiveDroppingOnNoBuffer(frame)
		return accepted, false, err
	}
	return false, false, gvnic.ErrNoRXQueue
}
func (r *RegisterRegion) PumpTX() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if m := r.regs.GQI(); m != nil {
		return m.PumpTX(r.sender)
	}
	return nil
}
func (r *RegisterRegion) RefreshStatsIfCurrent(token gvnic.StatsToken) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if m := r.regs.GQI(); m != nil {
		return m.RefreshStatsIfCurrent(token)
	}
	return nil
}
func (r *RegisterRegion) StatsSchedule() (uint64, gvnic.StatsToken) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if m := r.regs.GQI(); m != nil {
		return m.StatsSchedule()
	}
	return 0, gvnic.StatsToken{}
}

func (r *RegisterRegion) resetPending() {
	if resetter, ok := r.irq.(interface{ ResetPending() }); ok {
		resetter.ResetPending()
	}
	if sender, ok := r.sender.(interface{ DiscardPendingPackets() }); ok {
		sender.DiscardPendingPackets()
	}
}
func (r *RegisterRegion) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.regs.Reset()
	r.bound = nil
	r.resetPending()
}
