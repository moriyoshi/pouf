// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package enavfio

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"golang.org/x/sys/unix"
	"pouf/internal/nitro/ena"
	"pouf/internal/vfiouser"
)

var (
	errWorkerBusy   = errors.New("ENA register worker has pending operations")
	errWorkerFull   = errors.New("ENA register worker queue full")
	errWorkerClosed = errors.New("ENA register worker closed")
)

// registerWorker keeps the vfio-user request loop available while device DMA
// is in progress. Reads use snapshots from completed writes; configuration
// registers also reflect accepted writes. A transport must stop the guest on
// asynchronous failure, queue exhaustion, or a busy reset, and must coordinate
// all DMA unmaps and process termination separately. It is experimental and
// is not a complete MMIO ordering model.
type registerWorker struct {
	region     *RegisterRegion
	check      func() error
	queue      chan vfiouser.Message
	stop, done chan struct{}
	mu         sync.Mutex
	snapshot   map[uint32]uint32
	shadow     map[uint32]uint32
	pending    int
	idle       chan struct{}
	fault      error
	closed     bool
}

var readableENARegisters = []uint32{
	ena.RegVersion, ena.RegControllerVersion, ena.RegCaps,
	ena.RegSQBaseLow, ena.RegSQBaseHigh, ena.RegSQCaps,
	ena.RegCQBaseLow, ena.RegCQBaseHigh, ena.RegCQCaps, ena.RegAdminCQTail,
	ena.RegEventCaps, ena.RegEventBaseLow, ena.RegEventBaseHigh, ena.RegEventTail,
	ena.RegInterruptMask, ena.RegControl, ena.RegStatus, ena.RegReadResponseLow, ena.RegReadResponseHigh,
}

func newRegisterWorker(region *RegisterRegion, capacity int) (*registerWorker, error) {
	return newRegisterWorkerWithCheck(region, capacity, nil)
}

func newRegisterWorkerWithCheck(region *RegisterRegion, capacity int, check func() error) (*registerWorker, error) {
	if region == nil || capacity < 1 || capacity > 4096 {
		return nil, unix.EINVAL
	}
	w := &registerWorker{region: region, check: check, queue: make(chan vfiouser.Message, capacity), stop: make(chan struct{}), done: make(chan struct{}), shadow: make(map[uint32]uint32)}
	if err := w.capture(); err != nil {
		return nil, err
	}
	go w.run()
	return w, nil
}
func (w *registerWorker) capture() error {
	snapshot := make(map[uint32]uint32, len(readableENARegisters))
	w.region.mu.Lock()
	for _, offset := range readableENARegisters {
		value, err := w.region.regs.Read32(offset)
		if err != nil {
			w.region.mu.Unlock()
			return err
		}
		snapshot[offset] = value
	}
	w.region.mu.Unlock()
	w.mu.Lock()
	w.snapshot = snapshot
	w.mu.Unlock()
	return nil
}
func (w *registerWorker) run() {
	defer close(w.done)
	for {
		select {
		case <-w.stop:
			w.drop()
			return
		default:
		}
		select {
		case <-w.stop:
			w.drop()
			return
		case op := <-w.queue:
			w.mu.Lock()
			closed := w.closed
			w.mu.Unlock()
			if closed {
				w.finish(nil)
				w.drop()
				return
			}
			_, err := w.region.Handle(op)
			if errors.Is(err, errNetworkBackpressure) {
				err = nil
			}
			if err == nil && w.check != nil {
				err = w.check()
			}
			if err == nil {
				err = w.capture()
			}
			if err != nil {
				err = fmt.Errorf("ENA asynchronous register write offset=%#x: %w", binary.LittleEndian.Uint64(op.Data), err)
			}
			w.finish(err)
			if err != nil {
				w.drop()
				return
			}
		}
	}
}
func (w *registerWorker) finish(err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err != nil && w.fault == nil {
		w.fault = err
	}
	w.pending--
	if w.pending == 0 {
		close(w.idle)
	}
}
func (w *registerWorker) drop() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for {
		select {
		case <-w.queue:
			w.pending--
		default:
			if w.pending == 0 && w.idle != nil {
				select {
				case <-w.idle:
				default:
					close(w.idle)
				}
			}
			w.closed = true
			return
		}
	}
}
func enaWorkerWritable(offset uint32) bool {
	if offset >= ena.SQDoorbellBase && offset < ena.SQDoorbellBase+2*ena.MaxQueuePairs*4 {
		return true
	}
	if offset >= ena.CQUnmaskBase && offset < ena.CQUnmaskBase+2*ena.MaxQueuePairs*4 {
		return true
	}
	switch offset {
	case ena.RegControl, ena.RegEventBaseLow, ena.RegEventBaseHigh, ena.RegEventCaps, ena.RegEventHead,
		ena.RegSQBaseLow, ena.RegSQBaseHigh, ena.RegSQCaps, ena.RegCQBaseLow, ena.RegCQBaseHigh, ena.RegCQCaps,
		ena.RegAdminDoorbell, ena.RegInterruptMask, ena.RegReadResponseLow, ena.RegReadResponseHigh, ena.RegReadRequest:
		return true
	}
	return false
}
func enaWorkerConfig(offset uint32) bool {
	switch offset {
	case ena.RegEventBaseLow, ena.RegEventBaseHigh, ena.RegEventCaps, ena.RegSQBaseLow, ena.RegSQBaseHigh, ena.RegSQCaps,
		ena.RegCQBaseLow, ena.RegCQBaseHigh, ena.RegCQCaps, ena.RegReadResponseLow, ena.RegReadResponseHigh:
		return true
	}
	return false
}
func (w *registerWorker) Handle(m vfiouser.Message) ([]byte, error) {
	if w == nil || len(m.FDs) != 0 || len(m.Data) < 16 || (m.Command != 9 && m.Command != 10) {
		return nil, unix.EINVAL
	}
	b := m.Data
	offset := binary.LittleEndian.Uint64(b)
	if binary.LittleEndian.Uint32(b[8:]) != w.region.index || binary.LittleEndian.Uint32(b[12:]) != 4 || offset > uint64(^uint32(0)) || offset%4 != 0 || (m.Command == 9 && len(b) != 16) || (m.Command == 10 && len(b) != 20) {
		return nil, unix.EINVAL
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.fault != nil {
		return nil, w.fault
	}
	if w.closed {
		return nil, errWorkerClosed
	}
	off := uint32(offset)
	out := append([]byte(nil), b[:16]...)
	if m.Command == 9 {
		v, ok := w.snapshot[off]
		if !ok {
			return nil, ena.ErrRegister
		}
		if x, ok := w.shadow[off]; ok {
			v = x
		}
		return binary.LittleEndian.AppendUint32(out, v), nil
	}
	if !enaWorkerWritable(off) {
		return nil, ena.ErrRegister
	}
	op := vfiouser.Message{Command: m.Command, Data: append([]byte(nil), b...)}
	select {
	case w.queue <- op:
		if w.pending == 0 {
			w.idle = make(chan struct{})
		}
		w.pending++
		value := binary.LittleEndian.Uint32(b[16:])
		if off == ena.RegControl && value&1 != 0 {
			w.shadow = make(map[uint32]uint32)
			for _, key := range readableENARegisters {
				if enaWorkerConfig(key) {
					w.shadow[key] = 0
				}
			}
		} else if enaWorkerConfig(off) {
			w.shadow[off] = value
		}
		return out, nil
	default:
		return nil, errWorkerFull
	}
}
func (w *registerWorker) TryReset() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.fault != nil {
		return w.fault
	}
	if w.closed {
		return errWorkerClosed
	}
	if w.pending != 0 || !w.region.mu.TryLock() {
		return errWorkerBusy
	}
	w.region.regs.Reset()
	w.region.resetPending()
	snapshot := make(map[uint32]uint32, len(readableENARegisters))
	for _, offset := range readableENARegisters {
		v, _ := w.region.regs.Read32(offset)
		snapshot[offset] = v
	}
	w.region.mu.Unlock()
	w.snapshot = snapshot
	w.shadow = make(map[uint32]uint32)
	return nil
}
func (w *registerWorker) WaitIdle(ctx context.Context) error {
	w.mu.Lock()
	if w.fault != nil {
		err := w.fault
		w.mu.Unlock()
		return err
	}
	if w.closed {
		w.mu.Unlock()
		return errWorkerClosed
	}
	if w.pending == 0 {
		w.mu.Unlock()
		return nil
	}
	idle := w.idle
	w.mu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-idle:
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.fault != nil {
		return w.fault
	}
	if w.closed {
		return errWorkerClosed
	}
	return nil
}
func (w *registerWorker) Close(ctx context.Context) error {
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.stop)
	}
	w.mu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-w.done:
		return nil
	}
}
func (w *registerWorker) Err() error { w.mu.Lock(); defer w.mu.Unlock(); return w.fault }
