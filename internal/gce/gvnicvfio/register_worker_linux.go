// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package gvnicvfio

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"golang.org/x/sys/unix"
	"pouf/internal/gce/gvnic"
	"pouf/internal/vfiouser"
)

var (
	errWorkerBusy   = errors.New("gVNIC register worker has pending operations")
	errWorkerFull   = errors.New("gVNIC register worker queue full")
	errWorkerClosed = errors.New("gVNIC register worker closed")
)

type regionKey struct {
	offset uint64
	size   uint32
}

// registerWorker is an experimental ordered register executor. It makes no
// claim of general PCI read-after-write ordering: reads use a completed-state
// snapshot except for ordinary configuration registers, which reflect the
// latest accepted writes. An asynchronous failure must stop the guest. The
// transport must stop and reap the guest before closing a worker with DMA in
// flight, and must coordinate DMA unmaps with the memory backend separately.
type registerWorker struct {
	region     *RegisterRegion
	check      func() error
	queue      chan vfiouser.Message
	stop, done chan struct{}
	mu         sync.Mutex
	snapshot   map[regionKey][]byte
	shadow     map[regionKey][]byte
	pending    int
	idle       chan struct{}
	fault      error
	closed     bool
}

var readableRegisters = []regionKey{
	{gvnic.RegDeviceStatus, 4}, {gvnic.RegDriverStatus, 4},
	{gvnic.RegMaxTXQueues, 4}, {gvnic.RegMaxRXQueues, 4},
	{gvnic.RegAdminPFN, 4}, {gvnic.RegAdminEventCounter, 4},
	{gvnic.RegAdminBaseHigh, 4}, {gvnic.RegAdminBaseLow, 4},
	{gvnic.RegAdminLength, 2}, {gvnic.RegDriverVersion, 1},
}

func registerMessage(command uint16, k regionKey, data []byte) vfiouser.Message {
	b := make([]byte, 16, 16+len(data))
	binary.LittleEndian.PutUint64(b, k.offset)
	binary.LittleEndian.PutUint32(b[12:], k.size)
	return vfiouser.Message{Command: command, Data: append(b, data...)}
}

func newRegisterWorker(region *RegisterRegion, capacity int) (*registerWorker, error) {
	return newRegisterWorkerWithCheck(region, capacity, nil)
}

func newRegisterWorkerWithCheck(region *RegisterRegion, capacity int, check func() error) (*registerWorker, error) {
	if region == nil || capacity < 1 || capacity > 4096 {
		return nil, unix.EINVAL
	}
	w := &registerWorker{region: region, check: check, queue: make(chan vfiouser.Message, capacity), stop: make(chan struct{}), done: make(chan struct{}), shadow: make(map[regionKey][]byte)}
	if err := w.capture(); err != nil {
		return nil, err
	}
	go w.run()
	return w, nil
}

func (w *registerWorker) capture() error {
	s := make(map[regionKey][]byte, len(readableRegisters))
	for _, k := range readableRegisters {
		out, err := w.region.Handle(registerMessage(9, k, nil))
		if err != nil {
			return err
		}
		s[k] = append([]byte(nil), out[16:]...)
	}
	w.mu.Lock()
	w.snapshot = s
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
		case m := <-w.queue:
			w.mu.Lock()
			closed := w.closed
			w.mu.Unlock()
			if closed {
				w.finish(nil)
				w.drop()
				return
			}
			var err error
			if binary.LittleEndian.Uint32(m.Data[8:]) == 2 {
				_, err = w.region.Doorbell(m)
			} else {
				_, err = w.region.Handle(m)
			}
			if errors.Is(err, errBackpressure) {
				err = nil
			}
			if err == nil && w.check != nil {
				err = w.check()
			}
			if err == nil {
				err = w.capture()
			}
			if err != nil {
				err = fmt.Errorf("gVNIC asynchronous register operation region=%d offset=%#x: %w", binary.LittleEndian.Uint32(m.Data[8:]), binary.LittleEndian.Uint64(m.Data), err)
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

// Handle never waits for device DMA. Register writes are copied before enqueue;
// accepted writes can still fail asynchronously and require a guest stop.
func (w *registerWorker) Handle(m vfiouser.Message) ([]byte, error) {
	if len(m.FDs) != 0 || len(m.Data) < 16 || (m.Command != 9 && m.Command != 10) {
		return nil, unix.EINVAL
	}
	b := m.Data
	k := regionKey{binary.LittleEndian.Uint64(b), binary.LittleEndian.Uint32(b[12:])}
	region := binary.LittleEndian.Uint32(b[8:])
	if (m.Command == 9 && len(b) != 16) || (m.Command == 10 && len(b) != 16+int(k.size)) {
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
	out := append([]byte(nil), b[:16]...)
	if m.Command == 9 {
		if region != 0 {
			return nil, unix.EINVAL
		}
		value, ok := w.snapshot[k]
		if !ok {
			return nil, unix.EINVAL
		}
		if v, exists := w.shadow[k]; exists {
			value = v
		}
		return append(out, value...), nil
	}
	config := false
	if region == 0 {
		switch k {
		case regionKey{gvnic.RegAdminPFN, 4}, regionKey{gvnic.RegDriverStatus, 4}, regionKey{gvnic.RegAdminBaseHigh, 4}, regionKey{gvnic.RegAdminBaseLow, 4}, regionKey{gvnic.RegAdminLength, 2}, regionKey{gvnic.RegDriverVersion, 1}:
			config = true
		case regionKey{gvnic.RegAdminDoorbell, 4}:
		default:
			return nil, unix.EINVAL
		}
	} else if region != 2 || k.size != 4 || k.offset%4 != 0 || k.offset >= barSize {
		return nil, unix.EINVAL
	}
	copyMessage := vfiouser.Message{Command: m.Command, Data: append([]byte(nil), b...)}
	select {
	case w.queue <- copyMessage:
		if w.pending == 0 {
			w.idle = make(chan struct{})
		}
		w.pending++
		if config {
			reset := (k.offset == gvnic.RegAdminPFN && binary.BigEndian.Uint32(b[16:]) == 0) || (k.offset == gvnic.RegDriverStatus && binary.BigEndian.Uint32(b[16:]) == gvnic.DriverStatusReset)
			if reset {
				w.shadow = make(map[regionKey][]byte)
				for _, key := range []regionKey{{gvnic.RegAdminPFN, 4}, {gvnic.RegDriverStatus, 4}, {gvnic.RegAdminBaseHigh, 4}, {gvnic.RegAdminBaseLow, 4}, {gvnic.RegAdminLength, 2}, {gvnic.RegDriverVersion, 1}} {
					w.shadow[key] = make([]byte, key.size)
				}
			} else {
				w.shadow[k] = append([]byte(nil), b[16:]...)
			}
		}
		return out, nil
	default:
		return nil, errWorkerFull
	}
}

// TryReset never waits on DMA or packet processing. Busy reset must be fatal
// to the transport; acknowledging it would let old DMA outlive the reset.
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
	w.region.bound = nil
	w.region.resetPending()
	snapshot := make(map[regionKey][]byte, len(readableRegisters))
	for _, key := range readableRegisters {
		value := make([]byte, key.size)
		switch key.size {
		case 1:
			v, _ := w.region.regs.Read8(uint32(key.offset))
			value[0] = v
		case 2:
			v, _ := w.region.regs.Read16(uint32(key.offset))
			binary.BigEndian.PutUint16(value, v)
		case 4:
			v, _ := w.region.regs.Read32(uint32(key.offset))
			binary.BigEndian.PutUint32(value, v)
		}
		snapshot[key] = value
	}
	w.region.mu.Unlock()
	w.snapshot = snapshot
	w.shadow = make(map[regionKey][]byte)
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
