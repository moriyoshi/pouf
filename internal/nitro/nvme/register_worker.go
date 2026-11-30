// SPDX-License-Identifier: MIT OR Apache-2.0

package nvme

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

var (
	ErrRegisterWorkerClosed = errors.New("NVMe register worker closed")
	ErrRegisterWorkerFull   = errors.New("NVMe register worker queue full")
	ErrRegisterWorkerBusy   = errors.New("NVMe register worker has pending writes")
)

type registerWrite struct {
	offset uint32
	width  int
	value  uint64
}
type registerKey struct {
	offset uint32
	width  int
}

// RegisterWorker is an experimental ordered owner for a Registers instance.
// Writes are queued in submission order and may finish after Write returns.
// Reads return the most recent snapshot published after a completed write,
// except CC reads reflect the latest accepted CC write. They do not wait for
// DMA or guarantee ordering for other registers. Delayed
// validation, reset, IRQ routing, and device shutdown require explicit handling
// by a transport before this can replace synchronous MMIO in a guest.
//
// The caller must not access regs directly after construction. The owner must
// arrange for guest DMA to stop before releasing the memory or backend, and
// must watch Done and Err: an asynchronous write failure is fatal. onApplied
// runs on the worker after successful writes; it must not block or reenter it.
type RegisterWorker struct {
	regs      *Registers
	onApplied func(uint32, int, uint64)
	queue     chan registerWrite
	stop      chan struct{}
	done      chan struct{}
	mu        sync.Mutex
	snapshot  map[registerKey]uint64
	ccWritten bool
	ccValue   uint64
	pending   int
	peak      int
	full      uint64
	idle      chan struct{}
	fault     error
	closed    bool
}

var workerReadKeys = []registerKey{
	{RegCAP, 4}, {RegCAP + 4, 4}, {RegCAP, 8}, {RegVS, 4}, {RegINTMS, 4}, {RegINTMC, 4},
	{RegCC, 4}, {RegCSTS, 4}, {RegAQA, 4}, {RegASQ, 4}, {RegASQ + 4, 4}, {RegASQ, 8},
	{RegACQ, 4}, {RegACQ + 4, 4}, {RegACQ, 8}, {0x38, 4}, {0x3c, 4},
}

func NewRegisterWorker(regs *Registers, capacity int, onApplied func(uint32, int, uint64)) (*RegisterWorker, error) {
	if regs == nil || capacity < 1 || capacity > 4096 {
		return nil, ErrRegister
	}
	w := &RegisterWorker{regs: regs, onApplied: onApplied, queue: make(chan registerWrite, capacity), stop: make(chan struct{}), done: make(chan struct{})}
	if err := w.publish(); err != nil {
		return nil, err
	}
	go w.run()
	return w, nil
}

// publish is called only by the worker, except before it starts.
func (w *RegisterWorker) capture() (map[registerKey]uint64, error) {
	s := make(map[registerKey]uint64, len(workerReadKeys))
	for _, k := range workerReadKeys {
		v, err := w.regs.Read(k.offset, k.width)
		if err != nil {
			return nil, err
		}
		s[k] = v
	}
	return s, nil
}

func (w *RegisterWorker) publish() error {
	s, err := w.capture()
	if err != nil {
		return err
	}
	w.mu.Lock()
	w.snapshot = s
	w.mu.Unlock()
	return nil
}

// TryReset resets an idle controller without waiting for DMA. A busy result
// requires the transport to stop the guest rather than acknowledge a reset
// while earlier commands can still access guest memory. onReset executes while
// submissions are excluded and must not block or reenter the worker.
func (w *RegisterWorker) TryReset(onReset func()) error {
	if w == nil {
		return ErrRegisterWorkerClosed
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.fault != nil {
		return w.fault
	}
	if w.closed {
		return ErrRegisterWorkerClosed
	}
	if w.pending != 0 {
		return ErrRegisterWorkerBusy
	}
	w.regs.Reset()
	snapshot, err := w.capture()
	if err != nil {
		w.fault = err
		w.closed = true
		close(w.stop)
		return err
	}
	if onReset != nil {
		onReset()
	}
	w.snapshot = snapshot
	w.ccWritten = false
	return nil
}

func (w *RegisterWorker) finish(err error) {
	w.mu.Lock()
	if err != nil && w.fault == nil {
		w.fault = err
	}
	w.pending--
	if w.pending == 0 {
		close(w.idle)
	}
	w.mu.Unlock()
}

func (w *RegisterWorker) run() {
	defer close(w.done)
	for {
		select {
		case <-w.stop:
			w.dropPending()
			return
		default:
		}
		select {
		case <-w.stop:
			w.dropPending()
			return
		case op := <-w.queue:
			w.mu.Lock()
			closed := w.closed
			w.mu.Unlock()
			if closed {
				w.finish(nil)
				w.dropPending()
				return
			}
			err := w.regs.Write(op.offset, op.width, op.value)
			if err == nil && w.onApplied != nil {
				w.onApplied(op.offset, op.width, op.value)
			}
			if err == nil {
				err = w.publish()
			}
			if err != nil {
				err = fmt.Errorf("NVMe register write offset=%#x width=%d value=%#x: %w", op.offset, op.width, op.value, err)
			}
			w.finish(err)
			if err != nil {
				w.dropPending()
				return
			}
		}
	}
}

func (w *RegisterWorker) dropPending() {
	w.mu.Lock()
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
			w.mu.Unlock()
			return
		}
	}
}

// Write accepts an aligned, structurally valid register write without waiting
// for its execution. A full queue fails immediately; callers must treat that
// condition as fatal rather than discarding or reordering an MMIO operation.
func (w *RegisterWorker) Write(offset uint32, width int, value uint64) error {
	if w == nil {
		return ErrRegisterWorkerClosed
	}
	if !workerWritable(offset, width, value) {
		return ErrRegister
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.fault != nil {
		return w.fault
	}
	if w.closed {
		return ErrRegisterWorkerClosed
	}
	select {
	case w.queue <- registerWrite{offset, width, value}:
		if offset == RegCC && width == 4 {
			w.ccWritten, w.ccValue = true, value
		}
		if w.pending == 0 {
			w.idle = make(chan struct{})
		}
		w.pending++
		if w.pending > w.peak {
			w.peak = w.pending
		}
		return nil
	default:
		w.full++
		return ErrRegisterWorkerFull
	}
}
func workerWritable(offset uint32, width int, value uint64) bool {
	if (width != 4 && width != 8) || offset%uint32(width) != 0 || width == 4 && value>>32 != 0 {
		return false
	}
	if width == 8 {
		return offset == RegASQ || offset == RegACQ
	}
	if offset >= RegAdminSQTail && offset < RegAdminSQTail+8*(MaxIOQueues+1) {
		return true
	}
	switch offset {
	case RegINTMS, RegINTMC, RegCC, RegAQA, RegASQ, RegASQ + 4, RegACQ, RegACQ + 4:
		return true
	}
	return false
}

// Read never waits for the underlying controller or a pending DMA transfer.
func (w *RegisterWorker) Read(offset uint32, width int) (uint64, error) {
	if w == nil {
		return 0, ErrRegisterWorkerClosed
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.fault != nil {
		return 0, w.fault
	}
	if w.closed {
		return 0, ErrRegisterWorkerClosed
	}
	if offset == RegCC && width == 4 && w.ccWritten {
		return w.ccValue, nil
	}
	value, ok := w.snapshot[registerKey{offset, width}]
	if !ok {
		return 0, ErrRegister
	}
	return value, nil
}

func (w *RegisterWorker) Done() <-chan struct{} { return w.done }
func (w *RegisterWorker) Err() error            { w.mu.Lock(); defer w.mu.Unlock(); return w.fault }

// RegisterWorkerStats describes bounded queue use. PeakPending includes the
// in-flight write as well as queued writes.
type RegisterWorkerStats struct {
	QueueCapacity int
	PeakPending   int
	QueueFull     uint64
}

func (w *RegisterWorker) Stats() RegisterWorkerStats {
	if w == nil {
		return RegisterWorkerStats{}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return RegisterWorkerStats{QueueCapacity: cap(w.queue), PeakPending: w.peak, QueueFull: w.full}
}

// WaitIdle waits for the current batch of writes. The caller must prevent new
// submissions if it requires the worker to remain idle after this returns.
// It is for lifecycle coordination outside QEMU's synchronous MMIO handler;
// calling it from that handler can deadlock a mediated DMA operation.
func (w *RegisterWorker) WaitIdle(ctx context.Context) error {
	if w == nil {
		return ErrRegisterWorkerClosed
	}
	if ctx == nil {
		return ErrRegister
	}
	w.mu.Lock()
	if w.fault != nil {
		err := w.fault
		w.mu.Unlock()
		return err
	}
	if w.closed {
		w.mu.Unlock()
		return ErrRegisterWorkerClosed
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
		return ErrRegisterWorkerClosed
	}
	return nil
}

// Close rejects new writes and waits for the current write to finish. It drops
// queued writes, so the caller must stop the guest before invoking it. A timeout
// does not release the underlying resources; callers may retry Close.
func (w *RegisterWorker) Close(ctx context.Context) error {
	if w == nil {
		return nil
	}
	if ctx == nil {
		return ErrRegister
	}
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
