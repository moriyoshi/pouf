// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package vfiouser

import (
	"context"
	"errors"
	"sync"
)

var (
	ErrInterruptQueueFull = errors.New("interrupt dispatch queue full")
	ErrInterruptToken     = errors.New("invalid or unexpected interrupt token")
)

// InterruptRequest identifies an interrupt and its unique acknowledgement.
// IDs must strictly increase on accepted submissions and remain unique across
// VM generations while earlier acknowledgements can still arrive. The
// dispatcher does not itself interpret APIC routing.
type InterruptRequest struct {
	ID     uint64
	VP     uint32
	Vector uint8
}

// InterruptDispatcher serializes a single programmable route until the owner
// acknowledges each delivered interrupt. The callback runs on its own worker,
// must honor context cancellation, and must not call Close on the dispatcher.
// Acknowledgement must be sent only after the corresponding guest interrupt is
// accepted. An acknowledgement may race the callback's return.
type InterruptDispatcher struct {
	mu      sync.Mutex
	queue   []InterruptRequest
	limit   int
	active  *InterruptRequest
	lastID  uint64
	acked   bool
	failure error
	closed  bool
	wake    chan struct{}
	done    chan struct{}
	cancel  context.CancelFunc
	deliver func(context.Context, InterruptRequest) error
}

// NewInterruptDispatcher starts a worker. limit bounds all queued and active
// requests combined. A delivery error is terminal and is returned by Err and
// subsequent operations; the VM owner must stop the guest on failure.
func NewInterruptDispatcher(limit int, deliver func(context.Context, InterruptRequest) error) (*InterruptDispatcher, error) {
	if limit <= 0 || limit > 1024 || deliver == nil {
		return nil, ErrInterruptToken
	}
	ctx, cancel := context.WithCancel(context.Background())
	d := &InterruptDispatcher{limit: limit, wake: make(chan struct{}, 1), done: make(chan struct{}), cancel: cancel, deliver: deliver}
	go d.run(ctx)
	return d, nil
}

func (d *InterruptDispatcher) notify() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

// Submit enqueues without waiting for route programming or guest execution.
func (d *InterruptDispatcher) Submit(r InterruptRequest) error {
	if r.ID == 0 || r.Vector < 16 {
		return ErrInterruptToken
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failure != nil {
		return d.failure
	}
	if d.closed {
		return ErrClosed
	}
	if r.ID <= d.lastID {
		return ErrInterruptToken
	}
	count := len(d.queue)
	if d.active != nil {
		count++
	}
	if count >= d.limit {
		return ErrInterruptQueueFull
	}
	d.queue = append(d.queue, r)
	d.lastID = r.ID
	d.notify()
	return nil
}

// Acknowledge releases the active route after guest acceptance. Stale,
// duplicate, and queued-but-not-active IDs are rejected.
func (d *InterruptDispatcher) Acknowledge(id uint64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.failure != nil {
		return d.failure
	}
	if d.closed {
		return ErrClosed
	}
	if d.active == nil || d.active.ID != id || d.acked {
		return ErrInterruptToken
	}
	d.acked = true
	d.notify()
	return nil
}

// Err reports a terminal delivery error, if any.
func (d *InterruptDispatcher) Err() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.failure
}

// Done closes when the worker terminates, including on a delivery failure.
func (d *InterruptDispatcher) Done() <-chan struct{} { return d.done }

func (d *InterruptDispatcher) run(ctx context.Context) {
	defer close(d.done)
	for {
		d.mu.Lock()
		if d.closed || d.failure != nil {
			d.mu.Unlock()
			return
		}
		if d.active != nil && d.acked {
			d.active, d.acked = nil, false
		}
		if d.active == nil && len(d.queue) != 0 {
			r := d.queue[0]
			d.queue = d.queue[1:]
			d.active = &r
			d.mu.Unlock()
			if err := d.deliver(ctx, r); err != nil {
				d.mu.Lock()
				if !d.closed {
					d.failure = err
				}
				d.mu.Unlock()
				return
			}
			continue
		}
		d.mu.Unlock()
		select {
		case <-d.wake:
		case <-ctx.Done():
			return
		}
	}
}

// Close cancels and joins the worker; queued requests are discarded. The VM
// owner must quiesce callbacks and interrupt sources around reset or teardown.
func (d *InterruptDispatcher) Close() {
	d.mu.Lock()
	if !d.closed {
		d.closed = true
		d.cancel()
	}
	d.mu.Unlock()
	<-d.done
}
