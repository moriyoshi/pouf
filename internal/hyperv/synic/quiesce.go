// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// ErrQuiescerPoisoned means an exclusive operation left protected VM state
// inconsistent. No further vCPU entry or exclusive operation is permitted.
var ErrQuiescerPoisoned = errors.New("vCPU quiescer requires VM teardown")

// VPQuiescer coordinates guest execution and exclusive operations such as a
// KVM GIC pending-latch update. The VM must use Run for every vCPU entry and
// serialize all other writers of the protected state through Exclusive. Each
// kick must be nonblocking and reliably interrupt a current OR imminent guest
// entry (for KVM this requires a latched kick, not just an untracked signal).
// A kick must not call back into this coordinator. The exclusive callback must
// not call Run or Exclusive; it may invoke device code that uses guest memory.
// Calling Exclusive from inside a Run callback deadlocks. A VM's run loop must
// leave Run before handling an exit that can request an exclusive operation.
type VPQuiescer struct {
	mu        sync.Mutex
	running   []bool
	paused    bool
	failure   error
	changed   chan struct{}
	exclusive chan struct{}
	kicks     []func() error
}

// NewVPQuiescer creates one slot per vCPU. Kick functions and the slice are
// copied; all kick functions must remain valid for the coordinator's lifetime.
func NewVPQuiescer(kicks []func() error) (*VPQuiescer, error) {
	if len(kicks) == 0 || len(kicks) > 256 {
		return nil, ErrConfig
	}
	for _, kick := range kicks {
		if kick == nil {
			return nil, ErrConfig
		}
	}
	return &VPQuiescer{running: make([]bool, len(kicks)), kicks: append([]func() error(nil), kicks...), changed: make(chan struct{}), exclusive: make(chan struct{}, 1)}, nil
}

func (q *VPQuiescer) notifyLocked() { close(q.changed); q.changed = make(chan struct{}) }

// Run registers one vCPU as running until run returns. ctx cancels a pending
// entry, not a run already in progress. Callers handle the VM-specific exit.
func (q *VPQuiescer) Run(ctx context.Context, vp uint32, run func() error) error {
	if ctx == nil || run == nil || vp >= uint32(len(q.running)) {
		return ErrConfig
	}
	q.mu.Lock()
	for q.paused && q.failure == nil {
		changed := q.changed
		q.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
		q.mu.Lock()
	}
	if q.failure != nil {
		err := q.failure
		q.mu.Unlock()
		return err
	}
	if err := ctx.Err(); err != nil {
		q.mu.Unlock()
		return err
	}
	if q.running[vp] {
		q.mu.Unlock()
		return fmt.Errorf("vCPU %d already running: %w", vp, ErrConfig)
	}
	q.running[vp] = true
	q.mu.Unlock()
	defer func() { q.mu.Lock(); q.running[vp] = false; q.notifyLocked(); q.mu.Unlock() }()
	return run()
}

// Exclusive prevents new entries, kicks every running vCPU, and waits for them
// to leave Run before executing fn. Cancellation or a failed kick skips fn and
// unblocks waiting vCPUs. A callback already running is not canceled by ctx.
func (q *VPQuiescer) Exclusive(ctx context.Context, fn func() error) error {
	if ctx == nil || fn == nil {
		return ErrConfig
	}
	select {
	case q.exclusive <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-q.exclusive }()
	q.mu.Lock()
	if q.failure != nil {
		err := q.failure
		q.mu.Unlock()
		return err
	}
	if err := ctx.Err(); err != nil {
		q.mu.Unlock()
		return err
	}
	q.paused = true
	active := make([]int, 0, len(q.running))
	for i, running := range q.running {
		if running {
			active = append(active, i)
		}
	}
	q.mu.Unlock()
	defer func() { q.mu.Lock(); q.paused = false; q.notifyLocked(); q.mu.Unlock() }()
	var kickErr error
	for _, vp := range active {
		if err := q.kicks[vp](); err != nil {
			kickErr = errors.Join(kickErr, fmt.Errorf("kick vCPU %d: %w", vp, err))
		}
	}
	if kickErr != nil {
		return kickErr
	}
	q.mu.Lock()
	for {
		busy := false
		for _, running := range q.running {
			busy = busy || running
		}
		if !busy {
			break
		}
		changed := q.changed
		q.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
		q.mu.Lock()
	}
	q.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	return fn()
}

// poison is called only from an exclusive callback that cannot restore VM
// state. Exclusive's deferred wake then releases blocked entrants with error.
func (q *VPQuiescer) poison(err error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.failure == nil {
		q.failure = errors.Join(ErrQuiescerPoisoned, err)
	}
}
