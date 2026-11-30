// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"errors"
	"math"
	"sync"
	"time"
)

// WallTimerHost implements SyntheticTimerHost for a VM reference clock that
// advances at wall-clock rate while the VM is running, including while its
// vCPUs are halted. The VM owner must pause/cancel the pump before freezing
// the clock, and refresh it whenever the clock rate or mapping changes. This
// host is not suitable for accelerated, replayed or independently scaled VM
// clocks. It does not call the partition from the timer goroutine.
//
// reference and kick must be nonblocking and must not reenter this host.
// kick must wake the frontend's VM-owner loop even when a vCPU is idle. If kick fails,
// Failure reports the sticky error and the owner must stop the VM. Wake tokens
// are also placed in Events; the serialized owner passes them to pump.OnWake.
type WallTimerHost struct {
	mu        sync.Mutex
	reference func() (uint64, error)
	kick      func() error
	timer     *time.Timer
	sequence  uint64
	events    chan uint64
	failure   error
	closed    bool
}

func NewWallTimerHost(reference func() (uint64, error), kick func() error) (*WallTimerHost, error) {
	if reference == nil || kick == nil {
		return nil, ErrConfig
	}
	return &WallTimerHost{reference: reference, kick: kick, events: make(chan uint64, 1)}, nil
}

// Events returns a coalescing wake queue. A replaced/cancelled timer may have
// already queued its token; the pump rejects it after replacement or pause.
// The channel is never closed, so the owner must stop selecting it after Close.
func (h *WallTimerHost) Events() <-chan uint64 { return h.events }

func (h *WallTimerHost) ArmSyntheticTimer(deadline, token uint64) error {
	if h == nil || token == 0 {
		return ErrConfig
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return ErrConfig
	}
	if h.failure != nil {
		return h.failure
	}
	now, err := h.reference()
	if err != nil {
		return err
	}
	if h.sequence == ^uint64(0) {
		return errors.New("host timer sequence exhausted")
	}
	h.sequence++
	seq := h.sequence
	if h.timer != nil {
		h.timer.Stop()
	}
	var delay time.Duration
	if deadline > now {
		delta := deadline - now
		if delta > uint64(math.MaxInt64)/100 {
			delay = time.Duration(math.MaxInt64)
		} else {
			delay = time.Duration(delta * 100)
		}
	}
	h.timer = time.AfterFunc(delay, func() { h.fire(seq, token) })
	return nil
}

func (h *WallTimerHost) fire(seq, token uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || h.failure != nil || h.sequence != seq {
		return
	}
	h.timer = nil
	// Keep only the latest callback. The owner also checks the pump token.
	select {
	case <-h.events:
	default:
	}
	h.events <- token
	if err := h.kick(); err != nil {
		h.failure = err
	}
}

// Cancel prevents callbacks not yet in flight from notifying the owner. A
// callback already queued before cancellation remains stale in Events.
func (h *WallTimerHost) CancelSyntheticTimer() error {
	if h == nil {
		return ErrConfig
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return ErrConfig
	}
	if h.sequence == ^uint64(0) {
		return errors.New("host timer sequence exhausted")
	}
	h.sequence++
	if h.timer != nil {
		h.timer.Stop()
		h.timer = nil
	}
	return nil
}

// Failure reports an asynchronous kick error. Check it whenever Events is
// signaled and before reentering the VM; a failure is fatal to the VM.
func (h *WallTimerHost) Failure() error {
	if h == nil {
		return ErrConfig
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.failure
}

// Close stops future notifications and waits for any callback holding the host
// lock. Close the pump first and quiesce the owner before discarding the host.
func (h *WallTimerHost) Close() error {
	if h == nil {
		return ErrConfig
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.closed {
		h.closed = true
		if h.timer != nil {
			h.timer.Stop()
			h.timer = nil
		}
	}
	return h.failure
}
