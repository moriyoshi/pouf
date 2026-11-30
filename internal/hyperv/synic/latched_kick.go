// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"errors"
	"sync"
)

// ErrVPKicked indicates that a pending kick prevented an entry into the guest.
// The run loop may treat it like an interrupted KVM_RUN and retry after any
// outstanding exclusive operation completes.
var ErrVPKicked = errors.New("vCPU entry interrupted by pending kick")

// LatchedVPKick connects VPQuiescer to an entry mechanism with an immediate
// exit flag and a way to interrupt a currently executing vCPU. The callbacks
// must be nonblocking, must not call back into this object, and must stay valid
// until all Run and Kick calls have finished. For KVM, the frontend must verify
// KVM_CAP_IMMEDIATE_EXIT, set/clear the mapped immediate_exit field, and signal
// the OS thread executing KVM_RUN. The flag is set before signaling so a kick
// in the interval before kernel entry cannot be lost.
//
// Callback errors permanently fault the latch. A VM must stop and handle them. The frontend owns the signal,
// thread lifetime, run mapping and KVM exit decoding. It must pin the OS thread
// before publishing its identity and keep it pinned until Run has returned.
type LatchedVPKick struct {
	mu                      sync.Mutex
	pending, running, armed bool
	failure                 error
	setImmediate            func(bool) error
	interrupt               func() error
}

func NewLatchedVPKick(setImmediate func(bool) error, interrupt func() error) (*LatchedVPKick, error) {
	if setImmediate == nil || interrupt == nil {
		return nil, ErrConfig
	}
	return &LatchedVPKick{setImmediate: setImmediate, interrupt: interrupt}, nil
}

// Kick retains an early request and interrupts an active entry. Duplicate
// requests coalesce. A kick racing a completed entry can cause one harmless
// subsequent ErrVPKicked, but cannot allow a requested entry to be lost.
func (k *LatchedVPKick) Kick() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.kickLocked(false)
}

// KickIfRunning wakes an active entry without retaining a request for an idle
// vCPU. It is suitable for periodic polling, not for quiescence barriers.
func (k *LatchedVPKick) KickIfRunning() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.kickLocked(true)
}

func (k *LatchedVPKick) kickLocked(onlyRunning bool) error {
	if k.failure != nil {
		return k.failure
	}
	if onlyRunning && !k.running {
		return nil
	}
	if k.pending {
		return nil
	}
	k.pending = true
	if !k.running {
		return nil
	}
	if err := k.setImmediate(true); err != nil {
		k.failure = err
		return err
	}
	k.armed = true
	k.failure = k.interrupt()
	return k.failure
}

// Run consumes an early kick before invoking run, or runs it while allowing
// Kick to set the immediate-exit flag and signal the thread. At most one Run
// may be active; callers must serialize run mapping use and handle every exit.
func (k *LatchedVPKick) Run(run func() error) (err error) {
	if run == nil {
		return ErrConfig
	}
	k.mu.Lock()
	if k.failure != nil {
		err := k.failure
		k.mu.Unlock()
		return err
	}
	if k.running {
		k.mu.Unlock()
		return ErrConfig
	}
	if k.pending {
		k.pending = false
		k.mu.Unlock()
		return ErrVPKicked
	}
	k.running = true
	k.mu.Unlock()
	defer func() {
		k.mu.Lock()
		defer k.mu.Unlock()
		k.running = false
		if k.armed {
			clearErr := k.setImmediate(false)
			err = errors.Join(err, clearErr)
			k.failure = errors.Join(k.failure, clearErr)
			k.armed = false
		}
		k.pending = false
	}()
	return run()
}
