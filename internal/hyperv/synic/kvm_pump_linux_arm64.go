// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// KVMARM64EventPump periodically wakes one vCPU so its owner can poll devices
// while the guest is idle. Polling runs synchronously after KVM_RUN has exited,
// never on the timer goroutine. The owner must serialize all vCPU register and
// exit handling with RunOnce, use the same quiescer for all entries and GIC
// state writers, and close the pump after the run loop stops but before closing
// the vCPU. It does not decode exits, schedule individual virtual-time
// deadlines, or handle other vCPUs. Poll must not reenter the pump.
type KVMARM64EventPump struct {
	vcpu       *KVMVCPU
	quiescer   *VPQuiescer
	poll       func() error
	stop, done chan struct{}
	closeOnce  sync.Once
	mu         sync.Mutex
	wakeErr    error
	closed     atomic.Bool
	running    atomic.Bool
}

// NewKVMARM64EventPump starts a bounded periodic wakeup. The interrupt
// callback installed on vcpu must reliably interrupt an active KVM_RUN. A
// shorter interval reduces latency but increases VM exits and host CPU use.
func NewKVMARM64EventPump(vcpu *KVMVCPU, quiescer *VPQuiescer, interval time.Duration, poll func() error) (*KVMARM64EventPump, error) {
	return newKVMARM64EventPump(vcpu, quiescer, interval, poll, false)
}

func newKVMARM64EventPump(vcpu *KVMVCPU, quiescer *VPQuiescer, interval time.Duration, poll func() error, onlyRunning bool) (*KVMARM64EventPump, error) {
	if vcpu == nil || quiescer == nil || poll == nil || interval <= 0 || interval > time.Second || vcpu.closed.Load() || int(vcpu.vp) >= len(quiescer.running) {
		return nil, ErrConfig
	}
	p := &KVMARM64EventPump{vcpu: vcpu, quiescer: quiescer, poll: poll, stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(p.done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-p.stop:
				return
			case <-ticker.C:
				wake := vcpu.Kick
				if onlyRunning {
					wake = vcpu.kickIfRunning
				}
				if err := wake(); err != nil {
					p.mu.Lock()
					p.wakeErr = err
					p.mu.Unlock()
					return
				}
			}
		}
	}()
	return p, nil
}

func (p *KVMARM64EventPump) failure() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.wakeErr
}

// RunOnce enters KVM once. It returns true when the caller must handle a KVM
// exit, or false after a wakeup has been consumed and poll has completed.
// Context cancellation is observed at the next periodic wake; it cannot
// interrupt an unsafe or failed platform signal callback. Poll errors stop
// the caller's loop and must be treated as fatal to the VM.
func (p *KVMARM64EventPump) RunOnce(ctx context.Context) (bool, error) {
	if p == nil || ctx == nil || p.closed.Load() || !p.running.CompareAndSwap(false, true) {
		return false, ErrConfig
	}
	defer p.running.Store(false)
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := p.failure(); err != nil {
		return false, fmt.Errorf("periodic vCPU wake: %w", err)
	}
	err := p.vcpu.Run(ctx, p.quiescer)
	if wakeErr := p.failure(); wakeErr != nil {
		return false, fmt.Errorf("periodic vCPU wake: %w", wakeErr)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return false, ctxErr
	}
	if err == nil {
		return true, nil
	}
	if errors.Is(err, syscall.EINTR) || errors.Is(err, ErrVPKicked) {
		// LatchedVPKick may join an interrupt with an error clearing the KVM
		// immediate-exit flag; do not accidentally hide that fatal condition.
		p.vcpu.latch.mu.Lock()
		latchErr := p.vcpu.latch.failure
		p.vcpu.latch.mu.Unlock()
		if latchErr != nil {
			return false, latchErr
		}
		if err := p.poll(); err != nil {
			return false, fmt.Errorf("device poll: %w", err)
		}
		return false, nil
	}
	return false, err
}

// Close stops and joins the wakeup worker. No RunOnce may be active, and the
// owner must not start another one. A pending latched wake may remain on the
// vCPU, causing a harmless ErrVPKicked on a later independently owned run.
func (p *KVMARM64EventPump) Close() error {
	if p == nil || p.running.Load() {
		return ErrConfig
	}
	p.closeOnce.Do(func() { p.closed.Store(true); close(p.stop); <-p.done })
	return p.failure()
}
