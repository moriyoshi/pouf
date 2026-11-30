// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"syscall"
	"time"
)

// KVMARM64SyntheticTimerPump connects one KVM vCPU to a wall-rate partition
// timer. It wakes KVM_RUN with the vCPU's latched kick and handles timer tokens
// only on the stopped-vCPU owner thread. The owner must serialize calls with
// every vCPU, partition, memory and device operation; complete any KVM exit
// before calling RunOnce again. It must separately schedule non-partition
// devices and stop the VM on errors. This does not install Hyper-V register
// handling, advertise timers, or make an ARM64 partition expose x64 MSRs.
type KVMARM64SyntheticTimerPump struct {
	vcpu     *KVMVCPU
	quiescer *VPQuiescer
	host     *WallTimerHost
	pump     *SyntheticTimerPump
	now      func() time.Time
	running  atomic.Bool
	closed   bool
	active   bool
	failure  error
}

// NewKVMARM64SyntheticTimerPump creates a paused pump. reference must be the
// same partition clock and advance at host wall-clock rate while the VM runs,
// including while the vCPU is halted. now supplies monotonic VM time to device
// ticks. Neither callback may reenter this pump. maxPoll and retry are in
// 100 ns ticks. Pause the pump before freezing that clock or resetting the VM.
func NewKVMARM64SyntheticTimerPump(vcpu *KVMVCPU, quiescer *VPQuiescer, partition *Partition, generation, maxPoll, retry uint64, reference func() (uint64, error), now func() time.Time) (*KVMARM64SyntheticTimerPump, error) {
	if vcpu == nil || quiescer == nil || partition == nil || reference == nil || now == nil || vcpu.closed.Load() || int(vcpu.vp) >= len(quiescer.running) {
		return nil, ErrConfig
	}
	host, err := NewWallTimerHost(reference, vcpu.Kick)
	if err != nil {
		return nil, err
	}
	pump, err := NewSyntheticTimerPump(partition, host, generation, maxPoll, retry)
	if err != nil {
		_ = host.Close()
		return nil, err
	}
	return &KVMARM64SyntheticTimerPump{vcpu: vcpu, quiescer: quiescer, host: host, pump: pump, now: now}, nil
}

func (p *KVMARM64SyntheticTimerPump) check() error {
	if p == nil || p.closed || p.running.Load() {
		return ErrConfig
	}
	if p.failure != nil {
		return p.failure
	}
	if err := p.host.Failure(); err != nil {
		p.failure = fmt.Errorf("timer host: %w", err)
		return p.failure
	}
	return nil
}

// Resume starts the pump. Refresh must be called on the owner thread after a
// timer register write or any interrupt-readiness/VP-availability change.
func (p *KVMARM64SyntheticTimerPump) Resume() error {
	if err := p.check(); err != nil {
		return err
	}
	if p.active {
		return ErrConfig
	}
	if err := p.pump.Resume(p.now()); err != nil {
		p.failure = err
		return err
	}
	p.active = true
	return nil
}
func (p *KVMARM64SyntheticTimerPump) Refresh() error {
	if err := p.check(); err != nil {
		return err
	}
	if !p.active {
		return ErrConfig
	}
	if err := p.pump.Refresh(p.now()); err != nil {
		p.failure = err
		return err
	}
	return nil
}

// Pause invalidates pending callbacks. The owner must stop vCPUs first.
func (p *KVMARM64SyntheticTimerPump) Pause() error {
	if err := p.check(); err != nil {
		return err
	}
	if err := p.pump.Pause(); err != nil {
		p.failure = err
		return err
	}
	p.active = false
	return nil
}

// SetGeneration is called while paused after successful partition reset.
func (p *KVMARM64SyntheticTimerPump) SetGeneration(generation uint64) error {
	if err := p.check(); err != nil {
		return err
	}
	return p.pump.SetGeneration(generation)
}

func (p *KVMARM64SyntheticTimerPump) pollWake() (bool, error) {
	if err := p.host.Failure(); err != nil {
		return false, fmt.Errorf("timer host: %w", err)
	}
	select {
	case token := <-p.host.Events():
		current, err := p.pump.OnWake(token, p.now())
		return current, err
	default:
		return false, nil
	}
}

// RunOnce enters KVM at most once. It reports true for a KVM exit the owner
// must handle, and false for a timer wake or a harmless stale kick. Context
// cancellation is observed after the next successful scheduled kick, bounded
// by maxPoll when the kick mechanism works. A failed host interrupt may leave
// KVM_RUN blocked; the VM owner must have an external recovery strategy.
// A queued kick after an already-handled callback may cause one harmless
// subsequent return without entering the guest.
func (p *KVMARM64SyntheticTimerPump) RunOnce(ctx context.Context) (bool, error) {
	if p == nil || ctx == nil || p.closed || !p.active || !p.running.CompareAndSwap(false, true) {
		return false, ErrConfig
	}
	defer p.running.Store(false)
	if p.failure != nil {
		return false, p.failure
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if current, err := p.pollWake(); err != nil {
		p.failure = err
		return false, err
	} else if current {
		return false, nil
	}
	err := p.vcpu.Run(ctx, p.quiescer)
	if wakeErr := p.host.Failure(); wakeErr != nil {
		p.failure = fmt.Errorf("timer host: %w", wakeErr)
		return false, p.failure
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return false, ctxErr
	}
	if err == nil {
		return true, nil
	}
	if !errors.Is(err, syscall.EINTR) && !errors.Is(err, ErrVPKicked) {
		p.failure = err
		return false, err
	}
	p.vcpu.latch.mu.Lock()
	latchErr := p.vcpu.latch.failure
	p.vcpu.latch.mu.Unlock()
	if latchErr != nil {
		p.failure = latchErr
		return false, latchErr
	}
	_, err = p.pollWake()
	if err != nil {
		p.failure = err
		return false, err
	}
	return false, nil
}

// Close joins host timer activity after the run loop and vCPU have stopped.
// If cancellation fails, keep the VM stopped and retry before closing the vCPU.
func (p *KVMARM64SyntheticTimerPump) Close() error {
	if p == nil || p.running.Load() {
		return ErrConfig
	}
	if p.closed {
		return p.failure
	}
	err := p.pump.Close()
	if !p.pump.Closed() {
		return errors.Join(p.failure, err)
	}
	p.closed = true
	p.failure = errors.Join(p.failure, err, p.host.Close())
	return p.failure
}
