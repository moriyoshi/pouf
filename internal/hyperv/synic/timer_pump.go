// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"errors"
	"fmt"
	"time"
)

// SyntheticTimerHost schedules one callback at an absolute partition-clock
// deadline in 100 ns ticks. Arm atomically replaces an earlier arm; Cancel
// removes it. A callback already queued may still arrive with its old token.
// The host must use the same pausable clock as Partition.ReferenceCounter,
// fire while vCPUs are halted, and never call the pump from Arm or Cancel.
// The owner must serialize all pump calls with the partition's frontend calls.
type SyntheticTimerHost interface {
	ArmSyntheticTimer(deadline, token uint64) error
	CancelSyntheticTimer() error
}

// SyntheticTimerPump coordinates partition ticks with a VM-owned timer. The
// owner calls Refresh after timer writes and after interrupt or VP availability
// changes. It must separately schedule any device requiring an earlier wake.
// VM time passed to methods must stop on pause and be monotonic across reset.
// Errors are fatal: the owner must stop the VM. This component neither owns a
// goroutine nor implements the host timer, interrupt delivery, or CPUID.
type SyntheticTimerPump struct {
	partition                  *Partition
	host                       SyntheticTimerHost
	generation, maxPoll, retry uint64
	token                      uint64
	paused, armed, closed      bool
	failure                    error
}

// NewSyntheticTimerPump creates a paused pump. Resume starts it after the VM
// clock and all callbacks are ready. maxPoll and retry use 100 ns units.
func NewSyntheticTimerPump(p *Partition, host SyntheticTimerHost, generation, maxPoll, retry uint64) (*SyntheticTimerPump, error) {
	if p == nil || host == nil || generation == 0 || maxPoll == 0 || retry == 0 || retry > maxPoll {
		return nil, ErrConfig
	}
	return &SyntheticTimerPump{partition: p, host: host, generation: generation, maxPoll: maxPoll, retry: retry, paused: true}, nil
}

func (s *SyntheticTimerPump) check() error {
	if s == nil || s.closed {
		return ErrConfig
	}
	if s.failure != nil {
		return s.failure
	}
	return nil
}

// invalidate makes every previous callback stale before changing host state.
func (s *SyntheticTimerPump) invalidate() error {
	if s.token == ^uint64(0) {
		return errors.New("synthetic timer callback token exhausted")
	}
	s.token++
	return nil
}

func (s *SyntheticTimerPump) fail(err error) error {
	cancelErr := s.host.CancelSyntheticTimer()
	// A failed cancellation may leave a host callback pending. Keep the
	// handle live so Close can retry after the owner has stopped the VM.
	s.armed = cancelErr != nil
	s.failure = errors.Join(err, cancelErr)
	return s.failure
}

// Refresh immediately ticks and replaces the pending host wake. Use it after
// state changes that could enable delivery or move a deadline earlier.
func (s *SyntheticTimerPump) Refresh(now time.Time) error {
	if err := s.check(); err != nil {
		return err
	}
	if s.paused {
		return ErrConfig
	}
	if err := s.invalidate(); err != nil {
		return s.fail(err)
	}
	if err := s.partition.Tick(s.generation, now); err != nil {
		return s.fail(fmt.Errorf("synthetic timer tick: %w", err))
	}
	deadline, _, err := s.partition.NextSyntheticTimerWake(s.generation, s.maxPoll, s.retry)
	if err != nil {
		return s.fail(fmt.Errorf("synthetic timer wake: %w", err))
	}
	if err := s.host.ArmSyntheticTimer(deadline, s.token); err != nil {
		return s.fail(fmt.Errorf("arm synthetic timer: %w", err))
	}
	s.armed = true
	return nil
}

// OnWake handles a host callback and reports whether it was current. A stale
// callback after replacement, pause or reset is harmless and does not tick.
func (s *SyntheticTimerPump) OnWake(token uint64, now time.Time) (bool, error) {
	if err := s.check(); err != nil {
		return false, err
	}
	if s.paused || !s.armed || token != s.token {
		return false, nil
	}
	s.armed = false
	return true, s.Refresh(now)
}

// Pause cancels the host timer before the owner suspends the VM clock. The
// owner must stop vCPUs and serialize callbacks before resetting the partition.
func (s *SyntheticTimerPump) Pause() error {
	if err := s.check(); err != nil {
		return err
	}
	if s.paused {
		return nil
	}
	if err := s.invalidate(); err != nil {
		return s.fail(err)
	}
	s.paused = true
	if err := s.host.CancelSyntheticTimer(); err != nil {
		s.failure = fmt.Errorf("cancel synthetic timer: %w", err)
		return s.failure
	}
	s.armed = false
	return nil
}

// SetGeneration updates the generation after a successful partition reset.
// It is valid only while paused; Resume validates the generation on its tick.
func (s *SyntheticTimerPump) SetGeneration(generation uint64) error {
	if err := s.check(); err != nil {
		return err
	}
	if !s.paused || generation == 0 {
		return ErrConfig
	}
	s.generation = generation
	return nil
}

// Resume restarts ticking and arms the first wake on the resumed VM clock.
func (s *SyntheticTimerPump) Resume(now time.Time) error {
	if err := s.check(); err != nil {
		return err
	}
	if !s.paused {
		return ErrConfig
	}
	s.paused = false
	return s.Refresh(now)
}

// Close invalidates callbacks and cancels the host timer. If cancellation
// fails, the owner must keep the VM stopped and retry Close before destroying
// the host. Earlier fatal errors remain reported after cleanup succeeds.
func (s *SyntheticTimerPump) Close() error {
	if s == nil {
		return ErrConfig
	}
	if s.closed {
		return s.failure
	}
	if s.armed {
		if err := s.host.CancelSyntheticTimer(); err != nil {
			s.failure = errors.Join(s.failure, err)
			return s.failure
		}
		s.armed = false
	}
	s.closed = true
	if err := s.invalidate(); err != nil {
		s.failure = errors.Join(s.failure, err)
	}
	return s.failure
}

// Closed reports whether host timer cleanup completed, even if Close retains a
// prior fatal error. The owner must serialize this query with pump methods.
func (s *SyntheticTimerPump) Closed() bool { return s != nil && s.closed }
