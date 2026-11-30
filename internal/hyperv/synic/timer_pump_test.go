// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"errors"
	"testing"
	"time"
)

type testTimerHost struct {
	deadline, token   uint64
	armed             bool
	armErr, cancelErr error
	cancels           int
}

func (h *testTimerHost) ArmSyntheticTimer(deadline, token uint64) error {
	if h.armErr != nil {
		return h.armErr
	}
	h.deadline, h.token, h.armed = deadline, token, true
	return nil
}
func (h *testTimerHost) CancelSyntheticTimer() error {
	h.cancels++
	h.armed = false
	return h.cancelErr
}

func TestSyntheticTimerPumpIdleBackpressurePauseReset(t *testing.T) {
	p, _, inj, ticks := timerFixture(t)
	h := &testTimerHost{}
	s, err := NewSyntheticTimerPump(p, h, 1, 20, 3)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(0, 1)
	if err := s.Resume(now); err != nil || !h.armed || h.deadline != 120 {
		t.Fatalf("resume: %+v %v", h, err)
	}
	old := h.token
	if err := p.WriteMSR(1, 1, MSRSTimer0Config, timerDirect|timerAutoEnable|0x61<<4); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 1, MSRSTimer0Config+1, 105); err != nil {
		t.Fatal(err)
	}
	if err := s.Refresh(now); err != nil || h.deadline != 105 {
		t.Fatalf("reprogram: %+v %v", h, err)
	}
	if current, err := s.OnWake(old, now); err != nil || current {
		t.Fatalf("stale callback: %v %v", current, err)
	}
	*ticks = 105
	inj.blocked = true
	if current, err := s.OnWake(h.token, now.Add(time.Nanosecond)); err != nil || !current || h.deadline != 108 || len(inj.events) != 0 {
		t.Fatalf("blocked: %+v %v", h, err)
	}
	inj.blocked = false
	if err := s.Refresh(now.Add(2 * time.Nanosecond)); err != nil || len(inj.events) != 1 || h.deadline != 125 {
		t.Fatalf("readiness change: %+v %v", h, err)
	}
	old = h.token
	if err := s.Pause(); err != nil || h.armed {
		t.Fatalf("pause: %+v %v", h, err)
	}
	if current, err := s.OnWake(old, now); err != nil || current {
		t.Fatalf("paused callback: %v %v", current, err)
	}
	generation, err := p.Reset()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetGeneration(generation); err != nil {
		t.Fatal(err)
	}
	if err := s.Resume(now.Add(3 * time.Nanosecond)); err != nil || h.deadline != 125 {
		t.Fatalf("reset resume: %+v %v", h, err)
	}
	if current, err := s.OnWake(old, now); err != nil || current {
		t.Fatalf("pre-reset callback: %v %v", current, err)
	}
	if err := s.Close(); err != nil || h.armed {
		t.Fatalf("close: %+v %v", h, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSyntheticTimerPumpArmFailureStops(t *testing.T) {
	p, _, _, _ := timerFixture(t)
	boom := errors.New("host arm failed")
	h := &testTimerHost{armErr: boom}
	s, err := NewSyntheticTimerPump(p, h, 1, 20, 3)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Resume(time.Unix(0, 1)); !errors.Is(err, boom) || h.cancels != 1 {
		t.Fatalf("arm failure: %v %+v", err, h)
	}
	if err := s.Refresh(time.Unix(0, 2)); !errors.Is(err, boom) {
		t.Fatalf("failed pump reused: %v", err)
	}
	if err := s.Close(); !errors.Is(err, boom) {
		t.Fatalf("close lost failure: %v", err)
	}
}

func TestSyntheticTimerPumpCancelFailureIsRetryable(t *testing.T) {
	p, _, _, _ := timerFixture(t)
	boom := errors.New("host cancel failed")
	h := &testTimerHost{}
	s, err := NewSyntheticTimerPump(p, h, 1, 20, 3)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Resume(time.Unix(0, 1)); err != nil {
		t.Fatal(err)
	}
	h.cancelErr = boom
	if err := s.Pause(); !errors.Is(err, boom) {
		t.Fatalf("pause failure: %v", err)
	}
	if err := s.Close(); !errors.Is(err, boom) || h.cancels != 2 {
		t.Fatalf("first close: %v, calls=%d", err, h.cancels)
	}
	h.cancelErr = nil
	if err := s.Close(); !errors.Is(err, boom) || h.cancels != 3 || h.armed {
		t.Fatalf("retry close: %v, calls=%d", err, h.cancels)
	}
	if err := s.Close(); !errors.Is(err, boom) || h.cancels != 3 {
		t.Fatalf("idempotent close: %v", err)
	}
}

func TestSyntheticTimerPumpRejectsStaleGenerationAndTokenOverflow(t *testing.T) {
	p, _, _, _ := timerFixture(t)
	h := &testTimerHost{}
	s, err := NewSyntheticTimerPump(p, h, 2, 20, 3)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Resume(time.Unix(0, 1)); err == nil || h.cancels != 1 {
		t.Fatalf("stale generation: %v, cancels=%d", err, h.cancels)
	}
	if err := s.Close(); err == nil {
		t.Fatal("stale generation failure lost")
	}
	s, err = NewSyntheticTimerPump(p, h, 1, 20, 3)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Resume(time.Unix(0, 2)); err != nil {
		t.Fatal(err)
	}
	s.token = ^uint64(0)
	if err := s.Refresh(time.Unix(0, 3)); err == nil || h.armed {
		t.Fatalf("token exhaustion: %v, armed=%v", err, h.armed)
	}
	if err := s.Close(); err == nil {
		t.Fatal("token exhaustion failure lost")
	}
}
