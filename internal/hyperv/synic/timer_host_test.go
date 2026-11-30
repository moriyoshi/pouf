// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"errors"
	"testing"
	"time"
)

// The owner loop does not run guest instructions while waiting on Events.
// The real host timer must wake it and cause delivery to an idle vCPU.
func TestWallTimerHostWakesIdleOwner(t *testing.T) {
	p, _, inj, _ := timerFixture(t)
	start := time.Now()
	reference := func() (uint64, error) { return 100 + uint64(time.Since(start).Nanoseconds()/100), nil }
	p.referenceCounter = reference
	kicks := make(chan struct{}, 1)
	host, err := NewWallTimerHost(reference, func() error {
		select {
		case kicks <- struct{}{}:
		default:
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	pump, err := NewSyntheticTimerPump(p, host, 1, 1000000, 10000)
	if err != nil {
		t.Fatal(err)
	}
	now, _ := reference()
	if err := p.WriteMSR(1, 1, MSRSTimer0Config, timerDirect|timerAutoEnable|0x61<<4); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 1, MSRSTimer0Config+1, now+200000); err != nil {
		t.Fatal(err)
	}
	if err := pump.Resume(time.Now()); err != nil {
		t.Fatal(err)
	}
	select {
	case token := <-host.Events():
		if err := host.Failure(); err != nil {
			t.Fatal(err)
		}
		if current, err := pump.OnWake(token, time.Now()); err != nil || !current {
			t.Fatalf("wake: %v %v", current, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("idle owner was not woken")
	}
	if len(inj.events) != 1 {
		t.Fatalf("timer interrupt: %+v", inj.events)
	}
	select {
	case <-kicks:
	default:
		t.Fatal("owner kick missing")
	}
	if err := pump.Pause(); err != nil {
		t.Fatal(err)
	}
	if err := pump.Close(); err != nil {
		t.Fatal(err)
	}
	if err := host.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestWallTimerHostReplacementAndFailure(t *testing.T) {
	start := time.Now()
	ref := func() (uint64, error) { return uint64(time.Since(start).Nanoseconds() / 100), nil }
	boom := errors.New("kick failed")
	host, err := NewWallTimerHost(ref, func() error { return boom })
	if err != nil {
		t.Fatal(err)
	}
	now, _ := ref()
	if err := host.ArmSyntheticTimer(now+2000000, 1); err != nil {
		t.Fatal(err)
	}
	if err := host.ArmSyntheticTimer(now+10000, 2); err != nil {
		t.Fatal(err)
	}
	select {
	case token := <-host.Events():
		if token != 2 {
			t.Fatalf("old timer fired: %d", token)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timer did not fire")
	}
	if err := host.Failure(); !errors.Is(err, boom) {
		t.Fatalf("missing kick failure: %v", err)
	}
	if err := host.ArmSyntheticTimer(now+10000, 3); !errors.Is(err, boom) {
		t.Fatalf("failed timer reused: %v", err)
	}
	if err := host.Close(); !errors.Is(err, boom) {
		t.Fatalf("close lost failure: %v", err)
	}
}

func TestWallTimerHostCancelAndRearm(t *testing.T) {
	start := time.Now()
	ref := func() (uint64, error) { return uint64(time.Since(start).Nanoseconds() / 100), nil }
	host, err := NewWallTimerHost(ref, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	now, _ := ref()
	if err := host.ArmSyntheticTimer(now+1500000, 1); err != nil {
		t.Fatal(err)
	}
	if err := host.CancelSyntheticTimer(); err != nil {
		t.Fatal(err)
	}
	now, _ = ref()
	if err := host.ArmSyntheticTimer(now+100000, 2); err != nil {
		t.Fatal(err)
	}
	select {
	case token := <-host.Events():
		if token != 2 {
			t.Fatalf("cancelled callback fired: %d", token)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("rearmed timer did not fire")
	}
	select {
	case token := <-host.Events():
		t.Fatalf("unexpected old callback: %d", token)
	case <-time.After(175 * time.Millisecond):
	}
	if err := host.Close(); err != nil {
		t.Fatal(err)
	}
	if err := host.ArmSyntheticTimer(1, 3); !errors.Is(err, ErrConfig) {
		t.Fatalf("closed host accepted arm: %v", err)
	}
}
