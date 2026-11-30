// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"errors"
	"sync"
	"testing"
)

func TestLatchedVPKickBeforeEntry(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	k, err := NewLatchedVPKick(func(bool) error { mu.Lock(); calls++; mu.Unlock(); return nil }, func() error { t.Error("signaled inactive vCPU"); return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Kick(); err != nil {
		t.Fatal(err)
	}
	entered := false
	if err := k.Run(func() error { entered = true; return nil }); !errors.Is(err, ErrVPKicked) || entered {
		t.Fatalf("early kick: %v entered=%v", err, entered)
	}
	if err := k.Run(func() error { entered = true; return nil }); err != nil || !entered {
		t.Fatalf("subsequent entry: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 0 {
		t.Fatalf("immediate-exit calls for inactive vCPU: %d", calls)
	}
}

func TestLatchedVPKickDuringEntry(t *testing.T) {
	var mu sync.Mutex
	var states []bool
	signals := make(chan struct{}, 1)
	k, err := NewLatchedVPKick(func(v bool) error { mu.Lock(); states = append(states, v); mu.Unlock(); return nil }, func() error { signals <- struct{}{}; return nil })
	if err != nil {
		t.Fatal(err)
	}
	entered, allow := make(chan struct{}), make(chan struct{})
	result := make(chan error, 1)
	interrupted := errors.New("interrupted run")
	go func() { result <- k.Run(func() error { close(entered); <-allow; <-signals; return interrupted }) }()
	<-entered
	if err := k.Kick(); err != nil {
		t.Fatal(err)
	}
	if err := k.Kick(); err != nil {
		t.Fatal(err)
	}
	close(allow)
	if err := <-result; !errors.Is(err, interrupted) {
		t.Fatalf("run result: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(states) != 2 || !states[0] || states[1] {
		t.Fatalf("immediate-exit transitions: %v", states)
	}
}

func TestLatchedVPKickCallbackErrors(t *testing.T) {
	fail := errors.New("flag failed")
	k, err := NewLatchedVPKick(func(v bool) error {
		if v {
			return fail
		}
		return nil
	}, func() error { t.Error("signal after failed flag"); return nil })
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- k.Run(func() error { close(entered); <-release; return nil }) }()
	<-entered
	if err := k.Kick(); !errors.Is(err, fail) {
		t.Fatalf("kick error: %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := k.Kick(); !errors.Is(err, fail) {
		t.Fatalf("faulted kick: %v", err)
	}
	if err := k.Run(func() error { return nil }); !errors.Is(err, fail) {
		t.Fatalf("faulted entry: %v", err)
	}
}

func TestLatchedVPKickClearFailureIsSticky(t *testing.T) {
	fail := errors.New("clear failed")
	signal := make(chan struct{}, 1)
	k, err := NewLatchedVPKick(func(on bool) error {
		if !on {
			return fail
		}
		return nil
	}, func() error { signal <- struct{}{}; return nil })
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- k.Run(func() error { close(entered); <-signal; return nil }) }()
	<-entered
	if err := k.Kick(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, fail) {
		t.Fatalf("clear error: %v", err)
	}
	if err := k.Kick(); !errors.Is(err, fail) {
		t.Fatalf("faulted kick: %v", err)
	}
	if err := k.Run(func() error { return nil }); !errors.Is(err, fail) {
		t.Fatalf("faulted entry: %v", err)
	}
}

func TestLatchedVPKickIfRunning(t *testing.T) {
	var states []bool
	signals := make(chan struct{}, 1)
	k, err := NewLatchedVPKick(func(on bool) error { states = append(states, on); return nil }, func() error { signals <- struct{}{}; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := k.KickIfRunning(); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- k.Run(func() error { close(entered); <-release; <-signals; return nil }) }()
	<-entered
	if err := k.KickIfRunning(); err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(states) != 2 || !states[0] || states[1] {
		t.Fatalf("wakeup transitions: %v", states)
	}
	if err := k.KickIfRunning(); err != nil {
		t.Fatal(err)
	}
	if err := k.Run(func() error { return nil }); err != nil {
		t.Fatalf("idle wake retained: %v", err)
	}
}
