// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestVPQuiescerStopsAllAndBlocksEntries(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	kicks := []chan struct{}{make(chan struct{}, 1), make(chan struct{}, 1)}
	q, err := NewVPQuiescer([]func() error{func() error { kicks[0] <- struct{}{}; return nil }, func() error { kicks[1] <- struct{}{}; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan int, 2)
	finish := []chan struct{}{make(chan struct{}), make(chan struct{})}
	runs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func(i int) {
			runs <- q.Run(ctx, uint32(i), func() error { ready <- i; <-kicks[i]; <-finish[i]; return nil })
		}(i)
	}
	<-ready
	<-ready
	entered := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- q.Exclusive(ctx, func() error { close(entered); <-release; return nil }) }()
	close(finish[0])
	<-runs
	select {
	case <-entered:
		t.Fatal("exclusive ran with second vCPU active")
	default:
	}
	close(finish[1])
	<-runs
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	restarted := make(chan struct{})
	runDone := make(chan error, 1)
	go func() { runDone <- q.Run(ctx, 0, func() error { close(restarted); return nil }) }()
	select {
	case <-restarted:
		t.Fatal("vCPU entered during exclusive callback")
	default:
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := <-runDone; err != nil {
		t.Fatal(err)
	}
	select {
	case <-restarted:
	default:
		t.Fatal("vCPU was not resumed")
	}
}

func TestVPQuiescerPoisonStopsWaitingAndFutureEntries(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	q, err := NewVPQuiescer([]func() error{func() error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	exclusive := make(chan error, 1)
	want := errors.New("mapping rollback failed")
	go func() {
		exclusive <- q.Exclusive(ctx, func() error {
			close(entered)
			<-release
			q.poison(want)
			return want
		})
	}()
	<-entered
	run := make(chan error, 1)
	go func() { run <- q.Run(ctx, 0, func() error { t.Error("poisoned vCPU ran"); return nil }) }()
	close(release)
	if err := <-exclusive; !errors.Is(err, want) {
		t.Fatalf("exclusive result: %v", err)
	}
	if err := <-run; !errors.Is(err, ErrQuiescerPoisoned) || !errors.Is(err, want) {
		t.Fatalf("waiting vCPU result: %v", err)
	}
	if err := q.Exclusive(ctx, func() error { t.Error("poisoned exclusive ran"); return nil }); !errors.Is(err, ErrQuiescerPoisoned) {
		t.Fatalf("future exclusive result: %v", err)
	}
}

func TestVPQuiescerCancellationAndKickFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	kickErr := errors.New("kick failed")
	q, err := NewVPQuiescer([]func() error{func() error { return kickErr }})
	if err != nil {
		t.Fatal(err)
	}
	started, stop, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() { done <- q.Run(ctx, 0, func() error { close(started); <-stop; return nil }) }()
	<-started
	invoked := false
	if err := q.Exclusive(ctx, func() error { invoked = true; return nil }); !errors.Is(err, kickErr) || invoked {
		t.Fatalf("kick failure: %v invoked=%v", err, invoked)
	}
	close(stop)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	canceled, stopCancel := context.WithCancel(ctx)
	stopCancel()
	if err := q.Exclusive(canceled, func() error { invoked = true; return nil }); !errors.Is(err, context.Canceled) || invoked {
		t.Fatalf("canceled exclusive: %v", err)
	}
	if err := q.Run(canceled, 0, func() error { return nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled entry: %v", err)
	}
	if err := q.Exclusive(ctx, func() error { return nil }); err != nil {
		t.Fatalf("coordinator did not recover: %v", err)
	}
}

func TestVPQuiescerSerializesExclusiveOperations(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	q, err := NewVPQuiescer([]func() error{func() error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	active, max := 0, 0
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := q.Exclusive(ctx, func() error {
				mu.Lock()
				active++
				if active > max {
					max = active
				}
				mu.Unlock()
				time.Sleep(time.Millisecond)
				mu.Lock()
				active--
				mu.Unlock()
				return nil
			})
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if max != 1 {
		t.Fatalf("concurrent exclusive callbacks: %d", max)
	}
}

func TestVPQuiescerCanceledWhileWaiting(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	kicked := make(chan struct{}, 1)
	q, err := NewVPQuiescer([]func() error{func() error { kicked <- struct{}{}; return nil }, func() error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	started, stop, runDone := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() { runDone <- q.Run(ctx, 0, func() error { close(started); <-stop; return nil }) }()
	<-started
	waitCtx, abort := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		done <- q.Exclusive(waitCtx, func() error { return errors.New("unexpected exclusive callback") })
	}()
	<-kicked
	abort()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("waiting cancellation: %v", err)
	}
	if err := q.Run(ctx, 1, func() error { return nil }); err != nil {
		t.Fatalf("entry remained blocked after cancellation: %v", err)
	}
	close(stop)
	if err := <-runDone; err != nil {
		t.Fatal(err)
	}
}
