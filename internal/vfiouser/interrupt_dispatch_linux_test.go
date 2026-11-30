// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package vfiouser

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestInterruptDispatcherSerializesUntilAcknowledged(t *testing.T) {
	entered := make(chan InterruptRequest, 2)
	release := make(chan struct{})
	d, err := NewInterruptDispatcher(2, func(ctx context.Context, r InterruptRequest) error {
		entered <- r
		if r.ID == 1 {
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	first, second := InterruptRequest{ID: 1, VP: 0, Vector: 0x51}, InterruptRequest{ID: 2, VP: 1, Vector: 0xf3}
	if err := d.Submit(first); err != nil {
		t.Fatal(err)
	}
	if got := <-entered; got != first {
		t.Fatalf("first request: %+v", got)
	}
	if err := d.Submit(second); err != nil {
		t.Fatal(err)
	}
	if err := d.Submit(first); !errors.Is(err, ErrInterruptToken) {
		t.Fatalf("reused interrupt ID accepted: %v", err)
	}
	if err := d.Submit(InterruptRequest{ID: 3, Vector: 0x52}); !errors.Is(err, ErrInterruptQueueFull) {
		t.Fatalf("full queue: %v", err)
	}
	if err := d.Acknowledge(second.ID); !errors.Is(err, ErrInterruptToken) {
		t.Fatalf("queued request acknowledged: %v", err)
	}
	// The guest may acknowledge while delivery is returning. Do not route
	// another interrupt until both the callback and acknowledgement complete.
	if err := d.Acknowledge(first.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.Acknowledge(first.ID); !errors.Is(err, ErrInterruptToken) {
		t.Fatalf("duplicate acknowledgement: %v", err)
	}
	select {
	case got := <-entered:
		t.Fatalf("route changed while callback active: %+v", got)
	default:
	}
	close(release)
	select {
	case got := <-entered:
		if got != second {
			t.Fatalf("second request: %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("second interrupt not delivered")
	}
	if err := d.Acknowledge(second.ID); err != nil {
		t.Fatal(err)
	}
}

func TestInterruptDispatcherFailureAndClose(t *testing.T) {
	want := errors.New("route failed")
	d, err := NewInterruptDispatcher(1, func(context.Context, InterruptRequest) error { return want })
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Submit(InterruptRequest{ID: 1, Vector: 0x51}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-d.Done():
	case <-time.After(time.Second):
		t.Fatal("failed worker remained active")
	}
	if !errors.Is(d.Err(), want) || !errors.Is(d.Submit(InterruptRequest{ID: 2, Vector: 0x52}), want) || !errors.Is(d.Acknowledge(1), want) {
		t.Fatal("delivery failure not preserved")
	}
	d.Close()

	started := make(chan struct{})
	d, err = NewInterruptDispatcher(1, func(ctx context.Context, _ InterruptRequest) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Submit(InterruptRequest{ID: 1, Vector: 0x51}); err != nil {
		t.Fatal(err)
	}
	<-started
	d.Close()
	if err := d.Submit(InterruptRequest{ID: 2, Vector: 0x52}); !errors.Is(err, ErrClosed) {
		t.Fatalf("submit after close: %v", err)
	}
}
