// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package qemu

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestENAMediatedEndpointCloseBeforeGuestStart(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var stops atomic.Int32
	endpoint, err := startENAMediated(ctx, t.TempDir(), oneGuestNICAddr, func() { stops.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { endpoint.Close(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("mediated ENA cleanup blocked")
	}
	if stops.Load() != 0 {
		t.Fatalf("stopped guest before a connection: %d", stops.Load())
	}
}
