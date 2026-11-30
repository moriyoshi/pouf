// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package vfiouser

import (
	"context"
	"encoding/binary"
	"errors"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestInterruptEndpointProtocolReset(t *testing.T) {
	server, client := peerPair(t)
	e, err := NewInterruptEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- e.Serve(ctx, server) }()
	if _, err := client.Call(ctx, 1, versionBody(0, 0, `{"capabilities":{"max_dma_maps":4096}}`)); err != nil {
		t.Fatal(err)
	}
	info := make([]byte, 16)
	binary.LittleEndian.PutUint32(info, 16)
	reply, err := client.Call(ctx, 4, info)
	if err != nil || len(reply.Data) != 16 || binary.LittleEndian.Uint32(reply.Data[12:]) != 5 {
		t.Fatalf("device info: %x %v", reply.Data, err)
	}
	if _, err := client.Call(ctx, 9, []byte{1}); !errors.Is(err, unix.EINVAL) {
		t.Fatalf("short region request: %v", err)
	}
	fd := newEvent(t)
	if err := e.configure(irqRequest(0x24, 1, 0, 1, fd)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Call(ctx, 13, nil); err != nil {
		t.Fatalf("protocol reset: %v", err)
	}
	if err := e.Signal(); !errors.Is(err, unix.ENXIO) {
		t.Fatalf("reset did not drop route: %v", err)
	}
	client.Close()
	if err := <-done; err != nil {
		t.Fatalf("endpoint close: %v", err)
	}
	if err := e.Signal(); !errors.Is(err, ErrClosed) {
		t.Fatalf("signal after peer close: %v", err)
	}
}

func TestInterruptEndpointDoesNotReplayAcrossRoutes(t *testing.T) {
	e, err := NewInterruptEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if err := e.Signal(); !errors.Is(err, unix.ENXIO) {
		t.Fatalf("unassigned signal: %v", err)
	}
	first, next := newEvent(t), newEvent(t)
	if err := e.configure(irqRequest(0x24, 1, 0, 1, first)); err != nil {
		t.Fatal(err)
	}
	var b [8]byte
	if _, err := unix.Read(first, b[:]); !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("unassigned signal was replayed: %v", err)
	}
	if err := e.Signal(); err != nil {
		t.Fatal(err)
	}
	readEvent(t, first, 1)
	if err := e.reset(); err != nil {
		t.Fatal(err)
	}
	if err := e.Signal(); !errors.Is(err, unix.ENXIO) {
		t.Fatalf("reset retained a route: %v", err)
	}
	if err := e.configure(irqRequest(0x24, 1, 0, 1, next)); err != nil {
		t.Fatal(err)
	}
	if _, err := unix.Read(next, b[:]); !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("signal was replayed after reset: %v", err)
	}
	if err := e.Signal(); err != nil {
		t.Fatal(err)
	}
	readEvent(t, next, 1)
	e.Close()
	if err := e.Signal(); !errors.Is(err, ErrClosed) {
		t.Fatalf("signal after close: %v", err)
	}
}

func TestInterruptEndpointConcurrentCloseAndSignal(t *testing.T) {
	e, err := NewInterruptEndpoint()
	if err != nil {
		t.Fatal(err)
	}
	if err := e.configure(irqRequest(0x24, 1, 0, 1, newEvent(t))); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				if err := e.Signal(); err != nil && !errors.Is(err, ErrClosed) {
					t.Errorf("signal: %v", err)
					return
				}
			}
		}()
	}
	e.Close()
	wg.Wait()
}

func TestMSIXInterruptEndpointIndependentRoutes(t *testing.T) {
	for _, count := range []uint32{0, 513} {
		if _, err := NewMSIXInterruptEndpoint(count); !errors.Is(err, unix.EINVAL) {
			t.Fatalf("vector count %d: %v", count, err)
		}
	}
	e, err := NewMSIXInterruptEndpoint(512)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	first, second := newEvent(t), newEvent(t)
	if err := e.configure(irqRequest(0x24, 2, 0x51, 1, first)); err != nil {
		t.Fatal(err)
	}
	if err := e.configure(irqRequest(0x24, 2, 0x1f3, 1, second)); err != nil {
		t.Fatal(err)
	}
	if err := e.SignalVector(0x1f3); err != nil {
		t.Fatal(err)
	}
	readEvent(t, second, 1)
	if err := e.SignalVector(0x51); err != nil {
		t.Fatal(err)
	}
	readEvent(t, first, 1)
	if err := e.SignalVector(512); !errors.Is(err, unix.EINVAL) {
		t.Fatalf("out-of-range vector: %v", err)
	}
	if err := e.reset(); err != nil {
		t.Fatal(err)
	}
	if err := e.SignalVector(0x51); !errors.Is(err, unix.ENXIO) {
		t.Fatalf("reset kept first route: %v", err)
	}
	if err := e.SignalVector(0x1f3); !errors.Is(err, unix.ENXIO) {
		t.Fatalf("reset kept second route: %v", err)
	}
}

func TestMSIXInterruptEndpointCapabilityReadOnlyFields(t *testing.T) {
	server, client := peerPair(t)
	e, err := NewMSIXInterruptEndpoint(512)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- e.Serve(ctx, server) }()
	if _, err := client.Call(ctx, 1, versionBody(0, 0, `{"capabilities":{"max_dma_maps":4096}}`)); err != nil {
		t.Fatal(err)
	}
	request := make([]byte, 16)
	binary.LittleEndian.PutUint64(request, 0x50)
	binary.LittleEndian.PutUint32(request[8:], 7)
	binary.LittleEndian.PutUint32(request[12:], 12)
	write := append(append([]byte(nil), request...), make([]byte, 12)...)
	for i := 16; i < len(write); i++ {
		write[i] = 0xff
	}
	if _, err := client.Call(ctx, 10, write); err != nil {
		t.Fatal(err)
	}
	reply, err := client.Call(ctx, 9, request)
	if err != nil || len(reply.Data) != 28 {
		t.Fatalf("read capability: %x %v", reply.Data, err)
	}
	capability := reply.Data[16:]
	if capability[0] != 0x11 || binary.LittleEndian.Uint16(capability[2:]) != 0xc1ff || binary.LittleEndian.Uint32(capability[4:]) != 0 || binary.LittleEndian.Uint32(capability[8:]) != 0x2000 {
		t.Fatalf("guest changed MSI-X read-only capability fields: %x", capability)
	}
	client.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
