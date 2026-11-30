// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package enavfio

import (
	"context"
	"encoding/binary"
	"errors"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"pouf/internal/nitro/ena"
)

type blockingENAMemory struct {
	started, release chan struct{}
	once             sync.Once
}

func (*blockingENAMemory) ReadGuest(uint64, []byte) error { return nil }
func (m *blockingENAMemory) WriteGuest(uint64, []byte) error {
	m.once.Do(func() { close(m.started) })
	<-m.release
	return nil
}
func enaWrite(value uint32) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], value)
	return b[:]
}

func TestENARegisterWorkerBlockedDMA(t *testing.T) {
	memory := &blockingENAMemory{started: make(chan struct{}), release: make(chan struct{})}
	region, err := NewRegisterRegion(0, memory, [6]byte{2}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := region.Handle(regionMessage(10, 0, ena.RegReadResponseLow, 4, enaWrite(0x1000)...)); err != nil {
		t.Fatal(err)
	}
	worker, err := newRegisterWorker(region, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		select {
		case <-memory.release:
		default:
			close(memory.release)
		}
		_ = worker.Close(context.Background())
	})
	if _, err := worker.Handle(regionMessage(10, 0, ena.RegReadRequest, 4, enaWrite(ena.RegCaps<<16|1)...)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-memory.started:
	case <-time.After(time.Second):
		t.Fatal("readless DMA did not start")
	}
	if _, err := worker.Handle(regionMessage(10, 0, ena.RegReadResponseLow, 4, enaWrite(0x2000)...)); err != nil {
		t.Fatal(err)
	}
	reply, err := worker.Handle(regionMessage(9, 0, ena.RegReadResponseLow, 4))
	if err != nil || binary.LittleEndian.Uint32(reply[16:]) != 0x2000 {
		t.Fatalf("configuration readback: %x %v", reply, err)
	}
	if _, err := worker.Handle(regionMessage(10, 0, ena.RegReadResponseHigh, 4, enaWrite(3)...)); !errors.Is(err, errWorkerFull) {
		t.Fatalf("queue full: %v", err)
	}
	if err := worker.TryReset(); !errors.Is(err, errWorkerBusy) {
		t.Fatalf("reset during DMA: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := worker.WaitIdle(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("idle during DMA: %v", err)
	}
	close(memory.release)
	if err := worker.WaitIdle(context.Background()); err != nil {
		t.Fatal(err)
	}
	region.mu.Lock()
	err = worker.TryReset()
	region.mu.Unlock()
	if !errors.Is(err, errWorkerBusy) {
		t.Fatalf("reset during packet work: %v", err)
	}
	if err := worker.TryReset(); err != nil {
		t.Fatal(err)
	}
	reply, err = worker.Handle(regionMessage(9, 0, ena.RegReadResponseLow, 4))
	if err != nil || binary.LittleEndian.Uint32(reply[16:]) != 0 {
		t.Fatalf("reset readback: %x %v", reply, err)
	}
}

func TestENARegisterWorkerAsyncFailure(t *testing.T) {
	region, err := NewRegisterRegion(0, testMemory{}, [6]byte{2}, nil)
	if err != nil {
		t.Fatal(err)
	}
	worker, err := newRegisterWorker(region, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close(context.Background())
	if _, err := worker.Handle(regionMessage(10, 0, ena.RegReadResponseLow, 4, enaWrite(0x1000)...)); err != nil {
		t.Fatal(err)
	}
	if _, err := worker.Handle(regionMessage(10, 0, ena.RegReadRequest, 4, enaWrite(ena.RegCaps<<16|1)...)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-worker.done:
	case <-time.After(time.Second):
		t.Fatal("worker did not stop after DMA failure")
	}
	if !errors.Is(worker.Err(), unix.EIO) {
		t.Fatalf("missing DMA failure: %v", worker.Err())
	}
	if _, err := worker.Handle(regionMessage(9, 0, ena.RegStatus, 4)); !errors.Is(err, unix.EIO) {
		t.Fatalf("read after failure: %v", err)
	}
}

func TestENARegisterWorkerCloseWaitsForDMA(t *testing.T) {
	memory := &blockingENAMemory{started: make(chan struct{}), release: make(chan struct{})}
	region, err := NewRegisterRegion(0, memory, [6]byte{2}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = region.Handle(regionMessage(10, 0, ena.RegReadResponseLow, 4, enaWrite(0x1000)...)); err != nil {
		t.Fatal(err)
	}
	worker, err := newRegisterWorker(region, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		select {
		case <-memory.release:
		default:
			close(memory.release)
		}
		_ = worker.Close(context.Background())
	})
	if _, err = worker.Handle(regionMessage(10, 0, ena.RegReadRequest, 4, enaWrite(ena.RegCaps<<16|1)...)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-memory.started:
	case <-time.After(time.Second):
		t.Fatal("DMA did not start")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := worker.Close(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("close while DMA is blocked: %v", err)
	}
	select {
	case <-worker.done:
		t.Fatal("worker exited before DMA finished")
	default:
	}
	if _, err := worker.Handle(regionMessage(9, 0, ena.RegStatus, 4)); !errors.Is(err, errWorkerClosed) {
		t.Fatalf("read after close: %v", err)
	}
	close(memory.release)
	if err := worker.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}
