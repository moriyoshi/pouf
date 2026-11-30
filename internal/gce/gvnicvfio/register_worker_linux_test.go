// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package gvnicvfio

import (
	"context"
	"encoding/binary"
	"errors"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"pouf/internal/gce/gvnic"
)

type blockedAdminMemory struct {
	ram
	started, release chan struct{}
	once             sync.Once
}

func (m *blockedAdminMemory) WriteGuest(address uint64, data []byte) error {
	if address == 0x3000 {
		m.once.Do(func() { close(m.started) })
		<-m.release
	}
	return m.ram.WriteGuest(address, data)
}

func TestRegisterWorkerBlockedDMAAndReset(t *testing.T) {
	mem := &blockedAdminMemory{ram: make(ram, 0x5000), started: make(chan struct{}), release: make(chan struct{})}
	region, err := NewRegisterRegion(mem, [6]byte{2, 0, 0, 0, 0, 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := region.Handle(request(10, 0, gvnic.RegAdminPFN, 4, 0, 0, 0, 1)); err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint32(mem.ram[0x1000:], 1)
	binary.BigEndian.PutUint64(mem.ram[0x1008:], 0x3000)
	binary.BigEndian.PutUint32(mem.ram[0x1010:], 1)
	binary.BigEndian.PutUint32(mem.ram[0x1014:], 40)
	w, err := newRegisterWorker(region, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		select {
		case <-mem.release:
		default:
			close(mem.release)
		}
		if err := w.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	if _, err := w.Handle(request(10, 0, gvnic.RegAdminDoorbell, 4, 0, 0, 0, 1)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-mem.started:
	case <-time.After(time.Second):
		t.Fatal("admin DMA did not start")
	}
	if _, err := w.Handle(request(10, 0, gvnic.RegDriverVersion, 1, 7)); err != nil {
		t.Fatal(err)
	}
	if got, err := w.Handle(request(9, 0, gvnic.RegDriverVersion, 1)); err != nil || got[16] != 7 {
		t.Fatalf("version readback: %v %v", got, err)
	}
	if _, err := w.Handle(request(10, 0, gvnic.RegDriverVersion, 1, 8)); !errors.Is(err, errWorkerFull) {
		t.Fatalf("queue limit: %v", err)
	}
	if got, err := w.Handle(request(9, 0, gvnic.RegDriverVersion, 1)); err != nil || got[16] != 7 {
		t.Fatalf("full queue changed readback: %v %v", got, err)
	}
	if err := w.TryReset(); !errors.Is(err, errWorkerBusy) {
		t.Fatalf("reset during DMA: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := w.WaitIdle(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("idle during DMA: %v", err)
	}
	close(mem.release)
	if err := w.WaitIdle(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, err := w.Handle(request(9, 0, gvnic.RegAdminEventCounter, 4))
	if err != nil || binary.BigEndian.Uint32(got[16:]) != 1 {
		t.Fatalf("event counter: %v %v", got, err)
	}
	region.mu.Lock()
	err = w.TryReset()
	region.mu.Unlock()
	if !errors.Is(err, errWorkerBusy) {
		t.Fatalf("reset while packet processing owns lock: %v", err)
	}
	if err := w.TryReset(); err != nil {
		t.Fatal(err)
	}
	got, err = w.Handle(request(9, 0, gvnic.RegDriverVersion, 1))
	if err != nil || got[16] != 0 {
		t.Fatalf("reset readback: %v %v", got, err)
	}
}

func TestRegisterWorkerAsyncFailure(t *testing.T) {
	region, err := NewRegisterRegion(make(ram, 0x1000), [6]byte{2})
	if err != nil {
		t.Fatal(err)
	}
	w, err := newRegisterWorker(region, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close(context.Background())
	if _, err := w.Handle(request(10, 0, gvnic.RegAdminPFN, 4, 0, 0, 0, 2)); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Handle(request(10, 0, gvnic.RegAdminDoorbell, 4, 0, 0, 0, 1)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-w.done:
	case <-time.After(time.Second):
		t.Fatal("failed DMA did not stop worker")
	}
	if !errors.Is(w.Err(), unix.EFAULT) {
		t.Fatalf("missing asynchronous DMA failure: %v", w.Err())
	}
	if _, err := w.Handle(request(9, 0, gvnic.RegDeviceStatus, 4)); !errors.Is(err, unix.EFAULT) {
		t.Fatalf("read after fault: %v", err)
	}
}

func TestRegisterWorkerCloseDoesNotReleaseBlockedDMA(t *testing.T) {
	mem := &blockedAdminMemory{ram: make(ram, 0x5000), started: make(chan struct{}), release: make(chan struct{})}
	region, err := NewRegisterRegion(mem, [6]byte{2, 0, 0, 0, 0, 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := region.Handle(request(10, 0, gvnic.RegAdminPFN, 4, 0, 0, 0, 1)); err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint32(mem.ram[0x1000:], 1)
	binary.BigEndian.PutUint64(mem.ram[0x1008:], 0x3000)
	binary.BigEndian.PutUint32(mem.ram[0x1010:], 1)
	binary.BigEndian.PutUint32(mem.ram[0x1014:], 40)
	w, err := newRegisterWorker(region, 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		select {
		case <-mem.release:
		default:
			close(mem.release)
		}
		_ = w.Close(context.Background())
	})
	if _, err := w.Handle(request(10, 0, gvnic.RegAdminDoorbell, 4, 0, 0, 0, 1)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-mem.started:
	case <-time.After(time.Second):
		t.Fatal("admin DMA did not start")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := w.Close(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("close during DMA: %v", err)
	}
	if _, err := w.Handle(request(9, 0, gvnic.RegDeviceStatus, 4)); !errors.Is(err, errWorkerClosed) {
		t.Fatalf("read after close: %v", err)
	}
	select {
	case <-w.done:
		t.Fatal("worker exited before DMA finished")
	default:
	}
	close(mem.release)
	if err := w.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}
