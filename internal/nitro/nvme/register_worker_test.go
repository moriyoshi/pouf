// SPDX-License-Identifier: MIT OR Apache-2.0

package nvme

import (
	"context"
	"encoding/binary"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"
)

type blockingGuestMemory struct {
	ram     ram
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (m *blockingGuestMemory) ReadGuest(address uint64, data []byte) error {
	return m.ram.ReadGuest(address, data)
}
func (m *blockingGuestMemory) WriteGuest(address uint64, data []byte) error {
	if address == 0x3000 {
		m.once.Do(func() { close(m.started) })
		<-m.release
	}
	return m.ram.WriteGuest(address, data)
}

func workerFixture(t *testing.T, capacity int) (*RegisterWorker, *blockingGuestMemory, chan uint32, <-chan struct{}) {
	t.Helper()
	memory := &blockingGuestMemory{ram: make(ram, 0x8000), started: make(chan struct{}), release: make(chan struct{})}
	notified := make(chan struct{}, 2)
	r, err := NewRegisters(memory, testIdentity(), func() error { notified <- struct{}{}; return nil })
	if err != nil {
		t.Fatal(err)
	}
	configureRegisters(t, r, 1<<16|1, 0x1000, 0x2000)
	copy(memory.ram[0x1000:], adminIdentify(5, 1, 0, 0x3000))
	applied := make(chan uint32, 8)
	worker, err := NewRegisterWorker(r, capacity, func(offset uint32, _ int, _ uint64) { applied <- offset })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		select {
		case <-memory.release:
		default:
			close(memory.release)
		}
		if err := worker.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	return worker, memory, applied, notified
}

func TestRegisterWorkerOrdersWritesDuringBlockedDMA(t *testing.T) {
	worker, memory, applied, notified := workerFixture(t, 2)
	if err := worker.Write(RegAdminSQTail, 4, 1); err != nil {
		t.Fatal(err)
	}
	select {
	case <-memory.started:
	case <-time.After(time.Second):
		t.Fatal("identify did not start DMA")
	}
	resetCalled := false
	if err := worker.TryReset(func() { resetCalled = true }); !errors.Is(err, ErrRegisterWorkerBusy) || resetCalled {
		t.Fatalf("reset during DMA: %v callback=%v", err, resetCalled)
	}
	// A register read remains available while the worker is waiting for DMA.
	if status, err := worker.Read(RegCSTS, 4); err != nil || status != 1 {
		t.Fatalf("status while DMA pending: %#x %v", status, err)
	}
	if err := worker.Write(RegINTMS, 4, 1); err != nil {
		t.Fatal(err)
	}
	if err := worker.Write(RegCC, 4, 0); err != nil {
		t.Fatal(err)
	}
	if value, err := worker.Read(RegCC, 4); err != nil || value != 0 {
		t.Fatalf("CC read after queued disable: %#x %v", value, err)
	}
	if err := worker.Write(RegINTMC, 4, 1); !errors.Is(err, ErrRegisterWorkerFull) {
		t.Fatalf("queue limit: %v", err)
	}
	if stats := worker.Stats(); stats.QueueCapacity != 2 || stats.PeakPending != 3 || stats.QueueFull != 1 {
		t.Fatalf("queue statistics: %+v", stats)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := worker.WaitIdle(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("idle returned during DMA: %v", err)
	}
	close(memory.release)
	if err := worker.WaitIdle(context.Background()); err != nil {
		t.Fatal(err)
	}
	var got []uint32
	for i := 0; i < 3; i++ {
		got = append(got, <-applied)
	}
	if want := []uint32{RegAdminSQTail, RegINTMS, RegCC}; !reflect.DeepEqual(got, want) {
		t.Fatalf("out-of-order writes: %#v", got)
	}
	select {
	case <-notified:
	default:
		t.Fatal("identify completion interrupt missing")
	}
	if binary.LittleEndian.Uint16(memory.ram[0x200c:]) != 5 || binary.LittleEndian.Uint16(memory.ram[0x200e:]) != 1 {
		t.Fatalf("identify completion missing: %x", memory.ram[0x2000:0x2010])
	}
	if status, err := worker.Read(RegCSTS, 4); err != nil || status != 0 {
		t.Fatalf("disabled controller status: %#x %v", status, err)
	}
	if err := worker.TryReset(func() { resetCalled = true }); err != nil || !resetCalled {
		t.Fatalf("idle reset: %v callback=%v", err, resetCalled)
	}
	if value, err := worker.Read(RegCC, 4); err != nil || value != 0 {
		t.Fatalf("reset CC snapshot: %#x %v", value, err)
	}
	if value, err := worker.Read(RegAQA, 4); err != nil || value != 0 {
		t.Fatalf("reset snapshot: %#x %v", value, err)
	}
}

func TestRegisterWorkerCCReadbackDuringPendingDMA(t *testing.T) {
	worker, memory, _, _ := workerFixture(t, 4)
	if err := worker.Write(RegAdminSQTail, 4, 1); err != nil {
		t.Fatal(err)
	}
	select {
	case <-memory.started:
	case <-time.After(time.Second):
		t.Fatal("identify did not start DMA")
	}
	for _, cc := range []uint64{0, enabledCC &^ 1, enabledCC} {
		if err := worker.Write(RegCC, 4, cc); err != nil {
			t.Fatal(err)
		}
		if got, err := worker.Read(RegCC, 4); err != nil || got != cc {
			t.Fatalf("CC readback after write %#x: %#x %v", cc, got, err)
		}
	}
	close(memory.release)
	if err := worker.WaitIdle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, err := worker.Read(RegCC, 4); err != nil || got != enabledCC {
		t.Fatalf("CC after applying queued writes: %#x %v", got, err)
	}
	if status, err := worker.Read(RegCSTS, 4); err != nil || status != 1 {
		t.Fatalf("controller status after enable: %#x %v", status, err)
	}
}

func TestRegisterWorkerReportsAsynchronousFailure(t *testing.T) {
	worker, _, _, _ := workerFixture(t, 2)
	if err := worker.Write(RegAdminSQTail, 4, 5); err != nil {
		t.Fatal(err)
	}
	select {
	case <-worker.Done():
	case <-time.After(time.Second):
		t.Fatal("worker did not fail")
	}
	if !errors.Is(worker.Err(), ErrRegister) {
		t.Fatalf("wrong worker error: %v", worker.Err())
	}
	if err := worker.Write(RegCC, 4, 0); !errors.Is(err, ErrRegister) {
		t.Fatalf("write after failure: %v", err)
	}
	if _, err := worker.Read(RegCSTS, 4); !errors.Is(err, ErrRegister) {
		t.Fatalf("read after failure: %v", err)
	}
}

func TestRegisterWorkerCloseWaitsForDMA(t *testing.T) {
	worker, memory, applied, _ := workerFixture(t, 1)
	if err := worker.Write(RegAdminSQTail, 4, 1); err != nil {
		t.Fatal(err)
	}
	<-memory.started
	if err := worker.Write(RegCC, 4, 0); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := worker.Close(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("close returned before DMA stopped: %v", err)
	}
	if err := worker.Write(RegCC, 4, 0); !errors.Is(err, ErrRegisterWorkerClosed) {
		t.Fatalf("accepted write after close: %v", err)
	}
	close(memory.release)
	if err := worker.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := <-applied; got != RegAdminSQTail {
		t.Fatalf("unexpected completed write: %#x", got)
	}
	select {
	case got := <-applied:
		t.Fatalf("queued write executed after close: %#x", got)
	default:
	}
}
