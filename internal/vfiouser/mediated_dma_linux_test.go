// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package vfiouser

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func mediatedFixture(t *testing.T, stop func(), translate func(uint64, int) (uint64, error)) (*MediatedDMAGuard, *DMASpace, net.Conn) {
	t.Helper()
	peer, _ := peerPair(t)
	space, err := NewDMASpace(context.Background(), peer, 4096)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = space.Close(context.Background()) })
	fd, err := unix.MemfdCreate("pouf-mediated-guard-test", unix.MFD_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	if err := unix.Ftruncate(fd, 4096); err != nil {
		t.Fatal(err)
	}
	msg := dmaMapMessage(0x1000, 4096, dmaReadable|dmaWritable)
	msg.FDs = []int{fd}
	if err := space.Map(msg); err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	t.Cleanup(func() { _ = server.Close() })
	writer, err := NewQTestMemoryWriter(client)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = writer.Close() })
	guard, err := NewMediatedDMAGuard(space, writer, translate, stop)
	if err != nil {
		t.Fatal(err)
	}
	return guard, space, server
}

func TestMediatedDMAUnmapStopsGuestBeforeReleasingLease(t *testing.T) {
	stopping, exited := make(chan struct{}), make(chan struct{})
	var stops atomic.Int32
	guard, space, server := mediatedFixture(t, func() { stops.Add(1); close(stopping); <-exited }, func(a uint64, _ int) (uint64, error) { return a, nil })
	request := make(chan struct{})
	go func() {
		_, _ = bufio.NewReader(server).ReadString('\n')
		close(request)
		_, _ = io.Copy(io.Discard, server)
	}()
	writeDone := make(chan error, 1)
	go func() { writeDone <- guard.WriteGuest(0x1000, []byte{1, 2, 3}) }()
	<-request
	unmapDone := make(chan error, 1)
	go func() { _, err := guard.Unmap(context.Background(), dmaUnmapMessage(0x1000, 4096)); unmapDone <- err }()
	select {
	case <-stopping:
	case <-time.After(time.Second):
		t.Fatal("guest stop not requested")
	}
	// QEMU may still execute a request after its qtest socket closes. Neither
	// operation may finish or unmap the shared RAM before the guest is reaped.
	select {
	case err := <-writeDone:
		t.Fatalf("write returned before exit: %v", err)
	default:
	}
	select {
	case err := <-unmapDone:
		t.Fatalf("unmap returned before exit: %v", err)
	default:
	}
	space.mu.Lock()
	mapped := len(space.maps) == 1 && space.maps[0].users == 1
	space.mu.Unlock()
	if !mapped {
		t.Fatal("mapping lease was released before guest exit")
	}
	close(exited)
	select {
	case err := <-writeDone:
		if !errors.Is(err, ErrMediatedDMAStopped) {
			t.Fatalf("write: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("write did not finish")
	}
	select {
	case err := <-unmapDone:
		if !errors.Is(err, ErrMediatedDMAStopped) {
			t.Fatalf("unmap: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("unmap did not finish")
	}
	if stops.Load() != 1 {
		t.Fatalf("guest stopped %d times", stops.Load())
	}
	if space.IsShared(0x1000) {
		t.Fatal("mapping survived completed unmap")
	}
	if err := guard.WriteGuest(0x1000, []byte{1}); !errors.Is(err, ErrMediatedDMAStopped) {
		t.Fatalf("failed guard reused: %v", err)
	}
}

func TestMediatedDMAIdleUnmapAndTranslationError(t *testing.T) {
	var stops atomic.Int32
	badTranslation := errors.New("untranslated IOVA")
	guard, _, _ := mediatedFixture(t, func() { stops.Add(1) }, func(uint64, int) (uint64, error) { return 0, badTranslation })
	if err := guard.WriteGuest(0x1000, []byte{1}); !errors.Is(err, badTranslation) {
		t.Fatalf("translation: %v", err)
	}
	if stops.Load() != 0 {
		t.Fatal("translation error stopped guest")
	}
	if _, err := guard.Unmap(context.Background(), dmaUnmapMessage(0x1000, 4096)); err != nil {
		t.Fatalf("idle unmap: %v", err)
	}
	if stops.Load() != 0 {
		t.Fatal("idle unmap stopped guest")
	}
	if err := guard.WriteGuest(0x1000, []byte{1}); !errors.Is(err, unix.EFAULT) {
		t.Fatalf("unmapped write: %v", err)
	}
}

func TestMediatedDMAFailureKeepsLeaseUntilGuestExit(t *testing.T) {
	stopping, exited := make(chan struct{}), make(chan struct{})
	guard, space, server := mediatedFixture(t, func() { close(stopping); <-exited }, func(a uint64, _ int) (uint64, error) { return a, nil })
	go func() {
		_, _ = bufio.NewReader(server).ReadString('\n')
		_, _ = io.WriteString(server, "FAIL rejected\n")
	}()
	done := make(chan error, 1)
	go func() { done <- guard.WriteGuest(0x1000, []byte{1}) }()
	select {
	case <-stopping:
	case <-time.After(time.Second):
		t.Fatal("guest stop not requested after ambiguous write")
	}
	select {
	case err := <-done:
		t.Fatalf("write returned before guest exit: %v", err)
	default:
	}
	space.mu.Lock()
	leased := len(space.maps) == 1 && space.maps[0].users == 1
	space.mu.Unlock()
	if !leased {
		t.Fatal("lease released before guest exit")
	}
	close(exited)
	select {
	case err := <-done:
		if !errors.Is(err, ErrMediatedDMAStopped) {
			t.Fatalf("write: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("write did not finish after guest exit")
	}
}

func TestSharedMediatedWriterFailureFencesBothDevices(t *testing.T) {
	var spaces [2]*DMASpace
	for i := range spaces {
		peer, _ := peerPair(t)
		space, err := NewDMASpace(context.Background(), peer, 4096)
		if err != nil {
			t.Fatal(err)
		}
		spaces[i] = space
		t.Cleanup(func() { _ = space.Close(context.Background()) })
		fd, err := unix.MemfdCreate("shared-guard-test", unix.MFD_CLOEXEC)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = unix.Close(fd) })
		if err = unix.Ftruncate(fd, 4096); err != nil {
			t.Fatal(err)
		}
		msg := dmaMapMessage(0x1000, 4096, dmaReadable|dmaWritable)
		msg.FDs = []int{fd}
		if err = space.Map(msg); err != nil {
			t.Fatal(err)
		}
	}
	client, server := net.Pipe()
	defer server.Close()
	writer, err := NewQTestMemoryWriter(client)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	stopping, exited := make(chan struct{}), make(chan struct{})
	var once sync.Once
	var release sync.Once
	t.Cleanup(func() { release.Do(func() { close(exited) }) })
	stop := func() { once.Do(func() { close(stopping) }); <-exited }
	translate := func(a uint64, _ int) (uint64, error) { return a, nil }
	first, _ := NewMediatedDMAGuard(spaces[0], writer, translate, stop)
	second, _ := NewMediatedDMAGuard(spaces[1], writer, translate, stop)
	request, fail := make(chan struct{}), make(chan struct{})
	go func() {
		_, _ = bufio.NewReader(server).ReadString('\n')
		close(request)
		<-fail
		_, _ = io.WriteString(server, "FAIL rejected\n")
	}()
	results := make(chan error, 2)
	go func() { results <- first.WriteGuest(0x1000, []byte("disk")) }()
	select {
	case <-request:
	case <-time.After(time.Second):
		t.Fatal("first request missing")
	}
	go func() { results <- second.WriteGuest(0x1000, []byte("network")) }()
	deadline := time.Now().Add(time.Second)
	for {
		spaces[1].mu.Lock()
		leased := spaces[1].maps[0].users == 1
		spaces[1].mu.Unlock()
		if leased {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("second DMA did not acquire its lease")
		}
		time.Sleep(time.Millisecond)
	}
	close(fail)
	select {
	case <-stopping:
	case <-time.After(time.Second):
		t.Fatal("shared writer failure did not stop guest")
	}
	select {
	case err := <-results:
		t.Fatalf("DMA released before guest exit: %v", err)
	default:
	}
	for _, space := range spaces {
		space.mu.Lock()
		leased := space.maps[0].users == 1
		space.mu.Unlock()
		if !leased {
			t.Fatal("device released mapping before guest exit")
		}
	}
	release.Do(func() { close(exited) })
	for i := 0; i < 2; i++ {
		select {
		case err := <-results:
			if !errors.Is(err, ErrMediatedDMAStopped) {
				t.Fatalf("DMA failure: %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("DMA did not finish after guest exit")
		}
	}
}

func TestMediatedDMAFailedOperationsWaitForGuestExit(t *testing.T) {
	stopping, exited := make(chan struct{}), make(chan struct{})
	var release sync.Once
	t.Cleanup(func() { release.Do(func() { close(exited) }) })
	guard, space, server := mediatedFixture(t, func() { close(stopping); <-exited }, func(a uint64, _ int) (uint64, error) { return a, nil })
	go func() {
		_, _ = bufio.NewReader(server).ReadString('\n')
		_, _ = io.WriteString(server, "FAIL rejected\n")
	}()
	first := make(chan error, 1)
	go func() { first <- guard.WriteGuest(0x1000, []byte{1}) }()
	select {
	case <-stopping:
	case <-time.After(time.Second):
		t.Fatal("guest stop was not requested")
	}
	writeDone, unmapDone := make(chan error, 1), make(chan error, 1)
	go func() { writeDone <- guard.WriteGuest(0x1000, []byte{2}) }()
	go func() { _, err := guard.Unmap(context.Background(), dmaUnmapMessage(0x1000, 4096)); unmapDone <- err }()
	for _, done := range []<-chan error{first, writeDone, unmapDone} {
		select {
		case err := <-done:
			t.Fatalf("operation returned before guest exit: %v", err)
		case <-time.After(40 * time.Millisecond):
		}
	}
	space.mu.Lock()
	leased := len(space.maps) == 1 && space.maps[0].users == 1
	space.mu.Unlock()
	if !leased {
		t.Fatal("in-flight mapping was released before guest exit")
	}
	release.Do(func() { close(exited) })
	for _, done := range []<-chan error{first, writeDone, unmapDone} {
		select {
		case err := <-done:
			if !errors.Is(err, ErrMediatedDMAStopped) {
				t.Fatalf("unexpected result: %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("operation did not finish after guest exit")
		}
	}
	if !space.IsShared(0x1000) {
		t.Fatal("failed unmap released the mapping")
	}
}

func TestMediatedDMAInvalidUnmapDoesNotStopActiveWrite(t *testing.T) {
	var stops atomic.Int32
	guard, space, server := mediatedFixture(t, func() { stops.Add(1) }, func(a uint64, _ int) (uint64, error) { return a, nil })
	request, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	go func() {
		_, _ = bufio.NewReader(server).ReadString('\n')
		close(request)
		<-release
		_, _ = io.WriteString(server, "OK\n")
	}()
	writeDone := make(chan error, 1)
	go func() { writeDone <- guard.WriteGuest(0x1000, []byte{1}) }()
	select {
	case <-request:
	case <-time.After(time.Second):
		t.Fatal("qtest request not sent")
	}
	malformed := []Message{
		{Data: make([]byte, 23)},
		dmaUnmapMessage(0x1000, 0),
		dmaUnmapMessage(^uint64(0)-1, 4),
		func() Message { m := dmaUnmapMessage(0x1000, 4096); m.Data[4] = 1; return m }(),
		func() Message { m := dmaUnmapMessage(0x1000, 4096); m.FDs = []int{1}; return m }(),
	}
	for _, m := range malformed {
		if _, err := guard.Unmap(context.Background(), m); !errors.Is(err, unix.EINVAL) {
			t.Fatalf("invalid unmap: %v", err)
		}
	}
	if _, err := guard.Unmap(context.Background(), dmaUnmapMessage(0x3000, 4096)); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("unmapped range: %v", err)
	}
	if stops.Load() != 0 {
		t.Fatal("invalid unmap stopped the guest")
	}
	select {
	case err := <-writeDone:
		t.Fatalf("write ended before acknowledgment: %v", err)
	default:
	}
	if !space.IsShared(0x1000) {
		t.Fatal("invalid unmap removed mapping")
	}
	releaseOnce.Do(func() { close(release) })
	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("write did not complete")
	}
	if stops.Load() != 0 {
		t.Fatal("guest stopped after valid write")
	}
}

func TestMediatedDMAUnmapFencesDrainingMapping(t *testing.T) {
	stopping, exited := make(chan struct{}), make(chan struct{})
	var release sync.Once
	t.Cleanup(func() { release.Do(func() { close(exited) }) })
	guard, space, server := mediatedFixture(t, func() { close(stopping); <-exited }, func(a uint64, _ int) (uint64, error) { return a, nil })
	request := make(chan struct{})
	go func() {
		_, _ = bufio.NewReader(server).ReadString('\n')
		close(request)
		_, _ = io.Copy(io.Discard, server)
	}()
	writeDone := make(chan error, 1)
	go func() { writeDone <- guard.WriteGuest(0x1000, []byte{1}) }()
	select {
	case <-request:
	case <-time.After(time.Second):
		t.Fatal("qtest request not sent")
	}
	closeDone := make(chan error, 1)
	go func() { closeDone <- space.Close(context.Background()) }()
	deadline := time.Now().Add(time.Second)
	for {
		space.mu.Lock()
		closed := space.closed
		space.mu.Unlock()
		if closed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("DMA space did not enter draining state")
		}
		time.Sleep(time.Millisecond)
	}
	unmapDone := make(chan error, 1)
	go func() { _, err := guard.Unmap(context.Background(), dmaUnmapMessage(0x1000, 4096)); unmapDone <- err }()
	select {
	case <-stopping:
	case <-time.After(time.Second):
		t.Fatal("draining mapping bypassed guest stop")
	}
	select {
	case err := <-closeDone:
		t.Fatalf("DMA space closed before guest exit: %v", err)
	default:
	}
	release.Do(func() { close(exited) })
	select {
	case err := <-writeDone:
		if !errors.Is(err, ErrMediatedDMAStopped) {
			t.Fatalf("write: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("write did not finish")
	}
	select {
	case err := <-unmapDone:
		if !errors.Is(err, ErrMediatedDMAStopped) {
			t.Fatalf("unmap: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("unmap did not finish")
	}
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("DMA space did not close")
	}
}

func TestRejectedDMAUnmapErrnoNeverMasksFailStop(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code uint32
		ok   bool
	}{
		{errors.Join(ErrDMAUnmapRejected, unix.EINVAL), uint32(unix.EINVAL), true},
		{errors.Join(ErrDMAUnmapRejected, unix.ENOENT), uint32(unix.ENOENT), true},
		{errors.Join(ErrMediatedDMAStopped, ErrDMAUnmapRejected, unix.EINVAL), 0, false},
		{unix.EINVAL, 0, false}, {unix.ENOENT, 0, false},
	} {
		if code, ok := RejectedDMAUnmapErrno(tc.err); code != tc.code || ok != tc.ok {
			t.Errorf("%v: got %d %v", tc.err, code, ok)
		}
	}
}

// A write that has not started while an unrelated unmap is draining must wait
// for that unmap and then complete, rather than fail with EBUSY.
func TestMediatedDMAUnstartedWriteWaitsForIdleUnmap(t *testing.T) {
	var stops atomic.Int32
	guard, space, server := mediatedFixture(t, func() { stops.Add(1) }, func(a uint64, _ int) (uint64, error) { return a, nil })
	fd, err := unix.MemfdCreate("pouf-mediated-guard-second", unix.MFD_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	if err := unix.Ftruncate(fd, 4096); err != nil {
		t.Fatal(err)
	}
	second := dmaMapMessage(0x3000, 4096, dmaReadable|dmaWritable)
	second.FDs = []int{fd}
	if err := space.Map(second); err != nil {
		t.Fatal(err)
	}
	requests := make(chan string, 4)
	go func() {
		r := bufio.NewReader(server)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			requests <- line
			if _, err := io.WriteString(server, "OK\n"); err != nil {
				return
			}
		}
	}()
	// A read lease (not a guarded write) keeps the unmap of 0x3000 draining
	// while no guarded write is active, so it does not stop the guest.
	lease, err := space.acquire(0x3000, 4, false)
	if err != nil {
		t.Fatal(err)
	}
	var leaseOnce sync.Once
	releaseLease := func() { leaseOnce.Do(func() { space.release(lease) }) }
	t.Cleanup(releaseLease)
	unmapDone := make(chan error, 1)
	go func() { _, err := guard.Unmap(context.Background(), dmaUnmapMessage(0x3000, 4096)); unmapDone <- err }()
	deadline := time.Now().Add(time.Second)
	for {
		guard.mu.Lock()
		paused := guard.paused
		guard.mu.Unlock()
		if paused {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("unmap did not pause the guard")
		}
		time.Sleep(time.Millisecond)
	}
	writeDone := make(chan error, 1)
	go func() { writeDone <- guard.WriteGuest(0x1000, []byte{1, 2, 3, 4}) }()
	select {
	case err := <-writeDone:
		t.Fatalf("unstarted write did not wait for the unmap: %v", err)
	case line := <-requests:
		t.Fatalf("write reached qtest during unmap: %q", line)
	case <-time.After(50 * time.Millisecond):
	}
	releaseLease()
	select {
	case err := <-unmapDone:
		if err != nil {
			t.Fatalf("idle unmap: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("unmap did not finish")
	}
	select {
	case err := <-writeDone:
		if err != nil {
			t.Fatalf("write after unmap: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("waiting write did not resume")
	}
	select {
	case <-requests:
	default:
		t.Fatal("write was not sent to qtest")
	}
	if stops.Load() != 0 {
		t.Fatal("unrelated idle unmap stopped the guest")
	}
	if space.IsShared(0x3000) || !space.IsShared(0x1000) {
		t.Fatal("wrong mapping removed")
	}
	// A write to the removed mapping now fails before any qtest request.
	if err := guard.WriteGuest(0x3000, []byte{1}); !errors.Is(err, unix.EFAULT) || stops.Load() != 0 {
		t.Fatalf("write to removed mapping: %v stops=%d", err, stops.Load())
	}
}
