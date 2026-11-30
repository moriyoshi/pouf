// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package vfiouser

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func dmaMapMessage(address, size uint64, flags uint32) Message {
	b := make([]byte, 32)
	binary.LittleEndian.PutUint32(b, 32)
	binary.LittleEndian.PutUint32(b[4:], flags)
	binary.LittleEndian.PutUint64(b[16:], address)
	binary.LittleEndian.PutUint64(b[24:], size)
	return Message{Data: b}
}
func dmaUnmapMessage(address, size uint64) Message {
	b := make([]byte, 24)
	binary.LittleEndian.PutUint32(b, 24)
	binary.LittleEndian.PutUint64(b[8:], address)
	binary.LittleEndian.PutUint64(b[16:], size)
	return Message{Data: b}
}

func TestDMAMappingPermissionsAndUnmapWait(t *testing.T) {
	device, client := peerPair(t)
	space, err := NewDMASpace(context.Background(), device, 4096)
	if err != nil {
		t.Fatal(err)
	}
	defer space.Close(context.Background())
	if err := space.Map(dmaMapMessage(0x1000, 0x1000, dmaReadable|dmaWritable)); err != nil {
		t.Fatal(err)
	}
	if err := space.Map(dmaMapMessage(0x1800, 0x1000, dmaReadable)); !errors.Is(err, unix.EEXIST) {
		t.Fatalf("overlap: %v", err)
	}
	if err := space.Map(dmaMapMessage(0x3000, 0x1000, dmaReadable)); err != nil {
		t.Fatal(err)
	}
	if err := space.WriteGuest(0x3000, []byte{1}); !errors.Is(err, unix.EFAULT) {
		t.Fatalf("read-only map: %v", err)
	}
	if err := space.ReadGuest(0x1fff, make([]byte, 2)); !errors.Is(err, unix.EFAULT) {
		t.Fatalf("cross-map read: %v", err)
	}
	if err := space.ReadGuest(^uint64(0), make([]byte, 2)); !errors.Is(err, unix.EINVAL) {
		t.Fatalf("overflow: %v", err)
	}
	data := make([]byte, 4)
	result := make(chan error, 1)
	go func() { result <- space.ReadGuest(0x1100, data) }()
	request, err := client.Receive(context.Background())
	if err != nil || request.Command != dmaReadCommand {
		t.Fatalf("DMA request: %+v %v", request, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	unmap := dmaUnmapMessage(0x1000, 0x1000)
	if _, err := space.Unmap(ctx, unmap); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("in-flight unmap: %v", err)
	}
	if err := space.ReadGuest(0x1100, make([]byte, 1)); !errors.Is(err, unix.EFAULT) {
		t.Fatalf("draining map allowed access: %v", err)
	}
	reply := append(append([]byte(nil), request.Data...), []byte("test")...)
	if err := client.Reply(request, reply, nil, 0); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil || !bytes.Equal(data, []byte("test")) {
		t.Fatalf("DMA read: %q %v", data, err)
	}
	out, err := space.Unmap(context.Background(), unmap)
	if err != nil || !bytes.Equal(out, unmap.Data) {
		t.Fatalf("unmap retry: %x %v", out, err)
	}
	if err := space.ReadGuest(0x1100, make([]byte, 1)); !errors.Is(err, unix.EFAULT) {
		t.Fatalf("unmapped read: %v", err)
	}
}

func TestDMAWriteAndShortRead(t *testing.T) {
	device, client := peerPair(t)
	space, err := NewDMASpace(context.Background(), device, 4096)
	if err != nil {
		t.Fatal(err)
	}
	defer space.Close(context.Background())
	if err := space.Map(dmaMapMessage(0x1000, 0x1000, dmaReadable|dmaWritable)); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { result <- space.WriteGuest(0x1000, []byte("abc")) }()
	req, err := client.Receive(context.Background())
	if err != nil || req.Command != dmaWriteCommand || !bytes.Equal(req.Data[16:], []byte("abc")) {
		t.Fatalf("write: %+v %v", req, err)
	}
	if err := client.Reply(req, req.Data[:16], nil, 0); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	data := []byte("keep")
	go func() { result <- space.ReadGuest(0x1000, data) }()
	req, err = client.Receive(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Reply(req, append(req.Data, 'x'), nil, 0); err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.Is(err, io.ErrUnexpectedEOF) || string(data) != "keep" {
		t.Fatalf("short read: %q %v", data, err)
	}
}

func TestDMACancelClosesPeerBeforeReleasingLease(t *testing.T) {
	device, client := peerPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	space, err := NewDMASpace(ctx, device, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if err := space.Map(dmaMapMessage(0x1000, 4096, dmaWritable)); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { result <- space.WriteGuest(0x1000, []byte("abc")) }()
	if _, err := client.Receive(context.Background()); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := space.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx2, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if _, err := client.Receive(ctx2); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("connection remained open: %v", err)
	}
}

func TestDMACloseWaitsForActiveTransfer(t *testing.T) {
	device, client := peerPair(t)
	space, err := NewDMASpace(context.Background(), device, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if err := space.Map(dmaMapMessage(0x1000, 4096, dmaWritable)); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { result <- space.WriteGuest(0x1000, []byte("abc")) }()
	req, err := client.Receive(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := space.Close(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("close before completion: %v", err)
	}
	if err := space.WriteGuest(0x1000, []byte("x")); !errors.Is(err, ErrClosed) {
		t.Fatalf("write after close: %v", err)
	}
	if err := client.Reply(req, req.Data[:16], nil, 0); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if err := space.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestDMARejectsUnsupportedMappings(t *testing.T) {
	device, _ := peerPair(t)
	space, err := NewDMASpace(context.Background(), device, 4096)
	if err != nil {
		t.Fatal(err)
	}
	defer space.Close(context.Background())
	for _, message := range []Message{
		dmaMapMessage(0x1000, 0, dmaReadable),
		dmaMapMessage(^uint64(0)-7, 16, dmaWritable),
		dmaMapMessage(0x1000, 4096, 4|dmaReadable),
		{Data: make([]byte, 31)},
	} {
		if err := space.Map(message); !errors.Is(err, unix.EINVAL) {
			t.Fatalf("invalid map accepted: %+v %v", message, err)
		}
	}
	var fds [2]int
	if err := unix.Pipe(fds[:]); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	withFD := dmaMapMessage(0x1000, 4096, dmaReadable)
	withFD.FDs = []int{fds[0]}
	if err := space.Map(withFD); !errors.Is(err, unix.EINVAL) {
		t.Fatalf("descriptor-backed map accepted: %v", err)
	}
	if _, err := unix.FcntlInt(uintptr(fds[0]), unix.F_GETFD, 0); err != nil {
		t.Fatalf("Map closed caller-owned descriptor: %v", err)
	}
	if _, err := space.Unmap(context.Background(), dmaUnmapMessage(0x1000, 4096)); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("missing unmap: %v", err)
	}
}

func TestDMASharedMemoryMappingAndUnmap(t *testing.T) {
	device, _ := peerPair(t)
	space, err := NewDMASpace(context.Background(), device, 4096)
	if err != nil {
		t.Fatal(err)
	}
	defer space.Close(context.Background())
	fd, err := unix.MemfdCreate("pouf-dma-test", unix.MFD_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Ftruncate(fd, 8192); err != nil {
		t.Fatal(err)
	}
	message := dmaMapMessage(0x1000, 4096, dmaReadable|dmaWritable|4)
	binary.LittleEndian.PutUint64(message.Data[8:], 4096)
	message.FDs = []int{fd}
	if err := space.Map(message); err != nil {
		t.Fatal(err)
	}
	if err := space.WriteGuest(0x1010, []byte("shared")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 6)
	if n, err := unix.Pread(fd, buf, 4096+16); err != nil || n != len(buf) || string(buf) != "shared" {
		t.Fatalf("mapped write: %q %d %v", buf, n, err)
	}
	if _, err := unix.Pwrite(fd, []byte("client"), 4096+16); err != nil {
		t.Fatal(err)
	}
	if err := space.ReadGuest(0x1010, buf); err != nil || string(buf) != "client" {
		t.Fatalf("mapped read: %q %v", buf, err)
	}
	if _, err := unix.Pwrite(fd, []byte{1, 2, 3, 4}, 4096+32); err != nil {
		t.Fatal(err)
	}
	if err := space.WriteGuest(0x1022, []byte{9, 8}); err != nil {
		t.Fatal(err)
	}
	word := make([]byte, 4)
	if _, err := unix.Pread(fd, word, 4096+32); err != nil || !bytes.Equal(word, []byte{1, 2, 9, 8}) {
		t.Fatalf("atomic halfword write: %v %v", word, err)
	}
	if _, err := space.Unmap(context.Background(), dmaUnmapMessage(0x1000, 4096)); err != nil {
		t.Fatal(err)
	}
	if err := space.ReadGuest(0x1010, buf); !errors.Is(err, unix.EFAULT) {
		t.Fatalf("unmapped memory: %v", err)
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil {
		t.Fatalf("caller descriptor closed: %v", err)
	}
	bad := dmaMapMessage(0x3000, 4096, dmaReadable)
	binary.LittleEndian.PutUint64(bad.Data[8:], 8192)
	bad.FDs = []int{fd}
	if err := space.Map(bad); !errors.Is(err, unix.EINVAL) {
		t.Fatalf("out-of-file map: %v", err)
	}
}

func TestDMASharedUnmapWaitsForActiveAccess(t *testing.T) {
	device, _ := peerPair(t)
	space, err := NewDMASpace(context.Background(), device, 4096)
	if err != nil {
		t.Fatal(err)
	}
	defer space.Close(context.Background())
	fd, err := unix.MemfdCreate("pouf-dma-drain-test", unix.MFD_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Ftruncate(fd, 4096); err != nil {
		t.Fatal(err)
	}
	message := dmaMapMessage(0x1000, 4096, dmaReadable|dmaWritable)
	message.FDs = []int{fd}
	if err := space.Map(message); err != nil {
		t.Fatal(err)
	}
	// Hold the data lock so the transfer has a lease but cannot finish.
	mapping := space.maps[0]
	mapping.accessMu.Lock()
	done := make(chan error, 1)
	go func() { done <- space.WriteGuest(0x1000, []byte("a")) }()
	deadline := time.Now().Add(time.Second)
	for {
		space.mu.Lock()
		users := mapping.users
		space.mu.Unlock()
		if users != 0 {
			break
		}
		if time.Now().After(deadline) {
			mapping.accessMu.Unlock()
			t.Fatal("DMA did not acquire lease")
		}
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	unmap := dmaUnmapMessage(0x1000, 4096)
	if _, err := space.Unmap(ctx, unmap); !errors.Is(err, context.DeadlineExceeded) {
		mapping.accessMu.Unlock()
		t.Fatalf("unmap did not wait: %v", err)
	}
	if space.IsShared(0x1000) {
		mapping.accessMu.Unlock()
		t.Fatal("draining map advertised as live")
	}
	mapping.accessMu.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := space.Unmap(context.Background(), unmap); err != nil {
		t.Fatal(err)
	}
}

func TestMediatedSharedDMAValidatesAndHoldsMapping(t *testing.T) {
	peer, _ := peerPair(t)
	space, err := NewDMASpace(context.Background(), peer, 4096)
	if err != nil {
		t.Fatal(err)
	}
	defer space.Close(context.Background())
	fd, err := unix.MemfdCreate("pouf-mediated-dma", unix.MFD_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Ftruncate(fd, 8192); err != nil {
		t.Fatal(err)
	}
	writable := dmaMapMessage(0x1000, 4096, dmaReadable|dmaWritable)
	writable.FDs = []int{fd}
	if err := space.Map(writable); err != nil {
		t.Fatal(err)
	}
	readOnly := dmaMapMessage(0x2000, 4096, dmaReadable)
	binary.LittleEndian.PutUint64(readOnly.Data[8:], 4096)
	readOnly.FDs = []int{fd}
	if err := space.Map(readOnly); err != nil {
		t.Fatal(err)
	}
	if err := space.Map(dmaMapMessage(0x3000, 4096, dmaWritable)); err != nil {
		t.Fatal(err)
	}
	called := false
	callback := func(context.Context, uint64, []byte) error { called = true; return nil }
	for _, tc := range []struct {
		address uint64
		data    []byte
		want    error
	}{
		{0x2000, []byte{1}, unix.EFAULT},
		{0x1fff, []byte{1, 2}, unix.EFAULT},
		{0x3000, []byte{1}, unix.EOPNOTSUPP},
		{0x1000, nil, unix.EINVAL},
	} {
		if err := space.WriteSharedGuestWith(tc.address, tc.data, callback); !errors.Is(err, tc.want) || called {
			t.Fatalf("address %#x: error %v, callback called=%v", tc.address, err, called)
		}
	}
	started, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- space.WriteSharedGuestWith(0x1008, []byte{1, 2}, func(_ context.Context, address uint64, data []byte) error {
			if address != 0x1008 || !bytes.Equal(data, []byte{1, 2}) {
				return errors.New("incorrect mediated write arguments")
			}
			close(started)
			<-release
			return nil
		})
	}()
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	unmap := dmaUnmapMessage(0x1000, 4096)
	if _, err := space.Unmap(ctx, unmap); !errors.Is(err, context.DeadlineExceeded) {
		close(release)
		t.Fatalf("unmap did not wait for mediated write: %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := space.Unmap(context.Background(), unmap); err != nil {
		t.Fatal(err)
	}
}

func TestBackpressuredPeerRejectsMessageDMAWithoutDeadlock(t *testing.T) {
	device, _ := peerPair(t)
	if err := device.EnableRequestBackpressure(); err != nil {
		t.Fatal(err)
	}
	space, err := NewDMASpace(context.Background(), device, 4096)
	if err != nil {
		t.Fatal(err)
	}
	defer space.Close(context.Background())
	if err := space.Map(dmaMapMessage(0x1000, 4096, dmaReadable|dmaWritable)); err != nil {
		t.Fatal(err)
	}
	if err := space.ReadGuest(0x1000, make([]byte, 4)); !errors.Is(err, ErrOutboundDisabled) {
		t.Fatalf("message DMA read: %v", err)
	}
	if err := space.WriteGuest(0x1000, []byte{1, 2, 3, 4}); !errors.Is(err, ErrOutboundDisabled) {
		t.Fatalf("message DMA write: %v", err)
	}
}
