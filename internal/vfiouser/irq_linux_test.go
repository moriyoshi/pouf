// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package vfiouser

import (
	"encoding/binary"
	"errors"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

func irqRequest(flags, index, start, count uint32, fds ...int) Message {
	b := make([]byte, 20)
	for i, v := range []uint32{20, flags, index, start, count} {
		binary.LittleEndian.PutUint32(b[4*i:], v)
	}
	return Message{Data: b, FDs: fds}
}

func newEvent(t *testing.T) int {
	t.Helper()
	fd, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return fd
}
func readEvent(t *testing.T, fd int, want uint64) {
	t.Helper()
	var data [8]byte
	if n, err := unix.Read(fd, data[:]); err != nil || n != 8 || binary.NativeEndian.Uint64(data[:]) != want {
		t.Fatalf("event read: n=%d value=%d err=%v", n, binary.NativeEndian.Uint64(data[:]), err)
	}
}

func TestIRQSetLifecycle(t *testing.T) {
	s, err := NewIRQSet(2, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	a, b, replacement := newEvent(t), newEvent(t), newEvent(t)
	if err := s.Configure(irqRequest(0x24, 2, 1, 2, a, b)); err != nil {
		t.Fatal(err)
	}
	if err := s.Signal(1); err != nil {
		t.Fatal(err)
	}
	readEvent(t, a, 1)
	if err := s.Configure(irqRequest(0x24, 2, 1, 1, replacement)); err != nil {
		t.Fatal(err)
	}
	if err := s.Signal(1); err != nil {
		t.Fatal(err)
	}
	readEvent(t, replacement, 1)
	if err := s.Configure(irqRequest(0x21, 2, 1, 2)); err != nil {
		t.Fatal(err)
	}
	readEvent(t, replacement, 1)
	readEvent(t, b, 1)
	selected := irqRequest(0x22, 2, 1, 2)
	selected.Data = append(selected.Data, 0, 1)
	binary.LittleEndian.PutUint32(selected.Data, uint32(len(selected.Data)))
	if err := s.Configure(selected); err != nil {
		t.Fatal(err)
	}
	readEvent(t, b, 1)
	var absent [8]byte
	if _, err := unix.Read(replacement, absent[:]); !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("unselected interrupt fired: %v", err)
	}
	if err := s.Configure(irqRequest(0x24, 2, 1, 1)); err != nil {
		t.Fatal(err)
	}
	if err := s.Signal(1); !errors.Is(err, unix.ENXIO) {
		t.Fatalf("deassigned vector: %v", err)
	}
	if err := s.Configure(irqRequest(0x21, 2, 0, 0)); err != nil {
		t.Fatal(err)
	}
	if err := s.Signal(2); !errors.Is(err, unix.ENXIO) {
		t.Fatalf("disabled vector: %v", err)
	}
	// The request's original descriptors remain the caller's property.
	if _, err := unix.FcntlInt(uintptr(a), unix.F_GETFD, 0); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if err := s.Signal(0); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed set: %v", err)
	}
}

func TestIRQSetRejectsInvalidWithoutReplacing(t *testing.T) {
	s, _ := NewIRQSet(2, 2)
	defer s.Close()
	fd := newEvent(t)
	if err := s.Configure(irqRequest(0x24, 2, 0, 1, fd)); err != nil {
		t.Fatal(err)
	}
	blocking, err := unix.Eventfd(0, unix.EFD_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(blocking)
	for _, m := range []Message{
		irqRequest(0x24, 1, 0, 1, fd), irqRequest(0x24, 2, ^uint32(0), 2, fd),
		irqRequest(0x24, 2, 0, 2, fd), irqRequest(0x24, 2, 0, 1, blocking),
		irqRequest(0x21, 2, 1, 0), {Data: []byte{1}},
	} {
		if err := s.Configure(m); !errors.Is(err, unix.EINVAL) {
			t.Fatalf("accepted invalid request %+v: %v", m, err)
		}
	}
	if err := s.Signal(0); err != nil {
		t.Fatal(err)
	}
	readEvent(t, fd, 1)
}

func TestIRQSetConcurrentCloseAndSignal(t *testing.T) {
	s, _ := NewIRQSet(2, 1)
	fd := newEvent(t)
	if err := s.Configure(irqRequest(0x24, 2, 0, 1, fd)); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				err := s.Signal(0)
				if err != nil && !errors.Is(err, ErrClosed) {
					t.Errorf("signal: %v", err)
					return
				}
			}
		}()
	}
	s.Close()
	wg.Wait()
}
