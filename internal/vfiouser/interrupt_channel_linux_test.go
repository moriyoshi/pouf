// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package vfiouser

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func packetPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	var conns [2]*net.UnixConn
	for i, fd := range fds {
		file := os.NewFile(uintptr(fd), "msi-packet")
		conn, err := net.FileConn(file)
		file.Close()
		if err != nil {
			t.Fatal(err)
		}
		conns[i] = conn.(*net.UnixConn)
		t.Cleanup(func() { conn.Close() })
	}
	return conns[0], conns[1]
}

func msiPacket(kind byte, r InterruptRequest) []byte {
	b := make([]byte, 16)
	b[0], b[1], b[2] = kind, byte(r.VP), r.Vector
	binary.LittleEndian.PutUint64(b[8:], r.ID)
	return b
}

func TestInterruptChannelOrdersAndAcknowledges(t *testing.T) {
	server, client := packetPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	delivered := make(chan InterruptRequest, 2)
	d, err := NewInterruptDispatcher(2, func(_ context.Context, r InterruptRequest) error { delivered <- r; return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	done := make(chan error, 1)
	go func() { done <- ServeInterruptChannel(ctx, server, d) }()
	first, second := InterruptRequest{ID: 1, VP: 0, Vector: 0x51}, InterruptRequest{ID: 2, VP: 1, Vector: 0xf3}
	for _, r := range []InterruptRequest{first, second} {
		if _, err := client.Write(msiPacket(1, r)); err != nil {
			t.Fatal(err)
		}
	}
	if got := <-delivered; got != first {
		t.Fatalf("first interrupt: %+v", got)
	}
	if _, err := client.Write(msiPacket(2, first)); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-delivered:
		if got != second {
			t.Fatalf("second interrupt: %+v", got)
		}
	case <-time.After(time.Second):
		t.Fatal("second interrupt was not delivered")
	}
	wrong := second
	wrong.Vector++
	if _, err := client.Write(msiPacket(2, wrong)); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("mismatched acknowledgement accepted")
		}
	case <-time.After(time.Second):
		t.Fatal("mismatched acknowledgement did not close channel")
	}
}

func TestInterruptChannelReportsDeliveryFailure(t *testing.T) {
	server, client := packetPair(t)
	want := errors.New("route failure")
	d, err := NewInterruptDispatcher(1, func(context.Context, InterruptRequest) error { return want })
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	done := make(chan error, 1)
	go func() { done <- ServeInterruptChannel(context.Background(), server, d) }()
	if _, err := client.Write(msiPacket(1, InterruptRequest{ID: 1, Vector: 0x51})); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, want) {
			t.Fatalf("delivery failure: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("delivery failure did not stop channel")
	}
}
