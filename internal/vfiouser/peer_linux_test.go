// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package vfiouser

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func peerPair(t *testing.T) (*Peer, *Peer) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	peers := make([]*Peer, 0, 2)
	for _, fd := range fds {
		file := os.NewFile(uintptr(fd), "vfio-test")
		conn, err := net.FileConn(file)
		_ = file.Close()
		if err != nil {
			t.Fatal(err)
		}
		p, err := NewPeer(conn.(*net.UnixConn))
		if err != nil {
			t.Fatal(err)
		}
		peers = append(peers, p)
		t.Cleanup(func() { _ = p.Close() })
	}
	return peers[0], peers[1]
}

func TestConcurrentCallsAndDescriptorOwnership(t *testing.T) {
	a, b := peerPair(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	type outcome struct {
		m   Message
		err error
	}
	first := make(chan outcome, 1)
	go func() { m, err := a.Call(ctx, 11, []byte("first")); first <- outcome{m, err} }()
	reqA, err := b.Receive(ctx)
	if err != nil || reqA.Command != 11 || string(reqA.Data) != "first" {
		t.Fatalf("first request: %+v %v", reqA, err)
	}
	second := make(chan outcome, 1)
	go func() { m, err := b.Call(ctx, 12, []byte("second")); second <- outcome{m, err} }()
	reqB, err := a.Receive(ctx)
	if err != nil || reqB.Command != 12 || string(reqB.Data) != "second" {
		t.Fatalf("second request: %+v %v", reqB, err)
	}
	fds := make([]int, 2)
	if err := unix.Pipe2(fds, unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	if err := a.Reply(reqB, []byte("ok"), fds[:1], 0); err != nil {
		t.Fatal(err)
	}
	got := <-second
	if got.err != nil || string(got.m.Data) != "ok" || len(got.m.FDs) != 1 {
		t.Fatalf("second reply: %+v %v", got.m, got.err)
	}
	defer got.m.CloseFDs()
	flags, err := unix.FcntlInt(uintptr(got.m.FDs[0]), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatalf("descriptor missing CLOEXEC: %d %v", flags, err)
	}
	if _, err := unix.Write(fds[1], []byte("x")); err != nil {
		t.Fatal(err)
	}
	var data [1]byte
	if n, err := unix.Read(got.m.FDs[0], data[:]); err != nil || n != 1 || data[0] != 'x' {
		t.Fatalf("passed descriptor: %d %q %v", n, data, err)
	}
	if err := b.Reply(reqA, []byte("done"), nil, 0); err != nil {
		t.Fatal(err)
	}
	got = <-first
	if got.err != nil || string(got.m.Data) != "done" {
		t.Fatalf("first reply: %+v %v", got.m, got.err)
	}
}

func TestCanceledCallDiscardsLateReply(t *testing.T) {
	a, b := peerPair(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := a.Call(ctx, 11, nil); done <- err }()
	request, err := b.Receive(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[1])
	if err := b.Reply(request, nil, pair[:1], 0); err != nil {
		unix.Close(pair[0])
		t.Fatal(err)
	}
	_ = unix.Close(pair[0])
	if err := unix.SetNonblock(pair[1], true); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	var buf [1]byte
	for {
		n, err := unix.Read(pair[1], buf[:])
		if n == 0 && err == nil {
			break
		}
		if err != unix.EAGAIN || time.Now().After(deadline) {
			t.Fatalf("late descriptor retained: n=%d err=%v", n, err)
		}
		time.Sleep(time.Millisecond)
	}
	// A late response must not poison subsequent requests.
	result := make(chan error, 1)
	go func() { m, err := a.Call(context.Background(), 12, nil); m.CloseFDs(); result <- err }()
	next, err := b.Receive(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Reply(next, nil, nil, 0); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
}

func TestCloseUnblocksPendingCall(t *testing.T) {
	a, b := peerPair(t)
	result := make(chan error, 1)
	go func() { _, err := a.Call(context.Background(), 11, nil); result <- err }()
	if _, err := b.Receive(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.Is(err, ErrClosed) {
		t.Fatalf("pending call: %v", err)
	}
}

func TestRemoteErrorIsPropagated(t *testing.T) {
	a, b := peerPair(t)
	result := make(chan error, 1)
	go func() { m, err := a.Call(context.Background(), 12, nil); m.CloseFDs(); result <- err }()
	req, err := b.Receive(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Reply(req, nil, nil, uint32(unix.EIO)); err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.Is(err, unix.EIO) {
		t.Fatalf("remote error: %v", err)
	}
}

func TestCancellationInterruptsBlockedSend(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[1])
	if err := unix.SetsockoptInt(fds[0], unix.SOL_SOCKET, unix.SO_SNDBUF, 4096); err != nil {
		unix.Close(fds[0])
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fds[0]), "blocked-vfio")
	conn, err := net.FileConn(file)
	_ = file.Close()
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewPeer(conn.(*net.UnixConn))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	result := make(chan error, 1)
	go func() { _, err := p.Call(ctx, 12, make([]byte, maxMessage-headerSize)); result <- err }()
	select {
	case err := <-result:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("blocked send: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancellation did not interrupt the blocked send")
	}
	if _, err := p.Receive(context.Background()); err == nil {
		t.Fatal("connection survived a canceled partial write")
	}
}

func TestMismatchedReplyStopsPeer(t *testing.T) {
	a, b := peerPair(t)
	result := make(chan error, 1)
	go func() { _, err := a.Call(context.Background(), 11, nil); result <- err }()
	req, err := b.Receive(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := b.send(Message{ID: req.ID, Command: 12, Flags: flagReply}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("mismatched response accepted")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("mismatched response did not stop the peer")
	}
}

func TestCloseReleasesUndeliveredDescriptors(t *testing.T) {
	a, b := peerPair(t)
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(pair[1])
	if err := b.send(Message{ID: 1, Command: 8, FDs: pair[:1]}); err != nil {
		unix.Close(pair[0])
		t.Fatal(err)
	}
	_ = unix.Close(pair[0])
	deadline := time.Now().Add(2 * time.Second)
	for len(a.requests) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(a.requests) == 0 {
		t.Fatal("request was not queued")
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if err := unix.SetNonblock(pair[1], true); err != nil {
		t.Fatal(err)
	}
	var buf [1]byte
	if n, err := unix.Read(pair[1], buf[:]); n != 0 || err != nil {
		t.Fatalf("queued descriptor retained after close: n=%d err=%v", n, err)
	}
}

func TestRequestBackpressurePreservesBurstAndDisablesCalls(t *testing.T) {
	sender, receiver := peerPair(t)
	if err := receiver.EnableRequestBackpressure(); err != nil {
		t.Fatal(err)
	}
	if _, err := receiver.Call(context.Background(), 99, nil); !errors.Is(err, ErrOutboundDisabled) {
		t.Fatalf("outbound call: %v", err)
	}
	const count = requestSize * 4
	sent := make(chan error, 1)
	go func() {
		for i := 0; i < count; i++ {
			if err := sender.send(Message{ID: uint16(i), Command: 10, Flags: flagNoReply, Data: []byte{byte(i)}}); err != nil {
				sent <- err
				return
			}
		}
		sent <- nil
	}()
	deadline := time.Now().Add(5 * time.Second)
	for len(receiver.requests) < requestSize && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(receiver.requests) != requestSize {
		t.Fatalf("queue did not fill: %d", len(receiver.requests))
	}
	select {
	case <-receiver.Done():
		t.Fatal("peer closed on full request queue")
	default:
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for i := 0; i < count; i++ {
		m, err := receiver.Receive(ctx)
		if err != nil {
			t.Fatalf("receive %d: %v", i, err)
		}
		if m.ID != uint16(i) || len(m.Data) != 1 || m.Data[0] != byte(i) {
			t.Fatalf("request %d: %+v", i, m)
		}
		m.CloseFDs()
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
}

func TestRequestBackpressureRejectsPendingCalls(t *testing.T) {
	a, b := peerPair(t)
	result := make(chan error, 1)
	go func() { _, err := a.Call(context.Background(), 42, nil); result <- err }()
	request, err := b.Receive(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := a.EnableRequestBackpressure(); !errors.Is(err, ErrBackpressure) {
		t.Fatalf("enabled with pending call: %v", err)
	}
	if err := b.Reply(request, nil, nil, 0); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if err := a.EnableRequestBackpressure(); err != nil {
		t.Fatal(err)
	}
}

func TestCloseWakesBackpressuredReader(t *testing.T) {
	sender, receiver := peerPair(t)
	if err := receiver.EnableRequestBackpressure(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < requestSize; i++ {
		if err := sender.send(Message{ID: uint16(i), Command: 10, Flags: flagNoReply}); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(receiver.requests) < requestSize && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(receiver.requests) != requestSize {
		t.Fatal("queue did not fill")
	}
	done := make(chan struct{})
	go func() { receiver.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("close blocked on full queue")
	}
}
