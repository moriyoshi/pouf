// SPDX-License-Identifier: MIT OR Apache-2.0

package netvsp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSharedBackendChannelLifecycle(t *testing.T) {
	b := &failedBackend{}
	s, err := NewSharedBackend(b)
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.Open()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Open(); !errors.Is(err, ErrBackendLeased) {
		t.Fatalf("overlapping lease: %v", err)
	}
	if err := first.Close(); err != nil || b.closed {
		t.Fatal("lease closed backend", err)
	}
	second, err := s.Open()
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Open(); !errors.Is(err, ErrBackendLeased) {
		t.Fatalf("stale close revoked current lease: %v", err)
	}
	if _, err := first.TrySend(nil); !errors.Is(err, ErrStreamClosed) {
		t.Fatalf("stale send: %v", err)
	}
	if _, _, err := first.Receive(); !errors.Is(err, ErrStreamClosed) {
		t.Fatalf("stale receive: %v", err)
	}
	if _, err := second.TrySend(nil); err != nil {
		t.Fatalf("current lease: %v", err)
	}
	b.failClose = true
	if err := s.Close(); err == nil {
		t.Fatal("backend close failure lost")
	}
	if _, err := second.TrySend(nil); !errors.Is(err, ErrStreamClosed) {
		t.Fatalf("lease survived close: %v", err)
	}
	if _, err := s.Open(); !errors.Is(err, ErrStreamClosed) {
		t.Fatalf("open after close: %v", err)
	}
	b.failClose = false
	if err := s.Close(); err != nil || !b.closed {
		t.Fatalf("close retry: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("repeated close: %v", err)
	}
}

type observedHeaderConn struct {
	net.Conn
	reads      atomic.Uint32
	firstRead  chan struct{}
	secondRead chan struct{}
}

func (c *observedHeaderConn) Read(p []byte) (int, error) {
	n := c.reads.Add(1)
	if n == 1 && c.firstRead != nil {
		close(c.firstRead)
	}
	if n == 2 {
		close(c.secondRead)
	}
	return c.Conn.Read(p)
}

func TestSharedStreamIdleReaderAcceptsFirstFrameAfterOpen(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	conn := &observedHeaderConn{Conn: left, firstRead: make(chan struct{}), secondRead: make(chan struct{})}
	stream, err := NewFrameStream(conn, 1)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := NewSharedBackend(stream)
	if err != nil {
		t.Fatal(err)
	}
	defer shared.Close()
	select {
	case <-conn.firstRead:
	case <-time.After(time.Second):
		t.Fatal("reader did not start")
	}
	lease, err := shared.Open()
	if err != nil {
		t.Fatal(err)
	}
	frame := bytes.Repeat([]byte{0x72}, 60)
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(frame)))
	if err := right.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := right.Write(header[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := right.Write(frame); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		got, ok, err := lease.Receive()
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			if !bytes.Equal(got, frame) {
				t.Fatalf("unexpected frame: %x", got)
			}
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("frame after channel open was lost")
}

func TestSharedStreamDropsReceiveSpanningLeaseBoundary(t *testing.T) {
	for _, phase := range []string{"partial-header", "blocked-enqueue"} {
		t.Run(phase, func(t *testing.T) {
			left, right := net.Pipe()
			defer right.Close()
			conn := &observedHeaderConn{Conn: left, secondRead: make(chan struct{})}
			stream, err := NewFrameStream(conn, 1)
			if err != nil {
				t.Fatal(err)
			}
			shared, err := NewSharedBackend(stream)
			if err != nil {
				t.Fatal(err)
			}
			defer shared.Close()
			first, err := shared.Open()
			if err != nil {
				t.Fatal(err)
			}
			if err := right.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			write := func(p []byte) {
				t.Helper()
				if _, err := right.Write(p); err != nil {
					t.Fatal(err)
				}
			}
			frame := bytes.Repeat([]byte{0x31}, 60)
			fresh := bytes.Repeat([]byte{0x52}, 60)
			var header [4]byte
			binary.BigEndian.PutUint32(header[:], uint32(len(frame)))
			if phase == "blocked-enqueue" {
				write(header[:])
				write(frame)
				deadline := time.Now().Add(time.Second)
				for len(stream.incoming) == 0 && time.Now().Before(deadline) {
					time.Sleep(time.Millisecond)
				}
				if len(stream.incoming) != 1 {
					t.Fatal("first frame not queued")
				}
				write(header[:])
				write(frame)
			} else {
				// Let the reader capture the old epoch before completing the header.
				write(header[:1])
				select {
				case <-conn.secondRead:
				case <-time.After(time.Second):
					t.Fatal("reader did not start the remaining header")
				}
			}
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}
			second, err := shared.Open()
			if err != nil {
				t.Fatal(err)
			}
			if phase == "partial-header" {
				write(header[1:])
				write(frame)
			}
			write(header[:])
			write(fresh)
			deadline := time.Now().Add(time.Second)
			for time.Now().Before(deadline) {
				got, ok, err := second.Receive()
				if err != nil {
					t.Fatal(err)
				}
				if ok {
					if !bytes.Equal(got, fresh) {
						t.Fatalf("stale frame crossed channel boundary: %x", got)
					}
					return
				}
				time.Sleep(time.Millisecond)
			}
			t.Fatal("fresh frame was not delivered")
		})
	}
}

type observedWriteConn struct {
	net.Conn
	once    sync.Once
	writing chan struct{}
}

func (c *observedWriteConn) Write(p []byte) (int, error) {
	c.once.Do(func() { close(c.writing) })
	return c.Conn.Write(p)
}

func TestSharedStreamDropsQueuedFramesAcrossChannelReopen(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	conn := &observedWriteConn{Conn: left, writing: make(chan struct{})}
	stream, err := NewFrameStream(conn, 4)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := NewSharedBackend(stream)
	if err != nil {
		t.Fatal(err)
	}
	defer shared.Close()
	first, err := shared.Open()
	if err != nil {
		t.Fatal(err)
	}
	inflight := bytes.Repeat([]byte{1}, 60)
	staleTX := bytes.Repeat([]byte{2}, 60)
	staleRX := bytes.Repeat([]byte{3}, 60)
	between := bytes.Repeat([]byte{4}, 60)
	freshTX := bytes.Repeat([]byte{5}, 60)
	freshRX := bytes.Repeat([]byte{6}, 60)
	if ok, err := first.TrySend(inflight); !ok || err != nil {
		t.Fatalf("in-flight: %v %v", ok, err)
	}
	select {
	case <-conn.writing:
	case <-time.After(time.Second):
		t.Fatal("stream write did not start")
	}
	if ok, err := first.TrySend(staleTX); !ok || err != nil {
		t.Fatalf("stale TX: %v %v", ok, err)
	}
	writeIncoming := func(frame []byte) {
		t.Helper()
		var header [4]byte
		binary.BigEndian.PutUint32(header[:], uint32(len(frame)))
		if err := right.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := right.Write(header[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := right.Write(frame); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(time.Second)
		for len(stream.incoming) == 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if len(stream.incoming) == 0 {
			t.Fatal("incoming frame was not queued")
		}
	}
	writeIncoming(staleRX)
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if len(stream.incoming) != 0 || len(stream.outgoing) != 0 {
		t.Fatal("channel close retained queued frames")
	}
	writeIncoming(between)
	second, err := shared.Open()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := second.Receive(); ok || err != nil {
		t.Fatalf("old receive frame after reopen: %v %v", ok, err)
	}
	writeIncoming(freshRX)
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := second.Receive(); !ok || err != nil || !bytes.Equal(got, freshRX) {
		t.Fatalf("fresh receive: %x %v %v", got, ok, err)
	}
	if ok, err := second.TrySend(freshTX); !ok || err != nil {
		t.Fatalf("fresh TX: %v %v", ok, err)
	}
	if err := right.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, want := range [][]byte{inflight, freshTX} {
		var header [4]byte
		if _, err := io.ReadFull(right, header[:]); err != nil {
			t.Fatal(err)
		}
		if binary.BigEndian.Uint32(header[:]) != uint32(len(want)) {
			t.Fatalf("invalid frame length %x", header)
		}
		got := make([]byte, len(want))
		if _, err := io.ReadFull(right, got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("unexpected transmitted frame: %x", got)
		}
	}
}
