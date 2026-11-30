// SPDX-License-Identifier: MIT OR Apache-2.0

package netvsp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

var ErrStreamClosed = errors.New("NVSP network stream is closed")

// FrameStream is a bounded adapter to the isolated network's stream framing:
// a big-endian uint32 length followed by an Ethernet frame. The owner must
// poll Receive and Err, stop the NIC on errors, and Close on teardown. Frames
// accepted for transmission are copied and queued; asynchronous socket errors
// are reported through Err. There is no host-network forwarding here.
type FrameStream struct {
	conn      net.Conn
	incoming  chan incomingFrame
	outgoing  chan []byte
	epoch     atomic.Uint64
	done      chan struct{}
	mu        sync.Mutex
	err       error
	wg        sync.WaitGroup
	closeOnce sync.Once
}

type incomingFrame struct {
	epoch uint64
	data  []byte
}

func NewFrameStream(conn net.Conn, capacity int) (*FrameStream, error) {
	if conn == nil || capacity < 1 || capacity > 4096 {
		return nil, fmt.Errorf("invalid NVSP stream configuration")
	}
	s := &FrameStream{conn: conn, incoming: make(chan incomingFrame, capacity), outgoing: make(chan []byte, capacity), done: make(chan struct{})}
	s.wg.Add(2)
	go s.readLoop()
	go s.writeLoop()
	return s, nil
}
func (s *FrameStream) stop(err error) {
	s.closeOnce.Do(func() { s.mu.Lock(); s.err = err; close(s.done); s.mu.Unlock(); _ = s.conn.Close() })
}
func (s *FrameStream) Err() error { s.mu.Lock(); defer s.mu.Unlock(); return s.err }

// TrySend implements FrameSender. A false result leaves ownership with caller.
func (s *FrameStream) TrySend(p []byte) (bool, error) {
	if !validWireFrame(p) {
		return false, ErrMessage
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return false, s.err
	}
	select {
	case s.outgoing <- append([]byte(nil), p...):
		return true, nil
	default:
		return false, nil
	}
}

// Receive returns one owned frame if available, otherwise false. Queued frames
// remain readable after a stream error; after they drain, the error is returned.
func (s *FrameStream) Receive() ([]byte, bool, error) {
	if p, ok := s.receiveCurrent(); ok {
		return p, true, nil
	}
	if err := s.Err(); err != nil {
		if p, ok := s.receiveCurrent(); ok {
			return p, true, nil
		}
		return nil, false, err
	}
	return nil, false, nil
}

// receiveCurrent bounds work even if the stream is continuously producing
// stale frames, and filters reads that crossed a channel boundary.
func (s *FrameStream) receiveCurrent() ([]byte, bool) {
	for n := 0; n < cap(s.incoming); n++ {
		select {
		case p := <-s.incoming:
			if p.epoch == s.epoch.Load() {
				return p.data, true
			}
		default:
			return nil, false
		}
	}
	return nil, false
}

// DiscardPendingFrames drops frames currently queued in either direction and
// invalidates a receive whose header was observed in the previous epoch.
// The owner must serialize this with TrySend and Receive. The stream workers
// may already be writing a frame; such writes are not cancelled. Bound each
// drain so concurrent incoming traffic cannot stall a channel transition.
func (s *FrameStream) DiscardPendingFrames() {
	s.epoch.Add(1)
	discardQueuedFrames(s.incoming)
	discardQueuedFrames(s.outgoing)
}

func discardQueuedFrames[T any](frames chan T) {
	for n := 0; n < cap(frames); n++ {
		select {
		case <-frames:
		default:
			return
		}
	}
}
func (s *FrameStream) readLoop() {
	defer s.wg.Done()
	for {
		var hdr [4]byte
		// Sampling only after the first header byte avoids treating an idle
		// read begun before channel open as a frame from the previous lease.
		if _, err := io.ReadFull(s.conn, hdr[:1]); err != nil {
			s.stop(fmt.Errorf("read network stream: %w", err))
			return
		}
		epoch := s.epoch.Load()
		if _, err := io.ReadFull(s.conn, hdr[1:]); err != nil {
			s.stop(fmt.Errorf("read network stream: %w", err))
			return
		}
		size := binary.BigEndian.Uint32(hdr[:])
		// The stream protocol can carry Ethernet frames larger than this
		// NIC's MTU. Consume and discard those frames without faulting the
		// channel, while still rejecting malformed framing lengths.
		if size < 14 || size > 65535 {
			s.stop(fmt.Errorf("invalid network frame length %d", size))
			return
		}
		p := make([]byte, size)
		if _, err := io.ReadFull(s.conn, p); err != nil {
			s.stop(fmt.Errorf("read network frame: %w", err))
			return
		}
		if !validWireFrame(p) {
			continue
		}
		if epoch != s.epoch.Load() {
			continue
		}
		select {
		case s.incoming <- incomingFrame{epoch: epoch, data: p}:
		case <-s.done:
			return
		}
	}
}
func (s *FrameStream) writeLoop() {
	defer s.wg.Done()
	for {
		select {
		case <-s.done:
			return
		case p := <-s.outgoing:
			var hdr [4]byte
			binary.BigEndian.PutUint32(hdr[:], uint32(len(p)))
			for _, part := range [][]byte{hdr[:], p} {
				for len(part) > 0 {
					n, err := s.conn.Write(part)
					if err != nil {
						s.stop(fmt.Errorf("write network stream: %w", err))
						return
					}
					if n <= 0 || n > len(part) {
						s.stop(io.ErrShortWrite)
						return
					}
					part = part[n:]
				}
			}
		}
	}
}
func (s *FrameStream) Close() error { s.stop(ErrStreamClosed); s.wg.Wait(); return nil }
