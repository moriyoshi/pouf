// SPDX-License-Identifier: MIT OR Apache-2.0

package netvsp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

func waitFrame(t *testing.T, s *FrameStream) []byte {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		p, ok, err := s.Receive()
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			return p
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("frame timeout")
	return nil
}
func TestFrameStreamBidirectionalAndCopy(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	s, err := NewFrameStream(left, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	frame := bytes.Repeat([]byte{42}, 60)
	source := append([]byte(nil), frame...)
	ok, err := s.TrySend(source)
	if !ok || err != nil {
		t.Fatal(ok, err)
	}
	source[0] = 99
	_ = right.SetReadDeadline(time.Now().Add(time.Second))
	var hdr [4]byte
	if _, err = io.ReadFull(right, hdr[:]); err != nil || binary.BigEndian.Uint32(hdr[:]) != 60 {
		t.Fatal("outgoing header", err)
	}
	out := make([]byte, 60)
	if _, err = io.ReadFull(right, out); err != nil || !bytes.Equal(out, frame) {
		t.Fatal("outgoing frame", err)
	}
	go func() {
		binary.BigEndian.PutUint32(hdr[:], uint32(len(frame)))
		_, _ = right.Write(hdr[:])
		_, _ = right.Write(frame)
	}()
	if p := waitFrame(t, s); !bytes.Equal(p, frame) {
		t.Fatal("incoming frame")
	}
	if ok, err = s.TrySend([]byte{1}); ok || !errors.Is(err, ErrMessage) {
		t.Fatalf("short frame: %v %v", ok, err)
	}
}
func TestFrameStreamBackpressureAndShutdown(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	s, err := NewFrameStream(left, 1)
	if err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 60)
	stalled := false
	for i := 0; i < 100; i++ {
		ok, err := s.TrySend(frame)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			stalled = true
			break
		}
	}
	if !stalled {
		t.Fatal("unbounded pending frames")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.TrySend(frame); ok || !errors.Is(err, ErrStreamClosed) {
		t.Fatalf("send after close: %v %v", ok, err)
	}
	if _, _, err := s.Receive(); !errors.Is(err, ErrStreamClosed) {
		t.Fatalf("receive after close: %v", err)
	}
}
func TestFrameStreamRejectsInvalidIncomingLength(t *testing.T) {
	for _, size := range []uint32{13, 65536} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			left, right := net.Pipe()
			defer right.Close()
			s, err := NewFrameStream(left, 1)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			var hdr [4]byte
			binary.BigEndian.PutUint32(hdr[:], size)
			go func() { _, _ = right.Write(hdr[:]) }()
			deadline := time.Now().Add(time.Second)
			for time.Now().Before(deadline) && s.Err() == nil {
				time.Sleep(time.Millisecond)
			}
			if s.Err() == nil {
				t.Fatal("invalid frame length accepted")
			}
		})
	}
}

func TestFrameStreamDropsOversizedFramesAndContinues(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	s, err := NewFrameStream(left, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	valid := bytes.Repeat([]byte{0x42}, 60)
	frames := [][]byte{make([]byte, maxFrame+1), make([]byte, 9000), valid}
	done := make(chan error, 1)
	go func() {
		for _, frame := range frames {
			var hdr [4]byte
			binary.BigEndian.PutUint32(hdr[:], uint32(len(frame)))
			if _, err := right.Write(hdr[:]); err != nil {
				done <- err
				return
			}
			if _, err := right.Write(frame); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	if got := waitFrame(t, s); !bytes.Equal(got, valid) {
		t.Fatalf("next valid frame: %x", got)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := s.Err(); err != nil {
		t.Fatalf("oversized frame closed stream: %v", err)
	}
}

func TestFrameStreamAcceptsFullSizedVLANFrame(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	s, err := NewFrameStream(left, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	frame := make([]byte, maxWireFrame)
	binary.BigEndian.PutUint16(frame[12:], 0x8100)
	binary.BigEndian.PutUint16(frame[14:], 42)
	binary.BigEndian.PutUint16(frame[16:], 0x0800)
	if ok, err := s.TrySend(frame); !ok || err != nil {
		t.Fatalf("VLAN transmit: %v %v", ok, err)
	}
	var hdr [4]byte
	_ = right.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.ReadFull(right, hdr[:]); err != nil || binary.BigEndian.Uint32(hdr[:]) != uint32(len(frame)) {
		t.Fatalf("VLAN length: %x %v", hdr, err)
	}
	out := make([]byte, len(frame))
	if _, err := io.ReadFull(right, out); err != nil || !bytes.Equal(frame, out) {
		t.Fatalf("VLAN transmit data: %v", err)
	}
	go func() {
		_, _ = right.Write(hdr[:])
		_, _ = right.Write(frame)
	}()
	if got := waitFrame(t, s); !bytes.Equal(got, frame) {
		t.Fatal("VLAN receive data")
	}
	binary.BigEndian.PutUint16(frame[12:], 0x0800)
	if ok, err := s.TrySend(frame); ok || !errors.Is(err, ErrMessage) {
		t.Fatalf("oversized untagged frame: %v %v", ok, err)
	}
}
