// SPDX-License-Identifier: MIT OR Apache-2.0

package netvsp

import (
	"errors"
	"sync"
)

// ErrBackendLeased indicates that a channel already owns the shared backend.
var ErrBackendLeased = errors.New("network backend already leased")

// SharedBackend keeps one backend alive across VMBus channel opens. A lease
// is exclusive, and closing it prevents any later use through that lease.
// Backends that implement DiscardPendingFrames drop queued frames at close and
// reopen. Individual backends define how they handle in-flight reads and writes.
// Backend methods must not call back into SharedBackend or its leases.
// The VM owner must close SharedBackend after all device sessions stop.
type SharedBackend struct {
	mu      sync.Mutex
	backend FrameBackend
	active  *backendLease
	closed  bool
}

func NewSharedBackend(backend FrameBackend) (*SharedBackend, error) {
	if backend == nil {
		return nil, ErrState
	}
	return &SharedBackend{backend: backend}, nil
}

// Open implements BackendFactory and creates one exclusive channel lease.
func (s *SharedBackend) Open() (FrameBackend, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrStreamClosed
	}
	if s.active != nil {
		return nil, ErrBackendLeased
	}
	discardPendingFrames(s.backend)
	l := &backendLease{owner: s}
	s.active = l
	return l, nil
}

// Close permanently revokes the current lease and closes the backend. The
// backend's retry contract applies if closing it fails.
func (s *SharedBackend) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.active = nil
	if s.backend == nil {
		return nil
	}
	if err := s.backend.Close(); err != nil {
		return err
	}
	s.backend = nil
	return nil
}

type backendLease struct{ owner *SharedBackend }

// Called with the owner lock held. A backend callback must not reenter it.
func discardPendingFrames(backend FrameBackend) {
	if b, ok := backend.(interface{ DiscardPendingFrames() }); ok {
		b.DiscardPendingFrames()
	}
}

func (l *backendLease) TrySend(frame []byte) (bool, error) {
	s := l.owner
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.active != l {
		return false, ErrStreamClosed
	}
	return s.backend.TrySend(frame)
}

func (l *backendLease) Receive() ([]byte, bool, error) {
	s := l.owner
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.active != l {
		return nil, false, ErrStreamClosed
	}
	return s.backend.Receive()
}

func (l *backendLease) Close() error {
	s := l.owner
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active == l {
		discardPendingFrames(s.backend)
		s.active = nil
	}
	return nil
}
