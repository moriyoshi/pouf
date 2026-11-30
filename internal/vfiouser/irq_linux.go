// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package vfiouser

// Interrupt request layouts follow the public vfio-user protocol:
// https://www.qemu.org/docs/master/interop/vfio-user.html#vfio-user-device-set-irqs
import (
	"encoding/binary"
	"sync"

	"golang.org/x/sys/unix"
)

// IRQSet owns eventfds for a single MSI or MSI-X interrupt index. It handles
// eventfd assignment, deassignment, software triggering, and disable-all;
// it does not implement masking, MSI-X table state, or pending bits. Those
// remain the PCI device's responsibility. All operations are serialized.
type IRQSet struct {
	mu     sync.Mutex
	index  uint32
	fds    []int
	closed bool
}

func NewIRQSet(index, count uint32) (*IRQSet, error) {
	if count == 0 || count > 2048 {
		return nil, unix.EINVAL
	}
	s := &IRQSet{index: index, fds: make([]int, count)}
	for i := range s.fds {
		s.fds[i] = -1
	}
	return s, nil
}

// Configure applies a DEVICE_SET_IRQS request. The caller retains ownership
// of message descriptors: successful assignments retain independent copies.
// Descriptors must be nonblocking so notification cannot stall device teardown.
func (s *IRQSet) Configure(m Message) error {
	if s == nil || len(m.Data) < 20 {
		return unix.EINVAL
	}
	b := m.Data
	argsz, flags, index, start, count := binary.LittleEndian.Uint32(b), binary.LittleEndian.Uint32(b[4:]), binary.LittleEndian.Uint32(b[8:]), binary.LittleEndian.Uint32(b[12:]), binary.LittleEndian.Uint32(b[16:])
	if argsz != uint32(len(b)) || index != s.index || uint64(start)+uint64(count) > uint64(len(s.fds)) {
		return unix.EINVAL
	}
	if count == 0 {
		if start != 0 || flags != 0x21 || len(b) != 20 || len(m.FDs) != 0 {
			return unix.EINVAL
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.closed {
			return ErrClosed
		}
		s.clear(0, uint32(len(s.fds)))
		return nil
	}
	switch flags {
	case 0x24: // trigger eventfds
		if len(b) != 20 || (len(m.FDs) != 0 && uint64(len(m.FDs)) != uint64(count)) {
			return unix.EINVAL
		}
		copies := make([]int, 0, len(m.FDs))
		for _, fd := range m.FDs {
			status, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
			if err != nil || status&unix.O_NONBLOCK == 0 {
				for _, c := range copies {
					_ = unix.Close(c)
				}
				return unix.EINVAL
			}
			copyFD, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
			if err != nil {
				for _, c := range copies {
					_ = unix.Close(c)
				}
				return err
			}
			copies = append(copies, copyFD)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.closed {
			for _, c := range copies {
				_ = unix.Close(c)
			}
			return ErrClosed
		}
		s.clear(start, count)
		for i, fd := range copies {
			s.fds[int(start)+i] = fd
		}
		return nil
	case 0x21, 0x22: // software-trigger all or selected vectors
		if len(m.FDs) != 0 || (flags == 0x21 && len(b) != 20) || (flags == 0x22 && uint64(len(b)) != uint64(20)+uint64(count)) {
			return unix.EINVAL
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.closed {
			return ErrClosed
		}
		for i := uint32(0); i < count; i++ {
			if flags == 0x21 || b[20+i] != 0 {
				if err := s.signal(start + i); err != nil {
					return err
				}
			}
		}
		return nil
	default:
		return unix.EOPNOTSUPP
	}
}

// Signal triggers one assigned vector. A missing eventfd is an error: callers
// must retain any device-specific pending interrupt until it can be delivered.
func (s *IRQSet) Signal(vector uint32) error {
	if s == nil {
		return unix.EINVAL
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	if vector >= uint32(len(s.fds)) {
		return unix.EINVAL
	}
	return s.signal(vector)
}

func (s *IRQSet) signal(vector uint32) error {
	fd := s.fds[vector]
	if fd < 0 {
		return unix.ENXIO
	}
	var one [8]byte
	binary.NativeEndian.PutUint64(one[:], 1)
	for {
		n, err := unix.Write(fd, one[:])
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return err
		}
		if n != len(one) {
			return unix.EIO
		}
		return nil
	}
}

func (s *IRQSet) clear(start, count uint32) {
	for i := start; i < start+count; i++ {
		if s.fds[i] >= 0 {
			_ = unix.Close(s.fds[i])
			s.fds[i] = -1
		}
	}
}

// Close releases all retained descriptors and prevents further use.
func (s *IRQSet) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.closed = true
		s.clear(0, uint32(len(s.fds)))
	}
}
