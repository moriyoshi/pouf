// SPDX-License-Identifier: MIT OR Apache-2.0

package gvnic

import (
	"encoding/binary"
	"errors"
	"testing"
)

var fault = errors.New("DMA fault")

type memory struct {
	bytes  []byte
	failed bool
}

func (m *memory) ReadGuest(a uint64, dst []byte) error {
	if m.failed || a > uint64(len(m.bytes)) || uint64(len(dst)) > uint64(len(m.bytes))-a {
		return fault
	}
	copy(dst, m.bytes[int(a):int(a)+len(dst)])
	return nil
}

func TestRegistrationAndTranslation(t *testing.T) {
	p, _ := NewPageLists(4)
	m := &memory{bytes: make([]byte, 4096)}
	binary.BigEndian.PutUint64(m.bytes[8:16], 0x10000)
	binary.BigEndian.PutUint64(m.bytes[16:24], 0x30000)
	if err := p.Register(m, 7, 2, 8); err != nil {
		t.Fatal(err)
	}
	segments, err := p.Segments(7, 4090, 20)
	if err != nil || len(segments) != 2 || segments[0] != (Segment{0x10ffa, 6}) || segments[1] != (Segment{0x30000, 14}) {
		t.Fatalf("%+v %v", segments, err)
	}
	binary.BigEndian.PutUint64(m.bytes[8:16], 0x50000)
	s, _ := p.Segments(7, 0, 1)
	if s[0].Address != 0x10000 {
		t.Fatal("page list not snapshotted")
	}
	if err := p.Register(m, 7, 1, 8); !errors.Is(err, ErrPageListExists) {
		t.Fatal(err)
	}
	if _, err := p.Segments(7, 8191, 2); !errors.Is(err, ErrPageList) {
		t.Fatal(err)
	}
	if err := p.Unregister(7); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Segments(7, 0, 1); !errors.Is(err, ErrPageListMissing) {
		t.Fatal(err)
	}
}

func TestRegistrationIsBoundedAndTransactional(t *testing.T) {
	p, _ := NewPageLists(2)
	m := &memory{bytes: make([]byte, 128)}
	binary.BigEndian.PutUint64(m.bytes[8:16], 0x10000)
	binary.BigEndian.PutUint64(m.bytes[16:24], 0x10000)
	if err := p.Register(m, 1, 2, 8); !errors.Is(err, ErrPageList) {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint64(m.bytes[16:24], 0x20000)
	m.failed = true
	if err := p.Register(m, 1, 2, 8); !errors.Is(err, fault) {
		t.Fatal(err)
	}
	m.failed = false
	if err := p.Register(m, 1, 2, 8); err != nil {
		t.Fatal(err)
	}
	if err := p.Register(m, 2, 1, 8); !errors.Is(err, ErrPageList) {
		t.Fatal(err)
	}
	p.Reset()
	if err := p.Register(m, 2, 1, 8); err != nil {
		t.Fatal(err)
	}
	if err := p.Register(m, ^uint32(0), 1, 8); !errors.Is(err, ErrPageList) {
		t.Fatal(err)
	}
}
