// SPDX-License-Identifier: MIT OR Apache-2.0

package gvnic

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestGQIRxPublicationRetryAndSequenceWrap(t *testing.T) {
	m := &adminMemory{memory: memory{bytes: make([]byte, 0x8000)}}
	p, _ := NewPageLists(2)
	binary.BigEndian.PutUint64(m.bytes[0x3000:], 0x4000)
	binary.BigEndian.PutUint64(m.bytes[0x3008:], 0x6000)
	if err := p.Register(m, 3, 2, 0x3000); err != nil {
		t.Fatal(err)
	}
	q, err := NewGQIRxQueue(m, p, 3, 0x1000, 0x2000, 4, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		binary.BigEndian.PutUint64(m.bytes[0x2000+i*8:], uint64(4094+i*32))
	}
	if err := q.Doorbell(3); err != nil {
		t.Fatal(err)
	}
	m.failAddr = 0x103c
	if ok, err := q.Receive([]byte("abcdefgh")); !ok || !errors.Is(err, fault) {
		t.Fatalf("completion fault: %v %v", ok, err)
	}
	if m.bytes[0x4ffe] != 0 || m.bytes[0x4fff] != 0 || string(m.bytes[0x6000:0x6008]) != "abcdefgh" {
		t.Fatal("padded frame mismatch")
	}
	if binary.BigEndian.Uint16(m.bytes[0x103e:]) != 0 {
		t.Fatal("sequence published on failed write")
	}
	if err := q.Close(); !errors.Is(err, ErrCompletionPending) {
		t.Fatal("closed with pending completion")
	}
	if ok, err := q.Receive([]byte("duplicate")); ok || !errors.Is(err, ErrCompletionPending) {
		t.Fatal("accepted frame while completion pending")
	}
	m.failAddr = 0
	if err := q.Flush(); err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint16(m.bytes[0x103c:]) != 10 || binary.BigEndian.Uint16(m.bytes[0x103e:]) != 1 {
		t.Fatal("bad completion")
	}
	for n := uint32(1); n < 9; n++ {
		if err := q.Doorbell(n + 3); err != nil {
			t.Fatal(err)
		}
		if ok, err := q.Receive([]byte("x")); !ok || err != nil {
			t.Fatalf("receive %d: %v %v", n, ok, err)
		}
		addr := 0x1000 + int(n%4)*64
		want := uint16(n%7 + 1)
		if got := binary.BigEndian.Uint16(m.bytes[addr+62:]); got != want {
			t.Fatalf("sequence %d: got %d want %d", n, got, want)
		}
	}
	if err := p.Unregister(3); !errors.Is(err, ErrPageListBusy) {
		t.Fatal("active QPL unregistered")
	}
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}
	if err := p.Unregister(3); err != nil {
		t.Fatal(err)
	}
}

func TestGQIRxRejectsInvalidBuffers(t *testing.T) {
	m := &adminMemory{memory: memory{bytes: make([]byte, 0x7000)}}
	p, _ := NewPageLists(2)
	binary.BigEndian.PutUint64(m.bytes[0x3000:], 0x1000) // aliases descriptor ring
	if err := p.Register(m, 3, 1, 0x3000); err != nil {
		t.Fatal(err)
	}
	q, err := NewGQIRxQueue(m, p, 3, 0x1000, 0x2000, 4, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := q.Receive([]byte("x")); ok || !errors.Is(err, ErrNoReceiveBuffer) {
		t.Fatal("received without posted buffer")
	}
	if err := q.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	if ok, err := q.Receive([]byte("x")); ok || !errors.Is(err, ErrDescriptor) {
		t.Fatal("ring alias accepted")
	}
	binary.BigEndian.PutUint64(m.bytes[0x2000:], 4095)
	if ok, err := q.Receive([]byte("x")); ok || !errors.Is(err, ErrPageList) {
		t.Fatal("out-of-range buffer accepted")
	}
	p.Reset()
	if _, err := q.Receive([]byte("x")); !errors.Is(err, ErrQueue) {
		t.Fatal("stale queue survived reset")
	}
}

func TestGQIRxCanPostFullRing(t *testing.T) {
	m := &adminMemory{memory: memory{bytes: make([]byte, 0x7000)}}
	p, _ := NewPageLists(2)
	binary.BigEndian.PutUint64(m.bytes[0x3000:], 0x4000)
	if err := p.Register(m, 1, 1, 0x3000); err != nil {
		t.Fatal(err)
	}
	q, err := NewGQIRxQueue(m, p, 1, 0x1000, 0x2000, 4, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Doorbell(4); err != nil {
		t.Fatal("full RX ring rejected", err)
	}
	if err := q.Doorbell(5); !errors.Is(err, ErrQueue) {
		t.Fatal("overfull RX ring accepted")
	}
}

func TestGQIRxChainedDescriptorsAndRetry(t *testing.T) {
	m := &adminMemory{memory: memory{bytes: make([]byte, 0x8000)}}
	p, _ := NewPageLists(1)
	binary.BigEndian.PutUint64(m.bytes[0x3000:], 0x4000)
	if err := p.Register(m, 1, 1, 0x3000); err != nil {
		t.Fatal(err)
	}
	q, err := NewGQIRxQueue(m, p, 1, 0x1000, 0x2000, 4, 64)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		binary.BigEndian.PutUint64(m.bytes[0x2000+i*8:], uint64(i*64))
	}
	packet := make([]byte, 150)
	for i := range packet {
		packet[i] = byte(i)
	}
	if err := q.Doorbell(2); err != nil {
		t.Fatal(err)
	}
	if ok, err := q.Receive(packet); ok || !errors.Is(err, ErrNoReceiveBuffer) {
		t.Fatal("accepted without enough buffers")
	}
	if err := q.Doorbell(3); err != nil {
		t.Fatal(err)
	}
	q.sequence = 7
	m.failAddr = 0x107c // second descriptor publication
	if ok, err := q.Receive(packet); !ok || !errors.Is(err, fault) {
		t.Fatalf("receive: %v %v", ok, err)
	}
	if q.head != 0 || binary.BigEndian.Uint16(m.bytes[0x103e:]) != 0 || binary.BigEndian.Uint16(m.bytes[0x107e:]) != 0 || binary.BigEndian.Uint16(m.bytes[0x10be:]) != 2 {
		t.Fatal("partial publication mismatch")
	}
	if ok, err := q.Receive(packet); ok || !errors.Is(err, ErrCompletionPending) {
		t.Fatal("accepted second packet during retry")
	}
	for i := range packet {
		packet[i] = 0
	}
	m.failAddr = 0
	if err := q.Flush(); err != nil {
		t.Fatal(err)
	}
	for i, want := range []struct{ length, flags uint16 }{{64, 0x2007}, {64, 0x2001}, {24, 2}} {
		base := 0x1000 + i*64
		if got := binary.BigEndian.Uint16(m.bytes[base+60:]); got != want.length {
			t.Fatalf("fragment %d length %d", i, got)
		}
		if got := binary.BigEndian.Uint16(m.bytes[base+62:]); got != want.flags {
			t.Fatalf("fragment %d flags %x", i, got)
		}
	}
	for i, b := range m.bytes[0x4002 : 0x4002+150] {
		if b != byte(i) {
			t.Fatalf("packet snapshot mismatch at %d", i)
		}
	}
	if q.head != 3 || q.pending != nil {
		t.Fatal("chain did not complete")
	}
}

func TestGQIRxChainValidatesBuffersAndRetriesPayload(t *testing.T) {
	m := &adminMemory{memory: memory{bytes: make([]byte, 0x8000)}}
	p, _ := NewPageLists(1)
	binary.BigEndian.PutUint64(m.bytes[0x3000:], 0x4000)
	if err := p.Register(m, 1, 1, 0x3000); err != nil {
		t.Fatal(err)
	}
	q, _ := NewGQIRxQueue(m, p, 1, 0x1000, 0x2000, 4, 64)
	if err := q.Doorbell(2); err != nil {
		t.Fatal(err)
	}
	if ok, err := q.Receive(make([]byte, 100)); ok || !errors.Is(err, ErrDescriptor) {
		t.Fatal("overlapping buffers accepted")
	}
	if m.bytes[0x4000] != 0 || q.head != 0 {
		t.Fatal("invalid chain changed guest memory")
	}
	binary.BigEndian.PutUint64(m.bytes[0x2008:], 64)
	m.failAddr = 0x4040
	if ok, err := q.Receive(make([]byte, 100)); !ok || !errors.Is(err, fault) {
		t.Fatalf("payload fault: %v %v", ok, err)
	}
	if q.head != 0 || binary.BigEndian.Uint16(m.bytes[0x103e:]) != 0 {
		t.Fatal("published before all payload writes")
	}
	m.failAddr = 0
	if err := q.Flush(); err != nil || q.head != 2 {
		t.Fatalf("payload retry: %v", err)
	}
}

func FuzzGQIRxChaining(f *testing.F) {
	f.Add([]byte("packet"))
	f.Add(make([]byte, 150))
	f.Add(make([]byte, 254))
	f.Fuzz(func(t *testing.T, packet []byte) {
		if len(packet) == 0 || len(packet) > 254 {
			return
		}
		m := &adminMemory{memory: memory{bytes: make([]byte, 0x8000)}}
		p, _ := NewPageLists(1)
		binary.BigEndian.PutUint64(m.bytes[0x3000:], 0x4000)
		if err := p.Register(m, 1, 1, 0x3000); err != nil {
			t.Fatal(err)
		}
		q, err := NewGQIRxQueue(m, p, 1, 0x1000, 0x2000, 4, 64)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 4; i++ {
			binary.BigEndian.PutUint64(m.bytes[0x2000+i*8:], uint64(i*64))
		}
		if err := q.Doorbell(4); err != nil {
			t.Fatal(err)
		}
		if ok, err := q.Receive(packet); !ok || err != nil {
			t.Fatalf("receive: %v %v", ok, err)
		}
		if string(m.bytes[0x4002:0x4002+len(packet)]) != string(packet) {
			t.Fatal("packet mismatch")
		}
		if q.head != uint32((len(packet)+2+63)/64) {
			t.Fatal("descriptor count mismatch")
		}
	})
}

type observeRXMemory struct {
	*adminMemory
	observe func(uint64)
}

func (m *observeRXMemory) WriteGuest(addr uint64, data []byte) error {
	if err := m.adminMemory.WriteGuest(addr, data); err != nil {
		return err
	}
	if m.observe != nil {
		m.observe(addr)
	}
	return nil
}

func TestGQIRxChainVisibleOnlyWhenComplete(t *testing.T) {
	m := &observeRXMemory{adminMemory: &adminMemory{memory: memory{bytes: make([]byte, 0x8000)}}}
	p, _ := NewPageLists(1)
	q, err := NewGQIRxQueue(m, p, RawAddressingID, 0x1000, 0x2000, 4, 64)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		binary.BigEndian.PutUint64(m.bytes[0x2000+i*8:], uint64(0x4000+i*64))
	}
	if err := q.Doorbell(4); err != nil {
		t.Fatal(err)
	}
	var published []uint64
	m.observe = func(addr uint64) {
		if addr == 0x103c || addr == 0x107c || addr == 0x10bc {
			published = append(published, addr)
		}
		if addr == 0x103c && (binary.BigEndian.Uint16(m.bytes[0x107e:]) != 0x2002 || binary.BigEndian.Uint16(m.bytes[0x10be:]) != 3) {
			t.Fatal("first fragment visible before continuations")
		}
	}
	if ok, err := q.Receive(make([]byte, 150)); !ok || err != nil {
		t.Fatalf("receive: %v %v", ok, err)
	}
	if len(published) != 3 || published[0] != 0x10bc || published[1] != 0x107c || published[2] != 0x103c {
		t.Fatalf("completion order: %#v", published)
	}
}
