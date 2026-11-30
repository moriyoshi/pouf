// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package enavfio

import (
	"encoding/binary"
	"errors"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
	"pouf/internal/nitro/ena"
	"pouf/internal/vfiouser"
)

type testMemory struct{}

type testSender struct{}

func (testSender) SendPacket([]byte) error { return nil }

type testIRQ struct{}

func (testIRQ) Notify(uint16) {}

type resetTestSink struct{ resets int }

func (s *resetTestSink) Notify(uint16) {}
func (s *resetTestSink) ResetPending() { s.resets++ }

type resetTestSender struct{ discards int }

func (s *resetTestSender) SendPacket([]byte) error { return nil }
func (s *resetTestSender) DiscardPendingPackets()  { s.discards++ }

func TestRegisterResetDiscardsPendingWork(t *testing.T) {
	irq, sender := &resetTestSink{}, &resetTestSender{}
	r, err := NewRegisterRegion(0, testMemory{}, [6]byte{2}, irq)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.EnableIO(sender, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Handle(regionMessage(10, 0, ena.RegControl, 4, 1, 0, 0, 0)); err != nil {
		t.Fatal(err)
	}
	if irq.resets != 1 || sender.discards != 1 {
		t.Fatalf("guest reset: irq=%d packets=%d", irq.resets, sender.discards)
	}
	if _, err := r.Handle(regionMessage(10, 0, ena.RegControl, 4, 0, 0, 0, 0)); err != nil {
		t.Fatal(err)
	}
	if irq.resets != 1 || sender.discards != 1 {
		t.Fatal("reset deassertion discarded work")
	}
	r.Reset()
	if irq.resets != 2 || sender.discards != 2 {
		t.Fatalf("transport reset: irq=%d packets=%d", irq.resets, sender.discards)
	}
}

func (testMemory) ReadGuest(uint64, []byte) error  { return unix.EIO }
func (testMemory) WriteGuest(uint64, []byte) error { return unix.EIO }

func regionMessage(cmd uint16, index uint32, offset uint64, count uint32, data ...byte) vfiouser.Message {
	b := make([]byte, 16)
	binary.LittleEndian.PutUint64(b, offset)
	binary.LittleEndian.PutUint32(b[8:], index)
	binary.LittleEndian.PutUint32(b[12:], count)
	return vfiouser.Message{Command: cmd, Data: append(b, data...)}
}

func TestRegisterRegion(t *testing.T) {
	r, err := NewRegisterRegion(0, testMemory{}, [6]byte{2, 0, 0, 0, 0, 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	read := func(offset uint64, want uint32) {
		t.Helper()
		body, err := r.Handle(regionMessage(9, 0, offset, 4))
		if err != nil || len(body) != 20 || binary.LittleEndian.Uint32(body[16:]) != want {
			t.Fatalf("register %#x: %x, %v", offset, body, err)
		}
	}
	read(ena.RegVersion, 0x100)
	write := regionMessage(10, 0, ena.RegSQBaseLow, 4, 0, 0x50, 0x34, 0x12)
	if body, err := r.Handle(write); err != nil || len(body) != 16 {
		t.Fatalf("write: %x %v", body, err)
	}
	read(ena.RegSQBaseLow, 0x12345000)
	r.Reset()
	read(ena.RegSQBaseLow, 0)
	for _, m := range []vfiouser.Message{
		regionMessage(9, 1, 0, 4), regionMessage(9, 0, 1, 4), regionMessage(9, 0, 0, 8),
		regionMessage(9, 0, 1<<32, 4), regionMessage(10, 0, 0, 4, 1),
		regionMessage(9, 0, 0, 4, 1), regionMessage(42, 0, 0, 4), {Data: make([]byte, 15)},
	} {
		if _, err := r.Handle(m); !errors.Is(err, unix.EINVAL) {
			t.Fatalf("invalid request %+v: %v", m, err)
		}
	}
	if _, err := r.Handle(regionMessage(9, 0, 0x100, 4)); !errors.Is(err, ena.ErrRegister) {
		t.Fatalf("unknown register: %v", err)
	}
}

func TestPacketEntryPointsSerializeWithMMIO(t *testing.T) {
	r, err := NewRegisterRegion(0, testMemory{}, [6]byte{2, 0, 0, 0, 0, 1}, testIRQ{})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.EnableIO(testSender{}, 2); err != nil {
		t.Fatal(err)
	}
	if err := r.EnableIO(testSender{}, 2); !errors.Is(err, ena.ErrRegister) {
		t.Fatalf("duplicate I/O enable: %v", err)
	}
	if _, accepted, err := r.ReceiveAuto([]byte("frame")); accepted || !errors.Is(err, ena.ErrRegister) {
		t.Fatalf("receive before queue setup: accepted=%v err=%v", accepted, err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				if i == 0 {
					_, err := r.Handle(regionMessage(9, 0, ena.RegStatus, 4))
					if err != nil {
						t.Error(err)
						return
					}
				} else if i == 1 {
					if err := r.SetLink(j%2 == 0); err != nil {
						t.Error(err)
						return
					}
				} else if i == 2 {
					if err := r.PumpTX(); err != nil {
						t.Error(err)
						return
					}
				} else {
					if err := r.KeepAliveTick(); err != nil {
						t.Error(err)
						return
					}
				}
			}
		}(i)
	}
	wg.Wait()
}
