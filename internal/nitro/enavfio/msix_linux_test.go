// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package enavfio

import (
	"encoding/binary"
	"testing"

	"golang.org/x/sys/unix"
	"pouf/internal/nitro/ena"
	"pouf/internal/vfiouser"
)

type msixMemory []byte

func (m msixMemory) ReadGuest(a uint64, b []byte) error {
	if a > uint64(len(m)) || uint64(len(b)) > uint64(len(m))-a {
		return unix.EFAULT
	}
	copy(b, m[a:])
	return nil
}
func (m msixMemory) WriteGuest(a uint64, b []byte) error {
	if a > uint64(len(m)) || uint64(len(b)) > uint64(len(m))-a {
		return unix.EFAULT
	}
	copy(m[a:], b)
	return nil
}

type msixSink struct {
	msix *vfiouser.MSIX
	err  error
}

func (s *msixSink) Notify(vector uint16) { s.err = s.msix.Raise(uint32(vector)) }

func TestAdminCompletionMSIXPendingUntilUnmasked(t *testing.T) {
	irq, err := vfiouser.NewIRQSet(2, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer irq.Close()
	fd, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	data := make([]byte, 20)
	for i, v := range []uint32{20, 0x24, 2, 0, 1} {
		binary.LittleEndian.PutUint32(data[i*4:], v)
	}
	if err := irq.Configure(vfiouser.Message{Data: data, FDs: []int{fd}}); err != nil {
		t.Fatal(err)
	}
	msix, err := vfiouser.NewMSIX(2, irq.Signal)
	if err != nil {
		t.Fatal(err)
	}
	if err := msix.SetControl(true, false); err != nil {
		t.Fatal(err)
	}
	sink := &msixSink{msix: msix}
	mem := make(msixMemory, 0x4000)
	r, err := NewRegisterRegion(0, mem, [6]byte{2, 0, 0, 0, 0, 1}, sink)
	if err != nil {
		t.Fatal(err)
	}
	write := func(offset, value uint32) {
		t.Helper()
		var data [4]byte
		binary.LittleEndian.PutUint32(data[:], value)
		if _, err := r.Handle(regionMessage(10, 0, uint64(offset), 4, data[:]...)); err != nil {
			t.Fatalf("write register %#x: %v", offset, err)
		}
	}
	binary.LittleEndian.PutUint16(mem[0x1000:], 23)
	mem[0x1002], mem[0x1003], mem[0x1011] = 8, 1, 1
	write(ena.RegSQBaseLow, 0x1000)
	write(ena.RegCQBaseLow, 0x2000)
	write(ena.RegSQCaps, 64<<16|2)
	write(ena.RegCQCaps, 64<<16|2)
	write(ena.RegInterruptMask, 0)
	write(ena.RegAdminDoorbell, 1)
	if sink.err != nil {
		t.Fatal(sink.err)
	}
	if mem[0x2002] != 0 || mem[0x2003] != 1 {
		t.Fatalf("admin completion: %x", mem[0x2000:0x2008])
	}
	var word [8]byte
	if err := msix.ReadPBA(0, word[:]); err != nil || binary.LittleEndian.Uint64(word[:]) != 1 {
		t.Fatalf("pending bit %x: %v", word, err)
	}
	if _, err := unix.Read(fd, word[:]); err != unix.EAGAIN {
		t.Fatalf("masked interrupt delivered: %v", err)
	}
	if err := msix.WriteTable(12, []byte{0}); err != nil {
		t.Fatal(err)
	}
	if n, err := unix.Read(fd, word[:]); err != nil || n != 8 || binary.NativeEndian.Uint64(word[:]) != 1 {
		t.Fatalf("unmasked interrupt: %x %v", word, err)
	}
}
