// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

func TestMSVMPL011ConsoleAndInterrupts(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var output []byte
	var levels []bool
	u, err := NewMSVMPL011(MSVMPL011ConsoleBase, 24_000_000, func() time.Time { return now }, func(b byte) error { output = append(output, b); return nil }, func(level bool) error { levels = append(levels, level); return nil })
	if err != nil {
		t.Fatal(err)
	}
	write := func(off uint64, v uint32) {
		t.Helper()
		var p [4]byte
		binary.LittleEndian.PutUint32(p[:], v)
		if err := u.Access(MSVMPL011ConsoleBase+off, p[:], true); err != nil {
			t.Fatal(err)
		}
	}
	read := func(off uint64) uint32 {
		t.Helper()
		var p [4]byte
		if err := u.Access(MSVMPL011ConsoleBase+off, p[:], false); err != nil {
			t.Fatal(err)
		}
		return binary.LittleEndian.Uint32(p[:])
	}
	if got := read(0x18); got != 0x97 {
		t.Fatalf("initial flags %#x", got)
	}
	if got := read(0xfe0); got != 0x11 {
		t.Fatal("peripheral ID")
	}
	write(0x38, 0x20)
	write(0, 'X')
	if !bytes.Equal(output, []byte{'X'}) || len(levels) != 1 || !levels[0] || read(0x40)&0x20 == 0 {
		t.Fatal("TX delivery/IRQ")
	}
	write(0x44, 0x20)
	if len(levels) != 2 || levels[1] {
		t.Fatal("TX IRQ did not clear")
	}
	write(0x38, 0x50)
	if n, err := u.Receive([]byte("hi")); n != 2 || err != nil {
		t.Fatalf("receive %d %v", n, err)
	}
	deadline, armed := u.Deadline()
	if !armed {
		t.Fatal("missing receive timeout")
	}
	now = deadline
	if err := u.Poll(); err != nil {
		t.Fatal(err)
	}
	if read(0x40)&0x40 == 0 {
		t.Fatal("missing receive timeout IRQ")
	}
	if got := read(0); got != 'h' {
		t.Fatal(got)
	}
	if read(0x40)&0x40 == 0 {
		t.Fatal("partial FIFO read cleared receive timeout")
	}
	if got := read(0); got != 'i' {
		t.Fatal(got)
	}
	if read(0x40)&0x40 != 0 {
		t.Fatal("empty FIFO did not clear receive timeout")
	}
	if read(0x18)&0x10 == 0 {
		t.Fatal("RX FIFO not empty")
	}
	write(0x34, 0)
	if n, err := u.Receive([]byte("abcd")); n != 4 || err != nil {
		t.Fatal(n, err)
	}
	if read(0x40)&0x10 == 0 {
		t.Fatal("RX threshold not asserted")
	}
	_ = read(0)
	if read(0x40)&0x10 != 0 {
		t.Fatal("RX threshold not cleared")
	}
	if err := u.Access(MSVMPL011ConsoleBase+1, make([]byte, 4), true); err == nil {
		t.Fatal("unaligned access accepted")
	}
	var p [4]byte
	binary.LittleEndian.PutUint32(p[:], 1)
	if err := u.Access(MSVMPL011ConsoleBase+0x48, p[:], true); err == nil {
		t.Fatal("DMA enabled without backend")
	}
}
func TestMSVMPL011OverrunAndCallbackFailure(t *testing.T) {
	if _, err := NewMSVMPL011(MSVMPL011ConsoleBase, ^uint64(0), time.Now, func(byte) error { return nil }, func(bool) error { return nil }); !errors.Is(err, ErrConfig) {
		t.Fatalf("overflowing clock accepted: %v", err)
	}
	want := errors.New("output failure")
	u, _ := NewMSVMPL011(MSVMPL011ConsoleBase, 24_000_000, time.Now, func(byte) error { return want }, func(bool) error { return nil })
	if n, err := u.Receive(make([]byte, 33)); n != 32 || err != nil {
		t.Fatal(n, err)
	}
	var data [4]byte
	if err := u.Access(MSVMPL011ConsoleBase+4, data[:], false); err != nil || binary.LittleEndian.Uint32(data[:]) != 8 {
		t.Fatal("missing overrun")
	}
	data[0] = 'x'
	if err := u.Access(MSVMPL011ConsoleBase, data[:], true); !errors.Is(err, want) {
		t.Fatalf("missing transmit error: %v", err)
	}
}

func TestMSVMPL011PartialReadKeepsReceiveDeadline(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	u, err := NewMSVMPL011(MSVMPL011ConsoleBase, 24_000_000, func() time.Time { return now }, func(byte) error { return nil }, func(bool) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	var reg [4]byte
	binary.LittleEndian.PutUint32(reg[:], 0x40)
	if err := u.Access(MSVMPL011ConsoleBase+0x38, reg[:], true); err != nil {
		t.Fatal(err)
	}
	if n, err := u.Receive([]byte("abc")); err != nil || n != 3 {
		t.Fatalf("receive: %d %v", n, err)
	}
	deadline, armed := u.Deadline()
	if !armed {
		t.Fatal("receive timeout was not armed")
	}
	now = deadline.Add(-time.Nanosecond)
	if err := u.Access(MSVMPL011ConsoleBase, reg[:], false); err != nil || reg[0] != 'a' {
		t.Fatalf("partial read: %x %v", reg, err)
	}
	if got, armed := u.Deadline(); !armed || !got.Equal(deadline) {
		t.Fatalf("partial read changed timeout: %v %t", got, armed)
	}
	now = deadline
	if err := u.Poll(); err != nil {
		t.Fatal(err)
	}
	if n, err := u.Receive([]byte("d")); err != nil || n != 1 {
		t.Fatalf("subsequent receive: %d %v", n, err)
	}
	if err := u.Access(MSVMPL011ConsoleBase+0x40, reg[:], false); err != nil || binary.LittleEndian.Uint32(reg[:])&0x40 == 0 {
		t.Fatal("new input cleared the pending timeout")
	}
	binary.LittleEndian.PutUint32(reg[:], 0x40)
	if err := u.Access(MSVMPL011ConsoleBase+0x44, reg[:], true); err != nil {
		t.Fatal(err)
	}
	if err := u.Access(MSVMPL011ConsoleBase+0x40, reg[:], false); err != nil || binary.LittleEndian.Uint32(reg[:])&0x40 != 0 {
		t.Fatal("explicit timeout clear failed")
	}
}

func TestMSVMPL011BufferedInputBackpressure(t *testing.T) {
	u, err := NewMSVMPL011(MSVMPL011ConsoleBase, 24_000_000, time.Now, func(byte) error { return nil }, func(bool) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	input := []byte("0123456789abcdefghijklmnopqrstuvwxyz")
	if n, err := u.ReceiveBuffered(input); n != 32 || err != nil {
		t.Fatalf("first input: %d %v", n, err)
	}
	if n, err := u.ReceiveBuffered(input[32:]); n != 0 || err != nil {
		t.Fatalf("full FIFO: %d %v", n, err)
	}
	var reg [4]byte
	if err := u.Access(MSVMPL011ConsoleBase+4, reg[:], false); err != nil || binary.LittleEndian.Uint32(reg[:]) != 0 {
		t.Fatal("buffered input signaled FIFO overrun")
	}
	for _, want := range input[:32] {
		if err := u.Access(MSVMPL011ConsoleBase, reg[:], false); err != nil || reg[0] != want {
			t.Fatalf("FIFO byte %q: %x %v", want, reg, err)
		}
	}
	if n, err := u.ReceiveBuffered(input[32:]); n != len(input)-32 || err != nil {
		t.Fatalf("retry: %d %v", n, err)
	}
	for _, want := range input[32:] {
		if err := u.Access(MSVMPL011ConsoleBase, reg[:], false); err != nil || reg[0] != want {
			t.Fatalf("retry byte %q: %x %v", want, reg, err)
		}
	}
}
