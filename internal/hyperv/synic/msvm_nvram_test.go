// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"testing"
)

func TestMSVMNVRAMVariables(t *testing.T) {
	m := &testRAM{data: make([]byte, 8192)}
	n, err := NewMSVMInMemoryNVRAM(m)
	if err != nil {
		t.Fatal(err)
	}
	const desc = 128
	const name = 512
	const data = 1024
	put := func(off int, v uint32) { binary.LittleEndian.PutUint32(m.data[desc+off:], v) }
	ptr := func(off int, v uint64) { binary.LittleEndian.PutUint64(m.data[desc+off:], v) }
	request := func(cmd uint32) uint64 {
		t.Helper()
		put(0, cmd)
		if err := n.HandleDescriptor(desc); err != nil {
			t.Fatal(err)
		}
		return binary.LittleEndian.Uint64(m.data[desc+4:])
	}
	copy(m.data[name:], []byte{'A', 0, 0, 0})
	copy(m.data[data:], []byte("hello"))
	put(12, 7)
	ptr(16, name)
	put(24, 4)
	m.data[28] = 1
	ptr(44, data)
	put(52, 5)
	if got := request(1); got != nvSuccess {
		t.Fatalf("set: %d", got)
	}
	put(52, 2)
	if got := request(0); got != nvSmall || binary.LittleEndian.Uint32(m.data[desc+52:]) != 5 {
		t.Fatalf("small buffer: %d", got)
	}
	clear(m.data[data : data+5])
	put(52, 5)
	if got := request(0); got != nvSuccess || string(m.data[data:data+5]) != "hello" {
		t.Fatalf("get: %d %q", got, m.data[data:data+5])
	}
	put(24, 2)
	if got := request(2); got != nvSmall || binary.LittleEndian.Uint32(m.data[desc+24:]) != 4 {
		t.Fatalf("first small: %d", got)
	}
	put(24, 4)
	clear(m.data[name : name+4])
	if got := request(2); got != nvSuccess || string(m.data[name:name+4]) != "A\x00\x00\x00" {
		t.Fatalf("first: %d", got)
	}
	// GetNextVariable's size is the capacity, not the current name length.
	copy(m.data[name+4:], []byte{'X', 0, 'Y', 0})
	put(24, 8)
	if got := request(3); got != nvNotFound {
		t.Fatalf("next: %d", got)
	}
	put(24, 4)
	put(12, 0x20)
	if got := request(1); got != nvUnsupported {
		t.Fatalf("authenticated: %d", got)
	}
	put(12, 7)
	put(52, 0)
	if got := request(1); got != nvSuccess {
		t.Fatalf("delete: %d", got)
	}
	if got := request(0); got != nvNotFound {
		t.Fatalf("deleted: %d", got)
	}
}

func TestMSVMNVRAMRuntimeAndMemoryErrors(t *testing.T) {
	m := &testRAM{data: make([]byte, 4096)}
	n, _ := NewMSVMInMemoryNVRAM(m)
	p := m.data[128:]
	binary.LittleEndian.PutUint32(p, 1)
	binary.LittleEndian.PutUint32(p[12:], 2)
	binary.LittleEndian.PutUint64(p[16:], 512)
	binary.LittleEndian.PutUint32(p[24:], 4)
	binary.LittleEndian.PutUint64(p[44:], 1024)
	binary.LittleEndian.PutUint32(p[52:], 1)
	copy(m.data[512:], []byte{'B', 0, 0, 0})
	m.data[1024] = 42
	call := func(cmd uint32) uint64 {
		t.Helper()
		binary.LittleEndian.PutUint32(p, cmd)
		if err := n.HandleDescriptor(128); err != nil {
			t.Fatal(err)
		}
		return binary.LittleEndian.Uint64(p[4:])
	}
	if got := call(1); got != nvSuccess {
		t.Fatal(got)
	}
	if got := call(5); got != nvSuccess {
		t.Fatal(got)
	}
	if got := call(0); got != nvNotFound {
		t.Fatal(got)
	}
	binary.LittleEndian.PutUint64(p[16:], 5000)
	if got := call(0); got != nvDevice {
		t.Fatalf("invalid guest address: %d", got)
	}
	if err := n.HandleDescriptor(^uint64(0) - 2); err == nil {
		t.Fatal("expected invalid descriptor error")
	}
}
