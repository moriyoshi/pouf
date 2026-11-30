// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"bytes"
	"errors"
	"sync"
	"syscall"
	"testing"
)

func testMappedRAM(t *testing.T, size int) []byte {
	t.Helper()
	data, err := syscall.Mmap(-1, 0, size, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED|syscall.MAP_ANON)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := syscall.Munmap(data); err != nil {
			t.Error(err)
		}
	})
	return data
}

func TestKVMGuestMemoryBoundaries(t *testing.T) {
	data := testMappedRAM(t, 3*4096)
	regions := []KVMRAMRegion{{GPA: 0x5000, Data: data[8192:]}, {GPA: 0x2000, Data: data[4096:8192]}, {GPA: 0x1000, Data: data[:4096]}}
	m, err := NewKVMGuestMemory(regions)
	if err != nil {
		t.Fatal(err)
	}
	regions[1].GPA = 0x9000 // descriptor mutation must not affect the mapping
	payload := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	if err := m.Write(0x1ffc, payload); err != nil {
		t.Fatal(err)
	}
	out := make([]byte, len(payload))
	if err := m.Read(0x1ffc, out); err != nil || !bytes.Equal(out, payload) {
		t.Fatalf("cross-region read %x: %v", out, err)
	}
	before := append([]byte(nil), data...)
	if err := m.Write(0x2ffc, payload); err == nil {
		t.Fatal("write across hole accepted")
	}
	if !bytes.Equal(data, before) {
		t.Fatal("invalid write partially modified RAM")
	}
	for _, tc := range []struct{ gpa, size uint64 }{{0, 1}, {0x3000, 1}, {0x5fff, 2}, {^uint64(0) - 3, 8}} {
		if err := m.Validate(tc.gpa, tc.size); err == nil {
			t.Errorf("invalid range %#x+%d accepted", tc.gpa, tc.size)
		}
	}
	if err := m.Validate(0x6000, 0); err != nil {
		t.Fatalf("end-of-region empty range: %v", err)
	}
	if err := m.Store32(0x1001, 1); !errors.Is(err, ErrConfig) {
		t.Fatalf("unaligned store: %v", err)
	}
	if _, err := m.Load32(0x3000); err == nil {
		t.Fatal("load from hole accepted")
	}
}

func TestKVMGuestMemoryAtomicFlags(t *testing.T) {
	data := testMappedRAM(t, 4096)
	m, err := NewKVMGuestMemory([]KVMRAMRegion{{GPA: 0, Data: data}})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Store32(0x100, 0); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(bit uint) {
			defer wg.Done()
			if _, err := m.Or32(0x100, uint32(1)<<bit); err != nil {
				t.Error(err)
			}
		}(uint(i))
	}
	wg.Wait()
	if got, err := m.Load32(0x100); err != nil || got != ^uint32(0) {
		t.Fatalf("atomic flags %#x: %v", got, err)
	}
	old, err := m.Or32(0x100, 1)
	if err != nil || old != ^uint32(0) {
		t.Fatalf("atomic previous value %#x: %v", old, err)
	}
}

func TestKVMGuestMemoryRejectsInvalidMappings(t *testing.T) {
	data := testMappedRAM(t, 8192)
	for _, regions := range [][]KVMRAMRegion{
		nil,
		{{GPA: 1, Data: data[:4096]}},
		{{GPA: 0, Data: data[1:4097]}},
		{{GPA: 0, Data: data[:4095]}},
		{{GPA: ^uint64(0) - 4095, Data: data[:4096]}},
		{{GPA: 0, Data: data}, {GPA: 4096, Data: data[:4096]}},
		{{GPA: 0, Data: data[:4096]}, {GPA: 0x2000, Data: data[:4096]}},
	} {
		if _, err := NewKVMGuestMemory(regions); !errors.Is(err, ErrConfig) {
			t.Fatalf("invalid mapping accepted: %v", err)
		}
	}
}
