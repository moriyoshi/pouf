// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestKVMARM64MMIOBus(t *testing.T) {
	want := errors.New("device failed")
	calls := 0
	device := func(addr uint64, data []byte, write bool) error {
		calls++
		if addr == 0x1004 {
			data[0] = 0xee
			return want
		}
		if write {
			if data[0] != 0x42 {
				t.Fatal("incorrect write data")
			}
		} else {
			data[0] = 0x73
		}
		return nil
	}
	regions := []KVMARM64MMIORegion{{Base: 0x1000, Size: 8, Access: device}}
	bus, err := NewKVMARM64MMIOBus(regions)
	if err != nil {
		t.Fatal(err)
	}
	regions[0].Base = 0 // The bus owns its routing table.
	run := make([]byte, 53)
	binary.LittleEndian.PutUint32(run[8:], 6)
	binary.LittleEndian.PutUint64(run[32:], 0x1000)
	binary.LittleEndian.PutUint32(run[48:], 1)
	run[40], run[52] = 0x42, 1
	if ok, err := bus.Dispatch(run); !ok || err != nil {
		t.Fatalf("write: %v %v", ok, err)
	}
	run[52] = 0
	if ok, err := bus.Dispatch(run); !ok || err != nil || run[40] != 0x73 {
		t.Fatalf("read: %v %v %#x", ok, err, run[40])
	}
	binary.LittleEndian.PutUint64(run[32:], 0x1004)
	if ok, err := bus.Dispatch(run); !ok || !errors.Is(err, want) || run[40] != 0x73 {
		t.Fatalf("failed read: %v %v %#x", ok, err, run[40])
	}
	for _, tc := range []struct {
		addr            uint64
		size            uint32
		write           byte
		reason          uint32
		mapped, invalid bool
	}{
		{0x2000, 1, 0, 6, false, false},
		{0xfff, 2, 0, 6, false, true},
		{0x1007, 2, 0, 6, false, true},
		{^uint64(0), 2, 0, 6, false, true},
		{0x1000, 0, 0, 6, false, true},
		{0x1000, 9, 0, 6, false, true},
		{0x1000, 1, 2, 6, false, true},
		{0x1000, 1, 0, 3, false, true},
	} {
		binary.LittleEndian.PutUint64(run[32:], tc.addr)
		binary.LittleEndian.PutUint32(run[48:], tc.size)
		binary.LittleEndian.PutUint32(run[8:], tc.reason)
		run[52] = tc.write
		ok, err := bus.Dispatch(run)
		if ok != tc.mapped || (err != nil) != tc.invalid {
			t.Errorf("%+v: %v %v", tc, ok, err)
		}
	}
	if calls != 3 {
		t.Fatalf("unexpected device calls: %d", calls)
	}
	if _, err := bus.Dispatch(run[:52]); !errors.Is(err, ErrConfig) {
		t.Fatalf("short exit: %v", err)
	}
	for _, invalid := range [][]KVMARM64MMIORegion{
		{{Base: 1, Access: device}},
		{{Base: ^uint64(0), Size: 2, Access: device}},
		{{Base: 1, Size: 1}},
		{{Base: 1, Size: 2, Access: device}, {Base: 2, Size: 2, Access: device}},
	} {
		if _, err := NewKVMARM64MMIOBus(invalid); !errors.Is(err, ErrConfig) {
			t.Fatalf("invalid regions: %v", err)
		}
	}
}
