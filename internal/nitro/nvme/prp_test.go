// SPDX-License-Identifier: MIT OR Apache-2.0

package nvme

import (
	"encoding/binary"
	"errors"
	"math"
	"reflect"
	"testing"
)

var errMissing = errors.New("missing guest memory")

type entries map[uint64]uint64

func (e entries) ReadGuest(address uint64, data []byte) error {
	v, ok := e[address]
	if !ok || len(data) != 8 {
		return errMissing
	}
	binary.LittleEndian.PutUint64(data, v)
	return nil
}
func TestResolvePRPContiguousAndOffset(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		first, second, length uint64
		want                  []Segment
	}{
		{"empty", 0, 0, 0, nil},
		{"one", 0x1100, 0, 64, []Segment{{0x1100, 64}}},
		{"two", 0x1ffc, 0x4000, 20, []Segment{{0x1ffc, 4}, {0x4000, 16}}},
		{"aligned", 0x1000, 0x9000, 8192, []Segment{{0x1000, 4096}, {0x9000, 4096}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolvePRP(nil, 4096, tc.first, tc.second, tc.length)
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("segments=%+v err=%v", got, err)
			}
		})
	}
}
func TestResolvePRPChainedOffsetList(t *testing.T) {
	memory := entries{0x4ff0: 0x8000, 0x4ff8: 0x5000, 0x5000: 0x9000, 0x5008: 0xa000}
	got, err := ResolvePRP(memory, 4096, 0x1ff0, 0x4ff0, 16+4096+4096+8)
	want := []Segment{{0x1ff0, 16}, {0x8000, 4096}, {0x9000, 4096}, {0xa000, 8}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("segments=%+v err=%v", got, err)
	}
}
func TestResolvePRPRejectsInvalidWithoutPartialResult(t *testing.T) {
	cases := []struct {
		name                        string
		mem                         GuestReader
		page, first, second, length uint64
		want                        error
	}{
		{"page-size", nil, 3000, 0x1000, 0, 16, ErrPRP},
		{"too-large", nil, 4096, 0x1000, 0, MaxTransfer + 1, ErrPRP},
		{"first-unaligned", nil, 4096, 0x1001, 0, 16, ErrPRP},
		{"address-overflow", nil, 4096, math.MaxUint64 - 3, 0, 4, ErrPRP},
		{"second-unaligned", nil, 4096, 0x1000, 0x4004, 8192, ErrPRP},
		{"list-unaligned", entries{}, 4096, 0x1000, 0x4004, 8193, ErrPRP},
		{"bad-entry", entries{0x4000: 0x8001}, 4096, 0x1000, 0x4000, 8193, ErrPRP},
		{"read-fault", entries{}, 4096, 0x1000, 0x4000, 8193, errMissing},
		{"cycle", entries{0x4ff8: 0x4000}, 4096, 0x1000, 0x4ff8, 8193, ErrPRP},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			segments, err := ResolvePRP(tc.mem, tc.page, tc.first, tc.second, tc.length)
			if !errors.Is(err, tc.want) || segments != nil {
				t.Fatalf("segments=%+v err=%v want=%v", segments, err, tc.want)
			}
		})
	}
}

type ram []byte

func (m ram) ReadGuest(address uint64, data []byte) error {
	if address > uint64(len(m)) || uint64(len(data)) > uint64(len(m))-address {
		return errMissing
	}
	copy(data, m[address:])
	return nil
}
func (m ram) WriteGuest(address uint64, data []byte) error {
	if address > uint64(len(m)) || uint64(len(data)) > uint64(len(m))-address {
		return errMissing
	}
	copy(m[address:], data)
	return nil
}
func TestPRPGatherScatterAndValidateFirst(t *testing.T) {
	memory := make(ram, 0x9000)
	binary.LittleEndian.PutUint64(memory[0x4000:], 0x6000)
	binary.LittleEndian.PutUint64(memory[0x4008:], 0x7000)
	payload := make([]byte, 4108)
	for i := range payload {
		payload[i] = byte(i)
	}
	if err := WritePRP(memory, 4096, 0x1ff8, 0x4000, payload); err != nil {
		t.Fatal(err)
	}
	got, err := ReadPRP(memory, 4096, 0x1ff8, 0x4000, uint64(len(payload)))
	if err != nil || !reflect.DeepEqual(got, payload) {
		t.Fatalf("gather: %v", err)
	}
	memory[0x1ff8] = 0x55
	binary.LittleEndian.PutUint64(memory[0x4008:], 0x7001)
	if err := WritePRP(memory, 4096, 0x1ff8, 0x4000, payload); !errors.Is(err, ErrPRP) {
		t.Fatalf("invalid list: %v", err)
	}
	if memory[0x1ff8] != 0x55 {
		t.Fatal("wrote data before list validation")
	}
}
