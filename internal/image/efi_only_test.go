// SPDX-License-Identifier: MIT OR Apache-2.0

package image

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"testing"
)

func TestValidateEFIOnlyGPT(t *testing.T) {
	const sector = 512
	le := binary.LittleEndian
	fixture := func() []byte {
		d := make([]byte, 100*sector)
		h, table := d[sector:2*sector], d[2*sector:34*sector]
		copy(h, "EFI PART")
		le.PutUint32(h[8:], 0x10000)
		le.PutUint32(h[12:], 92)
		le.PutUint64(h[24:], 1)
		le.PutUint64(h[32:], 99)
		le.PutUint64(h[40:], 34)
		le.PutUint64(h[48:], 66)
		le.PutUint64(h[72:], 2)
		le.PutUint32(h[80:], 128)
		le.PutUint32(h[84:], 128)
		copy(table, []byte{0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b})
		table[16] = 1
		le.PutUint64(table[32:], 34)
		le.PutUint64(table[40:], 60)
		return d
	}
	checksum := func(d []byte) {
		h, table := d[sector:2*sector], d[2*sector:34*sector]
		le.PutUint32(h[88:], crc32.ChecksumIEEE(table))
		le.PutUint32(h[16:], 0)
		le.PutUint32(h[16:], crc32.ChecksumIEEE(h[:92]))
	}
	tests := []struct {
		name   string
		change func([]byte)
		valid  bool
	}{
		{"one EFI partition", func([]byte) {}, true},
		{"no partition", func(d []byte) { clear(d[2*sector : 2*sector+128]) }, false},
		{"second partition", func(d []byte) { copy(d[2*sector+128:], d[2*sector:2*sector+128]) }, false},
		{"wrong type", func(d []byte) { d[2*sector] ^= 1 }, false},
		{"missing partition ID", func(d []byte) { clear(d[2*sector+16 : 2*sector+32]) }, false},
		{"out of bounds", func(d []byte) { le.PutUint64(d[2*sector+40:], 67) }, false},
		{"table overlaps partitions", func(d []byte) { le.PutUint64(d[sector+40:], 33) }, false},
		{"wrong backup position", func(d []byte) { le.PutUint64(d[sector+32:], 98) }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := fixture()
			tt.change(d)
			checksum(d)
			if err := ValidateEFIOnlyGPT(bytes.NewReader(d), int64(len(d))); (err == nil) != tt.valid {
				t.Fatalf("valid=%v, error=%v", tt.valid, err)
			}
		})
	}
	d := fixture()
	checksum(d)
	d[2*sector+17] ^= 1
	if err := ValidateEFIOnlyGPT(bytes.NewReader(d), int64(len(d))); err == nil {
		t.Fatal("accepted corrupted partition table")
	}
	d = fixture()
	checksum(d)
	d[sector+56] ^= 1
	if err := ValidateEFIOnlyGPT(bytes.NewReader(d), int64(len(d))); err == nil {
		t.Fatal("accepted corrupted header")
	}
	if err := ValidateEFIOnlyGPT(bytes.NewReader(d[:sector]), int64(len(d))); err == nil {
		t.Fatal("accepted truncated image")
	}
}
