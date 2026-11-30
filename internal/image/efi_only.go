// SPDX-License-Identifier: MIT OR Apache-2.0

package image

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
)

// ValidateEFIOnlyGPT accepts a raw 512-byte-sector GPT image with exactly one
// EFI system partition. It checks the primary GPT; it does not inspect the
// filesystem contents or guarantee which filesystem a guest will mount.
func ValidateEFIOnlyGPT(r io.ReaderAt, size int64) error {
	const sector = uint64(512)
	invalid := func(reason string) error { return fmt.Errorf("invalid EFI-only GPT: %s", reason) }
	if size < 3*int64(sector) || size%int64(sector) != 0 {
		return invalid("invalid disk size")
	}
	sectors := uint64(size) / sector
	h := make([]byte, sector)
	if _, err := r.ReadAt(h, int64(sector)); err != nil || string(h[:8]) != "EFI PART" {
		return invalid("missing primary header")
	}
	le := binary.LittleEndian
	hsize := le.Uint32(h[12:16])
	if le.Uint32(h[8:12]) != 0x10000 || hsize < 92 || hsize > uint32(sector) || le.Uint64(h[24:32]) != 1 || le.Uint64(h[32:40]) != sectors-1 {
		return invalid("invalid primary header")
	}
	checksum := le.Uint32(h[16:20])
	le.PutUint32(h[16:20], 0)
	if crc32.ChecksumIEEE(h[:hsize]) != checksum {
		return invalid("header checksum")
	}
	first, last := le.Uint64(h[40:48]), le.Uint64(h[48:56])
	table, count, width := le.Uint64(h[72:80]), le.Uint32(h[80:84]), le.Uint32(h[84:88])
	if first < 2 || first > last || last >= sectors-1 || table < 2 || table >= first || count == 0 || count > 16384 || width < 128 || width > 4096 || width%8 != 0 {
		return invalid("invalid partition table geometry")
	}
	length := uint64(count) * uint64(width)
	if length > 16*1024*1024 || length > (first-table)*sector {
		return invalid("partition table exceeds its bounds")
	}
	entries := make([]byte, int(length))
	if _, err := r.ReadAt(entries, int64(table*sector)); err != nil || crc32.ChecksumIEEE(entries) != le.Uint32(h[88:92]) {
		return invalid("partition table checksum or read")
	}
	efi := [16]byte{0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b}
	var zero [16]byte
	found := false
	for i := uint32(0); i < count; i++ {
		entry := entries[uint64(i)*uint64(width) : uint64(i+1)*uint64(width)]
		if bytes.Equal(entry[:16], zero[:]) {
			continue
		}
		if found || !bytes.Equal(entry[:16], efi[:]) || bytes.Equal(entry[16:32], zero[:]) {
			return invalid("expected exactly one EFI system partition")
		}
		start, end := le.Uint64(entry[32:40]), le.Uint64(entry[40:48])
		if start < first || start > end || end > last {
			return invalid("partition outside usable space")
		}
		found = true
	}
	if !found {
		return invalid("missing EFI system partition")
	}
	return nil
}
