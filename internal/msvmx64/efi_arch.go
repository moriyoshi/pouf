// SPDX-License-Identifier: MIT OR Apache-2.0

package msvmx64

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"io"
)

// efiFallbackMismatch checks a bounded subset of GPT/FAT16 and FAT32 images. It is an
// advisory only: firmware boot entries can name other paths and unsupported or
// malformed layouts return unknown. It does not infer the kernel architecture.
func efiFallbackMismatch(r io.ReaderAt, size int64) bool {
	const sector = int64(512)
	if size < 2*sector {
		return false
	}
	hdr := make([]byte, sector)
	if !efiRead(r, size, sector, hdr) || string(hdr[:8]) != "EFI PART" {
		return false
	}
	le := binary.LittleEndian
	hdrSize := le.Uint32(hdr[12:])
	if hdrSize < 92 || hdrSize > uint32(sector) || le.Uint64(hdr[24:]) != 1 {
		return false
	}
	headerCRC := le.Uint32(hdr[16:])
	le.PutUint32(hdr[16:], 0)
	if crc32.ChecksumIEEE(hdr[:hdrSize]) != headerCRC {
		return false
	}
	firstUsable, lastUsable := le.Uint64(hdr[40:]), le.Uint64(hdr[48:])
	if firstUsable < 2 || firstUsable > lastUsable || lastUsable >= uint64(size/sector)-1 {
		return false
	}
	table, count, width := le.Uint64(hdr[72:]), le.Uint32(hdr[80:]), le.Uint32(hdr[84:])
	if count == 0 || count > 128 || width < 128 || width > 4096 || width%8 != 0 || table < 2 || table >= firstUsable {
		return false
	}
	start := table * uint64(sector)
	length := uint64(count) * uint64(width)
	if start > uint64(size) || length > uint64(size)-start || length > (firstUsable-table)*uint64(sector) {
		return false
	}
	entries := make([]byte, int(length))
	if !efiRead(r, size, int64(start), entries) || crc32.ChecksumIEEE(entries) != le.Uint32(hdr[88:]) {
		return false
	}
	// EFI system partition GUID in GPT wire byte order.
	guid := []byte{0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b}
	arm, x64, found := false, false, false
	var emptyGUID [16]byte
	var partitions [][2]uint64
	for i := uint32(0); i < count; i++ {
		entry := entries[uint64(i)*uint64(width) : uint64(i+1)*uint64(width)]
		if bytes.Equal(entry[:16], emptyGUID[:]) {
			continue
		}
		first, last := le.Uint64(entry[32:40]), le.Uint64(entry[40:48])
		if first < firstUsable || first > last || last > lastUsable {
			return false
		}
		for _, p := range partitions {
			if first <= p[1] && last >= p[0] {
				return false
			}
		}
		partitions = append(partitions, [2]uint64{first, last})
		if !bytes.Equal(entry[:16], guid) {
			continue
		}
		found = true
		a, x, ok := efiFATFallback(r, int64(first)*sector, int64(last-first+1)*sector)
		if !ok {
			return false
		}
		arm, x64 = arm || a, x64 || x
	}
	return found && arm && !x64
}

func efiRead(r io.ReaderAt, size, offset int64, b []byte) bool {
	if offset < 0 || offset > size || int64(len(b)) > size-offset {
		return false
	}
	n, err := r.ReadAt(b, offset)
	return err == nil && n == len(b)
}

// Only short directory names on ordinary FAT16/FAT32 are recognized. Traversal and
// memory use are bounded, with malformed or unsupported media treated as unknown.
func efiFATFallback(r io.ReaderAt, base, size int64) (arm, x64, ok bool) {
	var boot [512]byte
	read := func(off int64, b []byte) bool {
		if off < 0 || off > size || int64(len(b)) > size-off {
			return false
		}
		n, err := r.ReadAt(b, base+off)
		return err == nil && n == len(b)
	}
	if !read(0, boot[:]) || boot[510] != 0x55 || boot[511] != 0xaa {
		return
	}
	le := binary.LittleEndian
	bps, spc := int64(le.Uint16(boot[11:13])), int64(boot[13])
	reserved, fats, rootEntries, fatSectors := int64(le.Uint16(boot[14:16])), int64(boot[16]), int64(le.Uint16(boot[17:19])), int64(le.Uint16(boot[22:24]))
	total := int64(le.Uint16(boot[19:21]))
	if total == 0 {
		total = int64(le.Uint32(boot[32:36]))
	}
	if bps != 512 || spc == 0 || spc > 128 || spc&(spc-1) != 0 || reserved == 0 || fats < 1 || fats > 2 || rootEntries > 8192 || total <= 0 || total > size/bps {
		return
	}
	fat32 := rootEntries == 0 && fatSectors == 0
	activeFAT := int64(0)
	if fat32 {
		fatSectors = int64(le.Uint32(boot[36:40]))
		if le.Uint16(boot[42:44]) != 0 { // Only FAT32 filesystem version 0 is supported.
			return
		}
		flags := le.Uint16(boot[40:42])
		if flags&0x80 != 0 {
			activeFAT = int64(flags & 0xf)
			if activeFAT >= fats {
				return
			}
		}
	}
	if fatSectors == 0 || (!fat32 && rootEntries == 0) {
		return
	}
	rootSectors := (rootEntries*32 + bps - 1) / bps
	dataSector := reserved + fats*fatSectors + rootSectors
	if dataSector >= total {
		return
	}
	clusters := (total - dataSector) / spc
	if fat32 {
		if clusters < 65525 || clusters >= 0x0ffffff5 || fatSectors*bps < (clusters+2)*4 {
			return
		}
	} else if clusters < 4085 || clusters >= 65525 || fatSectors*bps < (clusters+2)*2 {
		return
	}
	find := func(dir []byte, name string, directory bool) (uint32, bool) {
		for i := 0; i+32 <= len(dir); i += 32 {
			e := dir[i : i+32]
			if e[0] == 0 {
				break
			}
			if e[0] == 0xe5 || e[11]&0x0f == 0x0f || e[11]&0x08 != 0 {
				continue
			}
			if string(e[:11]) == name && (e[11]&0x10 != 0) == directory {
				cluster := uint32(le.Uint16(e[26:28]))
				if fat32 {
					cluster |= uint32(le.Uint16(e[20:22])) << 16
					cluster &= 0x0fffffff
				}
				return cluster, true
			}
		}
		return 0, false
	}
	directory := func(first uint32) ([]byte, bool) {
		n := first
		end := uint32(0xfff8)
		fatWidth := int64(2)
		if fat32 {
			end, fatWidth = 0x0ffffff8, 4
		}
		seen := map[uint32]bool{}
		out := make([]byte, 0)
		for n >= 2 && n < end {
			if n >= uint32(clusters+2) || seen[n] || len(out)+int(spc*bps) > 1<<20 {
				return nil, false
			}
			seen[n] = true
			buf := make([]byte, spc*bps)
			if !read((dataSector+int64(n-2)*spc)*bps, buf) {
				return nil, false
			}
			out = append(out, buf...)
			var v [4]byte
			if !read((reserved+activeFAT*fatSectors)*bps+int64(n)*fatWidth, v[:fatWidth]) {
				return nil, false
			}
			if fat32 {
				n = le.Uint32(v[:]) & 0x0fffffff
			} else {
				n = uint32(le.Uint16(v[:]))
			}
		}
		return out, n >= end
	}
	var root []byte
	if fat32 {
		var valid bool
		root, valid = directory(le.Uint32(boot[44:48]) & 0x0fffffff)
		if !valid {
			return
		}
	} else {
		root = make([]byte, rootSectors*bps)
		if !read((reserved+fats*fatSectors)*bps, root) {
			return
		}
	}
	efi, exists := find(root, "EFI        ", true)
	if !exists {
		return false, false, true
	}
	d, valid := directory(efi)
	if !valid {
		return
	}
	bootDir, exists := find(d, "BOOT       ", true)
	if !exists {
		return false, false, true
	}
	d, valid = directory(bootDir)
	if !valid {
		return
	}
	_, arm = find(d, "BOOTAA64EFI", false)
	_, x64 = find(d, "BOOTX64 EFI", false)
	return arm, x64, true
}
