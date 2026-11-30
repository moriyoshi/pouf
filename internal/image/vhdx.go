// SPDX-License-Identifier: MIT OR Apache-2.0

package image

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"os"
)

// VHDX header, region and metadata layouts are from Microsoft's open format
// specification: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-vhdx/
// This is a conservative self-contained-image check, not a general VHDX parser.
func inspectVHDX(path string, fileSize int64) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	read := func(off uint64, size int) ([]byte, error) {
		if fileSize < 0 || off > uint64(fileSize) || uint64(size) > uint64(fileSize)-off {
			return nil, fmt.Errorf("VHDX structure outside file")
		}
		b := make([]byte, size)
		_, err := f.ReadAt(b, int64(off))
		if err != nil && err != io.EOF {
			return nil, err
		}
		if err != nil {
			return nil, fmt.Errorf("truncated VHDX structure")
		}
		return b, nil
	}
	signature, err := read(0, 8)
	if err != nil || string(signature) != "vhdxfile" {
		return fmt.Errorf("invalid VHDX file signature")
	}
	le := binary.LittleEndian
	validChecksum := func(b []byte, signature string) bool {
		if len(b) < 16 || string(b[:4]) != signature {
			return false
		}
		want := le.Uint32(b[4:8])
		copyBuf := append([]byte(nil), b...)
		clear(copyBuf[4:8])
		return crc32.Checksum(copyBuf, crc32.MakeTable(crc32.Castagnoli)) == want
	}
	var active []byte
	for _, off := range []uint64{64 << 10, 128 << 10} {
		h, e := read(off, 4096)
		if e != nil || !validChecksum(h, "head") {
			continue
		}
		if active == nil || le.Uint64(h[8:16]) > le.Uint64(active[8:16]) {
			active = h
		} else if le.Uint64(h[8:16]) == le.Uint64(active[8:16]) && !bytes.Equal(h, active) {
			return fmt.Errorf("ambiguous VHDX headers")
		}
	}
	if active == nil {
		return fmt.Errorf("no valid VHDX header")
	}
	if le.Uint16(active[66:68]) != 1 {
		return fmt.Errorf("unsupported VHDX version")
	}
	if !bytes.Equal(active[48:64], make([]byte, 16)) {
		return fmt.Errorf("VHDX with an active log is unsupported; cleanly close or convert it first")
	}
	var region []byte
	for _, off := range []uint64{192 << 10, 256 << 10} {
		table, e := read(off, 64<<10)
		if e != nil || !validChecksum(table, "regi") {
			continue
		}
		if region != nil && !bytes.Equal(region, table) {
			return fmt.Errorf("conflicting VHDX region tables")
		}
		region = table
	}
	if region == nil {
		return fmt.Errorf("no valid VHDX region table")
	}
	count := le.Uint32(region[8:12])
	if count > 2047 {
		return fmt.Errorf("invalid VHDX region count")
	}
	// MS-VHDX 2.2.3.2: a region entry with Required set must be understood.
	// The only regions the specification defines are the BAT and metadata.
	metadataID := [16]byte{0x06, 0xa2, 0x7c, 0x8b, 0x90, 0x47, 0x9a, 0x4b, 0xb8, 0xfe, 0x57, 0x5f, 0x05, 0x0f, 0x88, 0x6e}
	batID := [16]byte{0x66, 0x77, 0xc2, 0x2d, 0x23, 0xf6, 0x00, 0x42, 0x9d, 0x64, 0x11, 0x5e, 0x9b, 0xfd, 0x4a, 0x08}
	var base uint64
	var regionSize uint32
	for i := uint32(0); i < count; i++ {
		e := region[16+i*32 : 16+(i+1)*32]
		if le.Uint32(e[28:32])&1 != 0 && !bytes.Equal(e[:16], metadataID[:]) && !bytes.Equal(e[:16], batID[:]) {
			return fmt.Errorf("VHDX requires an unsupported region")
		}
		if bytes.Equal(e[:16], metadataID[:]) {
			if base != 0 {
				return fmt.Errorf("duplicate VHDX metadata region")
			}
			base, regionSize = le.Uint64(e[16:24]), le.Uint32(e[24:28])
		}
	}
	if base < 1<<20 || base%(1<<20) != 0 || regionSize < 1<<20 || regionSize%(1<<20) != 0 || base > uint64(fileSize) || uint64(regionSize) > uint64(fileSize)-base {
		return fmt.Errorf("invalid VHDX metadata region")
	}
	table, err := read(base, 64<<10)
	if err != nil {
		return err
	}
	if string(table[:8]) != "metadata" {
		return fmt.Errorf("invalid VHDX metadata table")
	}
	entries := le.Uint16(table[10:12])
	if entries > 2047 {
		return fmt.Errorf("invalid VHDX metadata count")
	}
	paramsID := [16]byte{0x37, 0x67, 0xa1, 0xca, 0x36, 0xfa, 0x43, 0x4d, 0xb3, 0xb6, 0x33, 0xf0, 0xaa, 0x44, 0xe7, 0x6b}
	sectorID := [16]byte{0x1d, 0xbf, 0x41, 0x81, 0x6f, 0xa9, 0x09, 0x47, 0xba, 0x47, 0xf2, 0x33, 0xa8, 0xfa, 0xab, 0x5f}
	parentID := [16]byte{0x2d, 0x5f, 0xd3, 0xa8, 0x0b, 0xb3, 0x4d, 0x45, 0xab, 0xf7, 0xd3, 0xd8, 0x48, 0x34, 0xab, 0x0c}
	// MS-VHDX 2.6.1.2 and 2.6.2: an IsRequired item must be understood. The
	// remaining system items are virtual disk size, page 83 data and physical
	// sector size; qemu-img validates their contents.
	knownItems := [][16]byte{paramsID, sectorID,
		{0x24, 0x42, 0xa5, 0x2f, 0x1b, 0xcd, 0x76, 0x48, 0xb2, 0x11, 0x5d, 0xbe, 0xd8, 0x3b, 0xf4, 0xb8},
		{0xab, 0x12, 0xca, 0xbe, 0xe6, 0xb2, 0x23, 0x45, 0x93, 0xef, 0xc3, 0x09, 0xe0, 0x00, 0xc7, 0x46},
		{0xc7, 0x48, 0xa3, 0xcd, 0x5d, 0x44, 0x71, 0x44, 0x9c, 0xc9, 0xe9, 0x88, 0x52, 0x51, 0xc5, 0x56},
	}
	foundParams, foundSector := false, false
	for i := uint16(0); i < entries; i++ {
		e := table[32+int(i)*32 : 32+(int(i)+1)*32]
		if bytes.Equal(e[:16], parentID[:]) {
			return fmt.Errorf("VHDX parent locators are unsupported")
		}
		if flags := le.Uint32(e[24:28]); flags&4 != 0 {
			known := false
			for _, id := range knownItems {
				known = known || (flags&1 == 0 && bytes.Equal(e[:16], id[:]))
			}
			if !known {
				return fmt.Errorf("VHDX requires an unsupported metadata item")
			}
		}
		isParams, isSector := bytes.Equal(e[:16], paramsID[:]), bytes.Equal(e[:16], sectorID[:])
		if !isParams && !isSector {
			continue
		}
		off, length := le.Uint32(e[16:20]), le.Uint32(e[20:24])
		need := uint32(4)
		if isParams {
			need = 8
		}
		if off < 64<<10 || length != need || off > regionSize || length > regionSize-off {
			return fmt.Errorf("invalid VHDX metadata item")
		}
		data, err := read(base+uint64(off), int(length))
		if err != nil {
			return err
		}
		if isParams {
			if foundParams {
				return fmt.Errorf("duplicate VHDX file parameters")
			}
			foundParams = true
			flags := le.Uint32(data[4:8])
			if flags & ^uint32(1) != 0 {
				return fmt.Errorf("differencing or unsupported VHDX file parameters")
			}
		} else {
			if foundSector {
				return fmt.Errorf("duplicate VHDX logical sector size")
			}
			foundSector = true
			if le.Uint32(data) != 512 {
				return fmt.Errorf("only VHDX images with 512-byte logical sectors are supported")
			}
		}
	}
	if !foundParams || !foundSector {
		return fmt.Errorf("missing VHDX file parameters or logical sector size")
	}
	return nil
}
