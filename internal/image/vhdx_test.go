// SPDX-License-Identifier: MIT OR Apache-2.0

package image

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestStandaloneVHDXOverlayAndValidation(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img unavailable")
	}
	ctx := context.Background()
	dir := t.TempDir()
	base := filepath.Join(dir, "standalone disk.vhdx")
	if out, err := exec.CommandContext(ctx, "qemu-img", "create", "-f", "vhdx", "--", base, "8M").CombinedOutput(); err != nil {
		t.Fatalf("create VHDX: %v: %s", err, out)
	}
	info, err := Inspect(ctx, base)
	if err != nil || info.Format != "vhdx" || info.VirtualSize != 8<<20 {
		t.Fatalf("inspect VHDX: %+v %v", info, err)
	}
	overlay := filepath.Join(dir, "overlay.qcow2")
	if err := Overlay(ctx, info, overlay); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(ctx, "qemu-img", "compare", "-f", "vhdx", "-F", "qcow2", "--", base, overlay).CombinedOutput(); err != nil {
		t.Fatalf("compare VHDX overlay: %v: %s", err, out)
	}
	if tool, err := exec.LookPath("qemu-io"); err == nil {
		if out, err := exec.CommandContext(ctx, tool, "-f", "qcow2", "-c", "write -P 0x5a 0 512", overlay).CombinedOutput(); err != nil {
			t.Fatalf("write overlay: %v: %s", err, out)
		}
	}
	if digest, err := Digest(ctx, base); err != nil || digest != info.SHA256 {
		t.Fatalf("VHDX source changed: %v", err)
	}
	converted := filepath.Join(dir, "private.qcow2")
	copyInfo, err := ConvertVHDX(ctx, info, converted)
	if err != nil || copyInfo.Format != "qcow2" || copyInfo.VirtualSize != info.VirtualSize {
		t.Fatalf("private VHDX conversion: %+v %v", copyInfo, err)
	}
	if out, err := exec.CommandContext(ctx, "qemu-img", "compare", "-f", "vhdx", "-F", "qcow2", "--", base, converted).CombinedOutput(); err != nil {
		t.Fatalf("compare VHDX conversion: %v: %s", err, out)
	}
	if _, err := ConvertVHDX(ctx, info, converted); err == nil {
		t.Fatal("private conversion overwrote an existing file")
	}
	changed := info
	changed.SHA256 = strings.Repeat("0", 64)
	if _, err := ConvertVHDX(ctx, changed, filepath.Join(dir, "changed.qcow2")); err == nil {
		t.Fatal("private conversion accepted a changed source digest")
	}
	if digest, err := Digest(ctx, base); err != nil || digest != info.SHA256 {
		t.Fatalf("VHDX source changed during conversion: %v", err)
	}

	original, err := os.ReadFile(base)
	if err != nil {
		t.Fatal(err)
	}
	le := binary.LittleEndian
	metadataID := []byte{0x06, 0xa2, 0x7c, 0x8b, 0x90, 0x47, 0x9a, 0x4b, 0xb8, 0xfe, 0x57, 0x5f, 0x05, 0x0f, 0x88, 0x6e}
	paramsID := []byte{0x37, 0x67, 0xa1, 0xca, 0x36, 0xfa, 0x43, 0x4d, 0xb3, 0xb6, 0x33, 0xf0, 0xaa, 0x44, 0xe7, 0x6b}
	sectorID := []byte{0x1d, 0xbf, 0x41, 0x81, 0x6f, 0xa9, 0x09, 0x47, 0xba, 0x47, 0xf2, 0x33, 0xa8, 0xfa, 0xab, 0x5f}
	region := original[192<<10 : 256<<10]
	var metadata int
	for i := 0; i < int(le.Uint32(region[8:12])); i++ {
		e := region[16+i*32 : 16+(i+1)*32]
		if bytes.Equal(e[:16], metadataID) {
			metadata = int(le.Uint64(e[16:24]))
			break
		}
	}
	if metadata == 0 {
		t.Fatal("fixture has no metadata region")
	}
	entryOffset := func(id []byte) int {
		for i := 0; i < int(le.Uint16(original[metadata+10:metadata+12])); i++ {
			e := original[metadata+32+i*32 : metadata+64+i*32]
			if bytes.Equal(e[:16], id) {
				return metadata + int(le.Uint32(e[16:20]))
			}
		}
		t.Fatal("fixture metadata item not found")
		return 0
	}
	params, sector := entryOffset(paramsID), entryOffset(sectorID)
	checksum := func(b []byte) {
		clear(b[4:8])
		le.PutUint32(b[4:8], crc32.Checksum(b, crc32.MakeTable(crc32.Castagnoli)))
	}
	for _, tc := range []struct {
		name   string
		offset int
	}{
		{"one-valid-header", 64 << 10},
		{"one-valid-region-table", 192 << 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := append([]byte(nil), original...)
			b[tc.offset] = 0
			path := filepath.Join(dir, tc.name+".vhdx")
			if err := os.WriteFile(path, b, 0600); err != nil {
				t.Fatal(err)
			}
			if err := inspectVHDX(path, int64(len(b))); err != nil {
				t.Fatalf("valid redundant copy was rejected: %v", err)
			}
		})
	}
	for _, tc := range []struct {
		name, want string
		mutate     func([]byte)
	}{
		{"parent", "differencing", func(b []byte) { le.PutUint32(b[params+4:params+8], 2) }},
		{"4k-sector", "512-byte", func(b []byte) { le.PutUint32(b[sector:sector+4], 4096) }},
		{"active-log", "active log", func(b []byte) {
			for _, off := range []int{64 << 10, 128 << 10} {
				h := b[off : off+4096]
				h[48] = 1
				checksum(h)
			}
		}},
		{"bad-tables", "region table", func(b []byte) { b[192<<10] = 0; b[256<<10] = 0 }},
		{"conflicting-tables", "conflicting", func(b []byte) { r := b[256<<10 : 320<<10]; r[12] = 1; checksum(r) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := append([]byte(nil), original...)
			tc.mutate(b)
			path := filepath.Join(dir, tc.name+".vhdx")
			if err := os.WriteFile(path, b, 0600); err != nil {
				t.Fatal(err)
			}
			if err := inspectVHDX(path, int64(len(b))); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			if tc.name == "parent" {
				fakeDir := t.TempDir()
				marker := filepath.Join(fakeDir, "invoked")
				script := "#!/bin/sh\nprintf called > \"$POUF_IMAGE_TOOL_MARKER\"\nexit 1\n"
				if err := os.WriteFile(filepath.Join(fakeDir, "qemu-img"), []byte(script), 0700); err != nil {
					t.Fatal(err)
				}
				t.Setenv("PATH", fakeDir)
				t.Setenv("POUF_IMAGE_TOOL_MARKER", marker)
				if _, err := Inspect(ctx, path); err == nil || !strings.Contains(err.Error(), "differencing") {
					t.Fatalf("unsafe VHDX not rejected before image tool: %v", err)
				}
				if _, err := os.Stat(marker); !os.IsNotExist(err) {
					t.Fatalf("image tool was invoked for unsafe VHDX: %v", err)
				}
			} else if _, err := Inspect(ctx, path); err == nil {
				t.Fatal("image inspection accepted an unsafe VHDX")
			}
		})
	}
}

// MS-VHDX requires a parser to refuse a file with a region or metadata item
// that is marked required but not understood. Unmarked unknown entries remain
// ignorable, as do known system items marked required.
func TestVHDXRejectsUnknownRequiredEntries(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img unavailable")
	}
	ctx := context.Background()
	dir := t.TempDir()
	base := filepath.Join(dir, "base.vhdx")
	if out, err := exec.CommandContext(ctx, "qemu-img", "create", "-f", "vhdx", "--", base, "8M").CombinedOutput(); err != nil {
		t.Fatalf("create VHDX: %v: %s", err, out)
	}
	original, err := os.ReadFile(base)
	if err != nil {
		t.Fatal(err)
	}
	le := binary.LittleEndian
	metadataID := []byte{0x06, 0xa2, 0x7c, 0x8b, 0x90, 0x47, 0x9a, 0x4b, 0xb8, 0xfe, 0x57, 0x5f, 0x05, 0x0f, 0x88, 0x6e}
	unknownID := []byte{0x50, 0x4f, 0x55, 0x46, 0x00, 0x00, 0x00, 0x40, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}
	paramsID := []byte{0x37, 0x67, 0xa1, 0xca, 0x36, 0xfa, 0x43, 0x4d, 0xb3, 0xb6, 0x33, 0xf0, 0xaa, 0x44, 0xe7, 0x6b}
	var metadata int
	region := original[192<<10 : 256<<10]
	for i := 0; i < int(le.Uint32(region[8:12])); i++ {
		e := region[16+i*32 : 16+(i+1)*32]
		if bytes.Equal(e[:16], metadataID) {
			metadata = int(le.Uint64(e[16:24]))
		}
	}
	if metadata == 0 {
		t.Fatal("fixture has no metadata region")
	}
	checksum := func(b []byte) {
		clear(b[4:8])
		le.PutUint32(b[4:8], crc32.Checksum(b, crc32.MakeTable(crc32.Castagnoli)))
	}
	addRegion := func(b []byte, flags uint32) {
		for _, off := range []int{192 << 10, 256 << 10} {
			r := b[off : off+64<<10]
			n := int(le.Uint32(r[8:12]))
			e := r[16+n*32 : 16+(n+1)*32]
			copy(e, unknownID)
			le.PutUint64(e[16:24], 64<<20)
			le.PutUint32(e[24:28], 1<<20)
			le.PutUint32(e[28:32], flags)
			le.PutUint32(r[8:12], uint32(n+1))
			checksum(r)
		}
	}
	addItem := func(b []byte, id []byte, flags uint32) {
		table := b[metadata : metadata+64<<10]
		n := int(le.Uint16(table[10:12]))
		e := table[32+n*32 : 32+(n+1)*32]
		copy(e, id)
		le.PutUint32(e[16:20], 64<<10)
		le.PutUint32(e[20:24], 0)
		le.PutUint32(e[24:28], flags)
		le.PutUint16(table[10:12], uint16(n+1))
	}
	setItemFlags := func(b []byte, id []byte, flags uint32) {
		table := b[metadata : metadata+64<<10]
		for i := 0; i < int(le.Uint16(table[10:12])); i++ {
			e := table[32+i*32 : 32+(i+1)*32]
			if bytes.Equal(e[:16], id) {
				le.PutUint32(e[24:28], flags)
				return
			}
		}
		t.Fatal("fixture metadata item not found")
	}
	const isUser, isVirtualDisk, isRequired = 1, 2, 4
	for _, tc := range []struct {
		name   string
		mutate func([]byte)
		want   string
	}{
		{"optional-unknown-region", func(b []byte) { addRegion(b, 0) }, ""},
		{"required-unknown-region", func(b []byte) { addRegion(b, 1) }, "unsupported region"},
		{"required-known-regions", func(b []byte) {
			for _, off := range []int{192 << 10, 256 << 10} {
				r := b[off : off+64<<10]
				for i := 0; i < int(le.Uint32(r[8:12])); i++ {
					le.PutUint32(r[16+i*32+28:16+i*32+32], 1)
				}
				checksum(r)
			}
		}, ""},
		{"optional-unknown-item", func(b []byte) { addItem(b, unknownID, isVirtualDisk) }, ""},
		{"optional-unknown-user-item", func(b []byte) { addItem(b, unknownID, isUser) }, ""},
		{"required-unknown-item", func(b []byte) { addItem(b, unknownID, isRequired) }, "unsupported metadata item"},
		{"required-unknown-user-item", func(b []byte) { addItem(b, unknownID, isUser|isRequired) }, "unsupported metadata item"},
		{"required-user-item-with-system-id", func(b []byte) { setItemFlags(b, paramsID, isUser|isRequired) }, "unsupported metadata item"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := append([]byte(nil), original...)
			tc.mutate(b)
			path := filepath.Join(dir, tc.name+".vhdx")
			if err := os.WriteFile(path, b, 0600); err != nil {
				t.Fatal(err)
			}
			err := inspectVHDX(path, int64(len(b)))
			if tc.want == "" && err != nil {
				t.Fatalf("valid VHDX rejected: %v", err)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
	// The unmodified qemu-img image marks its system items required.
	if err := inspectVHDX(base, int64(len(original))); err != nil {
		t.Fatalf("qemu-img VHDX rejected: %v", err)
	}
}
