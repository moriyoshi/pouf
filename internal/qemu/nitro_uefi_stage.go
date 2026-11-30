// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/pe"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
)

const nitroDefaultLoader = "/EFI/BOOT/BOOTX64.EFI"
const nitroPathMarker = "POUF_NITRO_PATH_V1\x00"

func nitroBackupPath(loader string) string { return path.Join(path.Dir(loader), "POUFORG.EFI") }

// A deliberately restricted ASCII path avoids mtools wildcards, option
// syntax, traversal and ambiguous FAT names. It names one file on the ESP.
func nitroLoaderPath(s string) (string, error) {
	s = strings.ReplaceAll(s, "\\", "/")
	if !strings.HasPrefix(s, "/") || len(s) > 230 || len(s) < 2 {
		return "", fmt.Errorf("Nitro EFI loader path must be an absolute path of at most 230 ASCII characters")
	}
	for _, part := range strings.Split(s[1:], "/") {
		if part == "" || part == "." || part == ".." || strings.HasSuffix(part, ".") {
			return "", fmt.Errorf("invalid Nitro EFI loader path component")
		}
		for _, c := range part {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
				return "", fmt.Errorf("invalid character in Nitro EFI loader path")
			}
		}
	}
	if strings.EqualFold(path.Base(s), "POUFORG.EFI") {
		return "", fmt.Errorf("Nitro EFI loader cannot use the reserved backup name")
	}
	return s, nil
}

// patchNitroChainPath changes only the versioned configuration embedded in a
// mapped PE section. Reject legacy or ambiguous binaries for custom paths.
func patchNitroChainPath(image []byte, backup string) ([]byte, error) {
	marker := []byte(nitroPathMarker)
	i := bytes.Index(image, marker)
	if i < 0 || bytes.Index(image[i+len(marker):], marker) >= 0 || len(image)-i-len(marker) < 512 {
		return nil, fmt.Errorf("chainloader does not contain one valid configurable-path marker")
	}
	f, err := pe.NewFile(bytes.NewReader(image))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	start, end := uint64(i), uint64(i+len(marker)+512)
	mapped := false
	for _, section := range f.Sections {
		begin := uint64(section.Offset)
		if start >= begin && end >= start && end-begin <= uint64(section.Size) && end-begin <= uint64(section.VirtualSize) {
			mapped = true
			break
		}
	}
	if !mapped {
		return nil, fmt.Errorf("chainloader path configuration is not mapped into its image")
	}
	if len(backup) >= 256 {
		return nil, fmt.Errorf("Nitro EFI backup path too long")
	}
	out := bytes.Clone(image)
	config := out[i+len(marker) : i+len(marker)+512]
	clear(config)
	for j, c := range []byte(strings.ReplaceAll(backup, "/", "\\")) {
		binary.LittleEndian.PutUint16(config[j*2:], uint16(c))
	}
	return out, nil
}

func validateNitroChainloader(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("Nitro chainloader: %w", err)
	}
	if !st.Mode().IsRegular() || st.Size() < 512 || st.Size() > 16<<20 {
		return fmt.Errorf("Nitro chainloader must be a regular EFI image of at most 16 MiB")
	}
	f, err := pe.Open(path)
	if err != nil {
		return fmt.Errorf("Nitro chainloader PE: %w", err)
	}
	defer f.Close()
	hdr, ok := f.OptionalHeader.(*pe.OptionalHeader64)
	if f.Machine != pe.IMAGE_FILE_MACHINE_AMD64 || !ok || hdr.Subsystem != 10 {
		return fmt.Errorf("Nitro chainloader must be an x86-64 EFI application")
	}
	return nil
}

// efiPartition locates one unambiguous EFI system partition on a GPT or
// legacy MBR disk with 512-byte logical sectors. A protective MBR is never
// treated as legacy if its GPT is damaged.
func efiPartition(f *os.File) (int64, int64, error) {
	bad := func() (int64, int64, error) { return 0, 0, fmt.Errorf("invalid or ambiguous EFI system partition") }
	st, err := f.Stat()
	if err != nil || st.Size() < 1024 || st.Size()%512 != 0 {
		return bad()
	}
	var mbr, second [512]byte
	if _, err := f.ReadAt(mbr[:], 0); err != nil {
		return bad()
	}
	if _, err := f.ReadAt(second[:], 512); err != nil {
		return bad()
	}
	if string(second[:8]) == "EFI PART" {
		return gptEFIPartition(f)
	}
	if mbr[510] != 0x55 || mbr[511] != 0xaa {
		return bad()
	}
	type extent struct{ start, end uint64 }
	var occupied []extent
	var offset, length int64
	sectors := uint64(st.Size() / 512)
	for i := 0; i < 4; i++ {
		entry := mbr[446+i*16 : 446+(i+1)*16]
		typ := entry[4]
		if typ == 0xee {
			return bad()
		} // protective or hybrid GPT
		start, size := uint64(binary.LittleEndian.Uint32(entry[8:])), uint64(binary.LittleEndian.Uint32(entry[12:]))
		if typ == 0 || size == 0 {
			continue
		}
		if start == 0 || start >= sectors || size > sectors-start {
			return bad()
		}
		end := start + size
		for _, old := range occupied {
			if start < old.end && old.start < end {
				return bad()
			}
		}
		occupied = append(occupied, extent{start, end})
		if typ == 0xef {
			if length != 0 || size > (1<<30)/512 {
				return bad()
			}
			offset, length = int64(start*512), int64(size*512)
		}
	}
	if length == 0 {
		return bad()
	}
	return offset, length, nil
}

// gptEFIPartition verifies the primary GPT header, table and ESP bounds.
func gptEFIPartition(f *os.File) (int64, int64, error) {
	bad := func() (int64, int64, error) { return 0, 0, fmt.Errorf("invalid or ambiguous GPT EFI system partition") }
	st, err := f.Stat()
	if err != nil || st.Size() < 34*512 || st.Size()%512 != 0 {
		return bad()
	}
	var header [512]byte
	if _, err := f.ReadAt(header[:], 512); err != nil || string(header[:8]) != "EFI PART" {
		return bad()
	}
	le := binary.LittleEndian
	size := le.Uint32(header[12:])
	if size < 92 || size > 512 || le.Uint64(header[24:]) != 1 {
		return bad()
	}
	want := le.Uint32(header[16:])
	le.PutUint32(header[16:], 0)
	if crc32.ChecksumIEEE(header[:size]) != want {
		return bad()
	}
	sectors := uint64(st.Size() / 512)
	first, last := le.Uint64(header[40:]), le.Uint64(header[48:])
	count, entrySize, tableLBA := uint64(le.Uint32(header[80:])), uint64(le.Uint32(header[84:])), le.Uint64(header[72:])
	if first < 2 || first > last || last >= sectors-1 || count == 0 || count > 16384 || entrySize < 128 || entrySize > 4096 || entrySize%8 != 0 || count*entrySize > 16<<20 || tableLBA < 2 || tableLBA >= first || count*entrySize > (first-tableLBA)*512 {
		return bad()
	}
	table := make([]byte, count*entrySize)
	if _, err := f.ReadAt(table, int64(tableLBA*512)); err != nil || crc32.ChecksumIEEE(table) != le.Uint32(header[88:]) {
		return bad()
	}
	espType := []byte{0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b}
	var offset, length int64
	for i := uint64(0); i < count; i++ {
		entry := table[i*entrySize : (i+1)*entrySize]
		if !bytes.Equal(entry[:16], espType) {
			continue
		}
		start, end := le.Uint64(entry[32:]), le.Uint64(entry[40:])
		if length != 0 || start < first || end < start || end > last || end-start+1 > (1<<30)/512 {
			return bad()
		}
		offset, length = int64(start*512), int64((end-start+1)*512)
	}
	if length == 0 {
		return bad()
	}
	espStart, espEnd := uint64(offset/512), uint64((offset+length)/512-1)
	var emptyType [16]byte
	for i := uint64(0); i < count; i++ {
		entry := table[i*entrySize : (i+1)*entrySize]
		if bytes.Equal(entry[:16], emptyType[:]) || bytes.Equal(entry[:16], espType) {
			continue
		}
		start, end := le.Uint64(entry[32:]), le.Uint64(entry[40:])
		if start < first || end < start || end > last || (start <= espEnd && end >= espStart) {
			return bad()
		}
	}
	return offset, length, nil
}

// stageNitroUEFI modifies only a private raw disk. mtools works on a bounded
// temporary partition file, so a malformed filesystem cannot address the rest
// of the disk. The caller must discard the private disk on any error.
func stageNitroUEFI(ctx context.Context, raw, chain, loader string) error {
	loader, err := nitroLoaderPath(loader)
	if err != nil {
		return err
	}
	directory := path.Dir(loader)
	backupPath := nitroBackupPath(loader)
	disk, err := os.OpenFile(raw, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer disk.Close()
	offset, length, err := efiPartition(disk)
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "pouf-nitro-esp-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	partPath := filepath.Join(tmp, "esp.img")
	part, err := os.OpenFile(partPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer part.Close()
	if _, err := io.CopyN(part, io.NewSectionReader(disk, offset, length), length); err != nil {
		return err
	}
	run := func(name string, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, name, args...)
		var output bytes.Buffer
		bounded := &cappedWriter{w: &output, remaining: 1 << 20}
		cmd.Stdout, cmd.Stderr = bounded, bounded
		err := cmd.Run()
		out := output.Bytes()
		if err != nil {
			return nil, fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(string(out)))
		}
		if bounded.remaining == 0 {
			return nil, fmt.Errorf("%s output exceeded limit", name)
		}
		return out, nil
	}
	listingPath := "::" + directory
	if directory != "/" {
		listingPath += "/"
	}
	listing, err := run("mdir", "-b", "-i", partPath, listingPath)
	if err != nil {
		return err
	}
	found := false
	for _, line := range strings.Split(strings.ReplaceAll(string(listing), "\\", "/"), "\n") {
		name := strings.ToUpper(filepath.Base(strings.TrimSpace(line)))
		if name == "POUFORG.EFI" {
			return fmt.Errorf("EFI backup path POUFORG.EFI already exists")
		}
		found = found || name == strings.ToUpper(path.Base(loader))
	}
	if !found {
		return fmt.Errorf("EFI loader %s not found", loader)
	}
	original := filepath.Join(tmp, "original.efi")
	backup := filepath.Join(tmp, "backup.efi")
	for _, args := range [][]string{
		{"-i", partPath, "::" + loader, original},
		{"-n", "-i", partPath, original, "::" + backupPath},
		{"-i", partPath, "::" + backupPath, backup},
	} {
		if _, err := run("mcopy", args...); err != nil {
			return err
		}
	}
	digest := func(path string) ([]byte, error) {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		hash := sha256.New()
		if _, err := io.Copy(hash, f); err != nil {
			return nil, err
		}
		return hash.Sum(nil), nil
	}
	originalDigest, err := digest(original)
	if err != nil {
		return err
	}
	backupDigest, err := digest(backup)
	if err != nil {
		return err
	}
	if !bytes.Equal(originalDigest, backupDigest) {
		return fmt.Errorf("EFI backup does not match the original loader")
	}
	chainSource := chain
	if !strings.EqualFold(backupPath, "/EFI/BOOT/POUFORG.EFI") {
		contents, err := os.ReadFile(chain)
		if err != nil {
			return err
		}
		contents, err = patchNitroChainPath(contents, backupPath)
		if err != nil {
			return err
		}
		chainSource = filepath.Join(tmp, "configured-chain.efi")
		if err := os.WriteFile(chainSource, contents, 0600); err != nil {
			return err
		}
	}
	if _, err := run("mcopy", "-o", "-i", partPath, chainSource, "::"+loader); err != nil {
		return err
	}
	installed := filepath.Join(tmp, "installed.efi")
	if _, err := run("mcopy", "-i", partPath, "::"+loader, installed); err != nil {
		return err
	}
	chainDigest, err := digest(chainSource)
	if err != nil {
		return err
	}
	installedDigest, err := digest(installed)
	if err != nil {
		return err
	}
	if !bytes.Equal(chainDigest, installedDigest) {
		return fmt.Errorf("staged EFI chainloader does not match the requested file")
	}
	if _, err := part.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if _, err := disk.Seek(offset, io.SeekStart); err != nil {
		return err
	}
	_, err = io.CopyN(disk, part, length)
	return err
}
