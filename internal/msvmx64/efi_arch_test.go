// SPDX-License-Identifier: MIT OR Apache-2.0

package msvmx64

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pouf/internal/testutil/efidisk"
)

func TestEFIFallbackMismatch(t *testing.T) {
	original := efidisk.BootDisk([]byte{0xc3})
	with := func(name string) []byte {
		image := bytes.Clone(original)
		at := bytes.Index(image, []byte("BOOTX64 EFI"))
		if at < 0 {
			t.Fatal("fixture missing EFI fallback entry")
		}
		copy(image[at:at+11], name)
		return image
	}
	arm := with("BOOTAA64EFI")
	both := bytes.Clone(arm)
	at := bytes.Index(both, []byte("BOOTAA64EFI"))
	copy(both[at+32:at+64], both[at:at+32])
	copy(both[at+32:at+43], "BOOTX64 EFI")
	malformed := bytes.Clone(arm)
	badHeader := bytes.Clone(arm)
	badHeader[512+16] ^= 1
	badTable := bytes.Clone(arm)
	badTable[1024+16] ^= 1
	badOverlap := bytes.Clone(arm)
	table := badOverlap[1024 : 1024+128*128]
	table[128] = 1
	copy(table[128+32:128+48], table[32:48])
	hdr := badOverlap[512:1024]
	binary.LittleEndian.PutUint32(hdr[88:], crc32.ChecksumIEEE(table))
	binary.LittleEndian.PutUint32(hdr[16:], 0)
	binary.LittleEndian.PutUint32(hdr[16:], crc32.ChecksumIEEE(hdr[:92]))
	// Reject a cyclic EFI directory chain rather than inferring absence.
	const firstFAT = (2048 + 4) * 512
	binary.LittleEndian.PutUint16(malformed[firstFAT+2*2:], 2)
	for _, tc := range []struct {
		name string
		data []byte
		want bool
	}{
		{"x64", original, false}, {"arm only", arm, true}, {"both", both, false},
		{"cyclic directory", malformed, false}, {"bad GPT header", badHeader, false}, {"bad GPT table", badTable, false}, {"overlapping partitions", badOverlap, false},
		{"truncated", arm[:1200], false}, {"non-GPT", make([]byte, 4096), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := efiFallbackMismatch(bytes.NewReader(tc.data), int64(len(tc.data))); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestEFIFallbackFAT32(t *testing.T) {
	// Two FATs with mirroring disabled and FAT 1 selected; directories include
	// high cluster numbers and a root directory spanning multiple clusters.
	const sector = 512
	const partitionStart = 2048
	const sectors = 131072
	const reserved = 32
	const fatSectors = 1024
	const dataSector = reserved + 2*fatSectors
	const efiCluster = 65538
	const bootCluster = 65539
	le := binary.LittleEndian
	disk := make([]byte, (partitionStart+sectors+33)*sector)
	hdr := disk[sector : 2*sector]
	copy(hdr, "EFI PART")
	le.PutUint32(hdr[8:], 0x10000)
	le.PutUint32(hdr[12:], 92)
	le.PutUint64(hdr[24:], 1)
	le.PutUint64(hdr[32:], partitionStart+sectors+32)
	le.PutUint64(hdr[40:], 34)
	le.PutUint64(hdr[48:], partitionStart+sectors-1)
	le.PutUint64(hdr[72:], 2)
	le.PutUint32(hdr[80:], 1)
	le.PutUint32(hdr[84:], 128)
	entry := disk[2*sector : 2*sector+128]
	copy(entry, []byte{0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b})
	le.PutUint64(entry[32:], partitionStart)
	le.PutUint64(entry[40:], partitionStart+sectors-1)
	le.PutUint32(hdr[88:], crc32.ChecksumIEEE(entry))
	le.PutUint32(hdr[16:], crc32.ChecksumIEEE(hdr[:92]))
	part := disk[partitionStart*sector : (partitionStart+sectors)*sector]
	boot := part[:sector]
	le.PutUint16(boot[11:], sector)
	boot[13] = 1
	le.PutUint16(boot[14:], reserved)
	boot[16] = 2
	le.PutUint32(boot[32:], sectors)
	le.PutUint32(boot[36:], fatSectors)
	le.PutUint16(boot[40:], 0x81)
	le.PutUint32(boot[44:], 2)
	boot[510], boot[511] = 0x55, 0xaa
	fat := part[(reserved+fatSectors)*sector:]
	setFAT := func(cluster, next uint32) { le.PutUint32(fat[cluster*4:], next) }
	setFAT(2, 5)
	for _, n := range []uint32{5, efiCluster, bootCluster} {
		setFAT(n, 0xffffffff) // top reserved bits must be ignored
	}
	cluster := func(n int) []byte { return part[(dataSector+n-2)*sector : (dataSector+n-1)*sector] }
	for i := 0; i < sector; i += 32 {
		cluster(2)[i] = 0xe5
	}
	putDir := func(dst []byte, name string, cluster uint32) {
		copy(dst, name)
		dst[11] = 0x10
		le.PutUint16(dst[20:], uint16(cluster>>16))
		le.PutUint16(dst[26:], uint16(cluster))
	}
	putDir(cluster(5), "EFI        ", efiCluster)
	putDir(cluster(efiCluster), "BOOT       ", bootCluster)
	copy(cluster(bootCluster), "BOOTAA64EFI")
	inspect := func() (bool, bool, bool) {
		return efiFATFallback(bytes.NewReader(disk), partitionStart*sector, int64(len(part)))
	}
	if arm, x64, ok := inspect(); !ok || !arm || x64 || !efiFallbackMismatch(bytes.NewReader(disk), int64(len(disk))) {
		t.Fatalf("FAT32 ARM64-only image: arm=%t x64=%t ok=%t", arm, x64, ok)
	}
	t.Run("runner", func(t *testing.T) {
		firmware := os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE")
		if firmware == "" {
			t.Skip("set POUF_TEST_MSVM_X64_FIRMWARE")
		}
		checkEFIFallbackRunnerDiagnostic(t, firmware, disk)
	})
	copy(cluster(bootCluster)[32:], "BOOTX64 EFI")
	if arm, x64, ok := inspect(); !ok || !arm || !x64 || efiFallbackMismatch(bytes.NewReader(disk), int64(len(disk))) {
		t.Fatalf("FAT32 mixed image: arm=%t x64=%t ok=%t", arm, x64, ok)
	}
	cluster(bootCluster)[32] = 0
	setFAT(2, 2)
	if _, _, ok := inspect(); ok || efiFallbackMismatch(bytes.NewReader(disk), int64(len(disk))) {
		t.Fatal("accepted cyclic FAT32 root directory")
	}
	setFAT(2, 5)
	le.PutUint16(boot[40:], 0x82)
	if _, _, ok := inspect(); ok {
		t.Fatal("accepted an out-of-range active FAT")
	}
	le.PutUint16(boot[40:], 0x81)
	le.PutUint16(boot[42:], 1)
	if _, _, ok := inspect(); ok {
		t.Fatal("accepted an unsupported FAT32 filesystem version")
	}
}

func TestEFIFallbackFAT32Formatted(t *testing.T) {
	for _, tool := range []string{"mkfs.vfat", "mmd", "mcopy"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s unavailable", tool)
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "efi.img")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	const size = 96 << 20
	if err := f.Truncate(size); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	run := func(name string, args ...string) {
		t.Helper()
		if output, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v: %s", name, err, output)
		}
	}
	run("mkfs.vfat", "-F", "32", path)
	run("mmd", "-i", path, "::/EFI", "::/EFI/BOOT")
	loader := filepath.Join(dir, "loader.efi")
	if err := os.WriteFile(loader, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	run("mcopy", "-i", path, loader, "::/EFI/BOOT/BOOTAA64.EFI")
	check := func(wantX64 bool) {
		t.Helper()
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		arm, x64, ok := efiFATFallback(f, 0, size)
		if !ok || !arm || x64 != wantX64 {
			t.Fatalf("formatted FAT32: arm=%t x64=%t ok=%t", arm, x64, ok)
		}
	}
	check(false)
	run("mcopy", "-i", path, loader, "::/EFI/BOOT/BOOTX64.EFI")
	check(true)
}

func TestEFIFallbackRealImages(t *testing.T) {
	for _, tc := range []struct {
		env  string
		want bool
	}{{"POUF_TEST_EFI_ARM64_RAW", true}, {"POUF_TEST_EFI_X64_RAW", false}} {
		path := os.Getenv(tc.env)
		if path == "" {
			t.Skip("set POUF_TEST_EFI_ARM64_RAW and POUF_TEST_EFI_X64_RAW")
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		st, err := f.Stat()
		if err != nil {
			f.Close()
			t.Fatal(err)
		}
		got := efiFallbackMismatch(f, st.Size())
		f.Close()
		if got != tc.want {
			t.Fatalf("%s: got %v want %v", tc.env, got, tc.want)
		}
	}
}

func TestEFIFallbackRunnerDiagnostic(t *testing.T) {
	firmware := os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE")
	if firmware == "" {
		t.Skip("set POUF_TEST_MSVM_X64_FIRMWARE")
	}
	img := efidisk.BootDisk([]byte{0xc3})
	at := bytes.Index(img, []byte("BOOTX64 EFI"))
	if at < 0 {
		t.Fatal("missing boot file")
	}
	copy(img[at:at+11], "BOOTAA64EFI")
	checkEFIFallbackRunnerDiagnostic(t, firmware, img)
}

func checkEFIFallbackRunnerDiagnostic(t *testing.T, firmware string, img []byte) {
	t.Helper()
	dir := t.TempDir()
	disk, qemu := filepath.Join(dir, "disk.raw"), filepath.Join(dir, "fake-qemu")
	if err := os.WriteFile(disk, img, 0600); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(dir, "diagnostic-reported")
	script := fmt.Sprintf("#!/usr/bin/env python3\nimport os,socket,time\nassert os.path.exists(%q), 'diagnostic was not delivered before QEMU start'\ns=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)\ns.connect('network.sock')\nprint('login:',flush=True)\ntime.sleep(10)\n", sentinel)
	if err := os.WriteFile(qemu, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var delivered []string
	result, err := Run(ctx, Config{Image: disk, Firmware: firmware, QEMU: qemu, QEMUData: fakeQEMUData(t), Plugin: fakePlugin(t), ExpectSerial: "login:", Serial: io.Discard, Diagnostic: func(message string) {
		delivered = append(delivered, message)
		if writeErr := os.WriteFile(sentinel, nil, 0600); writeErr != nil {
			t.Errorf("write diagnostic sentinel: %v", writeErr)
		}
	}})
	if err != nil || !result.SourceUnchanged || !result.SerialMatched || len(result.GuestDiagnostics) != 1 || !strings.Contains(result.GuestDiagnostics[0], "ARM64 fallback") {
		t.Fatalf("missing advisory or altered outcome: %+v: %v", result, err)
	}
	if len(delivered) != 1 || delivered[0] != result.GuestDiagnostics[0] {
		t.Fatalf("callback diagnostics %q do not match result %q", delivered, result.GuestDiagnostics)
	}
}

func TestEFIFallbackWrongArchitectureIntegration(t *testing.T) {
	image := os.Getenv("POUF_TEST_EFI_ARM64_IMAGE")
	if image == "" {
		t.Skip("set POUF_TEST_EFI_ARM64_IMAGE and the x64 guest artifact paths")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, err := Run(ctx, Config{
		Image: image, Firmware: os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE"),
		QEMU: os.Getenv("POUF_PLUGIN_QEMU"), QEMUData: os.Getenv("POUF_PLUGIN_FIRMWARE"),
		Plugin: os.Getenv("POUF_PLUGIN_VMBUS_LIBRARY"), Serial: io.Discard,
		MemoryMiB: 2048, ExpectSerial: "login:",
	})
	if !errors.Is(err, context.DeadlineExceeded) || !result.SourceUnchanged || result.SerialMatched || len(result.GuestDiagnostics) != 1 || !strings.Contains(result.GuestDiagnostics[0], "ARM64 fallback") {
		t.Fatalf("unexpected incompatible image outcome: %+v: %v", result, err)
	}
}
