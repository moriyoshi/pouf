// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"testing"
)

// This test-only patch applies to the SHA-256-pinned official NetBSD 11.1
// amd64 install image, after it has been copied. Each record contains a whole
// original EFI-partition sector and its replacement. Validation of every
// sector precedes all writes. The resulting config selects COM1 and the
// default installation entry; it does not alter the input image.
const netbsd11RawSHA256 = "86c67e390eb9817ee9ecdaef5b6656e7d620cabd0bbec6f4fc1f608327fe7d43"
const netbsd11LiveRawSHA256 = "9ed856162f7e92f254ad4a73c552faa144d5b35bf43ffb450c2416a43a6dfba4"

type netbsdSerialSector struct {
	offset        int64
	before, after []byte
}

func netbsdSerialSectors() ([]netbsdSerialSector, error) {
	return readNetBSDSerialSectors("testdata/netbsd11_serial_efi.patch", 6)
}

func readNetBSDSerialSectors(path string, expectedCount int) ([]netbsdSerialSector, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) < 12 || string(data[:8]) != "POUFNS01" {
		return nil, fmt.Errorf("invalid NetBSD serial patch header")
	}
	count := int(binary.LittleEndian.Uint32(data[8:12]))
	const recSize = 8 + 512*2
	if count != expectedCount || len(data) != 12+count*recSize {
		return nil, fmt.Errorf("invalid NetBSD serial patch length")
	}
	records := make([]netbsdSerialSector, count)
	var last int64 = -512
	for i := range records {
		rec := data[12+i*recSize:]
		off := binary.LittleEndian.Uint64(rec[:8])
		if off > 0x8100000-512 || off < 0x100000 || off%512 != 0 || int64(off) <= last {
			return nil, fmt.Errorf("invalid NetBSD serial patch offset")
		}
		records[i] = netbsdSerialSector{int64(off), rec[8:520], rec[520:1032]}
		last = int64(off)
	}
	return records, nil
}

func applyNetBSD11SerialPatch(f *os.File) error {
	return applyNetBSDSerialPatch(f, "testdata/netbsd11_serial_efi.patch", 6)
}

func applyNetBSDSerialPatch(f *os.File, path string, count int) error {
	records, err := readNetBSDSerialSectors(path, count)
	if err != nil {
		return err
	}
	for _, rec := range records {
		var data [512]byte
		if _, err = f.ReadAt(data[:], rec.offset); err != nil {
			return err
		}
		if !bytes.Equal(data[:], rec.before) {
			return fmt.Errorf("NetBSD serial patch: unexpected sector at %#x", rec.offset)
		}
	}
	for _, rec := range records {
		n, err := f.WriteAt(rec.after, rec.offset)
		if err != nil {
			return err
		}
		if n != len(rec.after) {
			return io.ErrShortWrite
		}
	}
	return f.Sync()
}

func TestNetBSD11SerialPatchValidatesBeforeWriting(t *testing.T) {
	records, err := netbsdSerialSectors()
	if err != nil {
		t.Fatal(err)
	}
	config := []byte("consdev=com0,115200\ntimeout=0\nmenu=Install NetBSD:boot\n")
	found := false
	for _, rec := range records {
		found = found || bytes.Contains(rec.after, config)
	}
	if !found {
		t.Fatal("serial patch does not contain the expected boot configuration")
	}
	f, err := os.CreateTemp(t.TempDir(), "efi-*.raw")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, rec := range records {
		if _, err := f.WriteAt(rec.before, rec.offset); err != nil {
			t.Fatal(err)
		}
	}
	last := records[len(records)-1]
	if _, err := f.WriteAt([]byte{last.before[0] ^ 0xff}, last.offset); err != nil {
		t.Fatal(err)
	}
	if err := applyNetBSD11SerialPatch(f); err == nil {
		t.Fatal("modified sector accepted")
	}
	first := records[0]
	got := make([]byte, 512)
	if _, err := f.ReadAt(got, first.offset); err != nil || !bytes.Equal(got, first.before) {
		t.Fatal("patch wrote before validating all sectors")
	}
	if _, err := f.WriteAt(last.before, last.offset); err != nil {
		t.Fatal(err)
	}
	if err := applyNetBSD11SerialPatch(f); err != nil {
		t.Fatal(err)
	}
	for _, rec := range records {
		if _, err := f.ReadAt(got, rec.offset); err != nil || !bytes.Equal(got, rec.after) {
			t.Fatalf("sector %#x not patched: %v", rec.offset, err)
		}
	}
}

func TestNetBSD11LiveSerialPatch(t *testing.T) {
	records, err := readNetBSDSerialSectors("testdata/netbsd11_live_serial_efi.patch", 5)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, rec := range records {
		found = found || bytes.Contains(rec.after, []byte("consdev=com0,115200\ntimeout=0\nmenu=Boot NetBSD:boot\n"))
	}
	if !found {
		t.Fatal("live patch does not select serial console and boot")
	}
}
