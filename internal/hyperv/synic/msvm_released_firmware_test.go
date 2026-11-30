// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"bytes"
	"debug/pe"
	"os"
	"testing"
)

func TestReleasedFirmwareRequiresExactDigest(t *testing.T) {
	input := make([]byte, 4096)
	input[2] = 42
	before := append([]byte(nil), input...)
	if _, err := PrepareReleasedMSVMARM64(input); err == nil {
		t.Fatal("unknown firmware accepted")
	}
	if !bytes.Equal(input, before) {
		t.Fatal("input modified on failure")
	}
}

func TestReleasedFirmwarePrivateCopy(t *testing.T) {
	path := os.Getenv("POUF_TEST_MSVM_RELEASE_FIRMWARE")
	if path == "" {
		t.Skip("set POUF_TEST_MSVM_RELEASE_FIRMWARE to the pinned release")
	}
	input, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	patched, err := PrepareReleasedMSVMARM64(input)
	if err != nil {
		t.Fatal(err)
	}
	// Confirm every selected site belongs to an executable ARM64 PE section.
	// The exact digest gate above makes scanning the bundled image safe here.
	covered := make(map[uint32]bool)
	for i := 0; i+64 < len(input); i++ {
		if input[i] != 'M' || input[i+1] != 'Z' {
			continue
		}
		f, err := pe.NewFile(bytes.NewReader(input[i:]))
		if err != nil {
			continue
		}
		if f.Machine == pe.IMAGE_FILE_MACHINE_ARM64 {
			for _, sec := range f.Sections {
				if sec.Characteristics&0x20000000 == 0 {
					continue
				}
				start, end := uint64(i)+uint64(sec.Offset), uint64(i)+uint64(sec.Offset)+uint64(sec.Size)
				if end > uint64(len(input)) {
					continue
				}
				for _, off := range releasedMSVMHVCOffsets {
					if uint64(off) >= start && uint64(off)+4 <= end {
						covered[off] = true
					}
				}
			}
		}
		f.Close()
	}
	for _, off := range releasedMSVMHVCOffsets {
		if !covered[off] {
			t.Fatalf("HVC site %#x outside executable PE", off)
		}
	}
	differences := 0
	for i := range input {
		if input[i] != patched[i] {
			differences++
			if i%4 != 0 || input[i] != 0x22 || patched[i] != 0x02 {
				t.Fatalf("unexpected changed byte at %#x", i)
			}
		}
	}
	if differences != len(releasedMSVMHVCOffsets) {
		t.Fatalf("changed %d bytes", differences)
	}
	altered := append([]byte(nil), input...)
	altered[len(altered)-1] ^= 1
	before := append([]byte(nil), altered...)
	if _, err := PrepareReleasedMSVMARM64(altered); err == nil || !bytes.Equal(altered, before) {
		t.Fatal("altered input accepted or modified")
	}
	if _, err := PrepareReleasedMSVMARM64(patched); err == nil {
		t.Fatal("modified firmware accepted")
	}
}
