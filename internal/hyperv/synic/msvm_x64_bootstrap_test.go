// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestMSVMX64PCBootstrap(t *testing.T) {
	layout := MSVMX64FirmwareLayout{ImageBase: MSVMX64FirmwareBase, ImageSize: 6 << 20, BootFV: 0x6e0000, SECImageBase: 0x6e1000, SECEntry: 0x6e2000}
	for _, mib := range []uint32{64, 256, 1024, 2048, 3072, 4096} {
		image, err := BuildMSVMX64PCBootstrap(layout, mib)
		if err != nil {
			t.Fatal(err)
		}
		var boot, entry [8]byte
		binary.LittleEndian.PutUint64(boot[:], layout.BootFV)
		binary.LittleEndian.PutUint64(entry[:], layout.SECEntry)
		if len(image) != 1536 || image[510] != 0x55 || image[511] != 0xaa || bytes.Count(image, boot[:]) != 1 || bytes.Count(image, entry[:]) != 1 {
			t.Fatalf("invalid %d MiB bootstrap", mib)
		}
		image[0] ^= 0xff
		fresh, err := BuildMSVMX64PCBootstrap(layout, mib)
		if err != nil || image[0] == fresh[0] {
			t.Fatal("bootstrap image was not privately copied")
		}
	}
}

func TestMSVMX64PCBootstrapRejectsInvalidLayout(t *testing.T) {
	valid := MSVMX64FirmwareLayout{ImageBase: MSVMX64FirmwareBase, ImageSize: 6 << 20, BootFV: 0x6e0000, SECImageBase: 0x6e1000, SECEntry: 0x6e2000}
	for _, alter := range []func(*MSVMX64FirmwareLayout){
		func(l *MSVMX64FirmwareLayout) { l.ImageBase++ },
		func(l *MSVMX64FirmwareLayout) { l.ImageSize = ^uint64(0) },
		func(l *MSVMX64FirmwareLayout) { l.BootFV-- },
		func(l *MSVMX64FirmwareLayout) { l.SECImageBase = l.BootFV - 1 },
		func(l *MSVMX64FirmwareLayout) { l.SECEntry = l.ImageBase + l.ImageSize },
	} {
		layout := valid
		alter(&layout)
		if _, err := BuildMSVMX64PCBootstrap(layout, 256); !errors.Is(err, ErrConfig) {
			t.Fatalf("accepted invalid layout: %+v, %v", layout, err)
		}
	}
	if _, err := BuildMSVMX64PCBootstrap(valid, 512); !errors.Is(err, ErrConfig) {
		t.Fatalf("accepted unsupported memory size: %v", err)
	}
}

func TestMSVMX64Q35ProbeBootstrap(t *testing.T) {
	layout := MSVMX64FirmwareLayout{ImageBase: MSVMX64FirmwareBase, ImageSize: 6 << 20, BootFV: 0x6e0000, SECImageBase: 0x6e1000, SECEntry: 0x6e2000}
	for _, memory := range []uint32{1024, 2048, 3072, 4096, 6144, 8192} {
		image, err := BuildMSVMX64Q35ProbeBootstrap(layout, memory)
		wantSize := 1536
		if memory == 8192 {
			wantSize = 2048
		}
		if err != nil || len(image) != wantSize || image[510] != 0x55 || image[511] != 0xaa {
			t.Fatalf("invalid %d MiB Q35 bootstrap: %v", memory, err)
		}
		pc, err := BuildMSVMX64PCBootstrap(layout, memory)
		if memory >= 6144 && errors.Is(err, ErrConfig) {
			continue
		}
		if err != nil || bytes.Equal(image, pc) {
			t.Fatalf("%d MiB Q35 bootstrap did not select its dedicated template: %v", memory, err)
		}
	}
	if _, err := BuildMSVMX64Q35ProbeBootstrap(layout, 256); !errors.Is(err, ErrConfig) {
		t.Fatalf("accepted unsupported Q35 memory: %v", err)
	}
	layout.SECEntry = layout.ImageBase + layout.ImageSize
	if _, err := BuildMSVMX64Q35ProbeBootstrap(layout, 2048); !errors.Is(err, ErrConfig) {
		t.Fatalf("accepted invalid firmware layout: %v", err)
	}
}
