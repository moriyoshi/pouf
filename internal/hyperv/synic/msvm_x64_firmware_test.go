// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"testing"
)

func testMSVMX64Image() []byte {
	const secOffset = (6 << 20) - (128 << 10)
	image := make([]byte, 6<<20)
	for i := range image {
		image[i] = 0xff
	}
	makeFV := func(offset, length int) {
		h := image[offset : offset+72]
		clear(h)
		binary.LittleEndian.PutUint64(h[32:40], uint64(length))
		copy(h[40:44], "_FVH")
		binary.LittleEndian.PutUint32(h[44:48], 0x800)
		binary.LittleEndian.PutUint16(h[48:50], 72)
		h[55] = 2
		var sum uint16
		for i := 0; i < len(h); i += 2 {
			sum += binary.LittleEndian.Uint16(h[i:])
		}
		binary.LittleEndian.PutUint16(h[50:52], -sum)
	}
	makeFV(0, secOffset)
	makeFV(secOffset, 128<<10)
	file := image[secOffset+72:]
	clear(file[:24+4+0x300])
	file[18] = 3
	fileSize := 24 + 4 + 0x300
	file[20], file[21], file[22] = byte(fileSize&255), byte(fileSize>>8), byte(fileSize>>16)
	file[23] = 0xf8
	var fileSum byte
	for i, b := range file[:24] {
		if i != 17 && i != 23 {
			fileSum += b
		}
	}
	file[16] = -fileSum
	sectionSize := 4 + 0x300
	file[24], file[25], file[26], file[27] = byte(sectionSize&255), byte(sectionSize>>8), byte(sectionSize>>16), 0x10
	p := file[28 : 28+0x300]
	copy(p, "MZ")
	binary.LittleEndian.PutUint32(p[0x3c:], 0x80)
	copy(p[0x80:], "PE\x00\x00")
	binary.LittleEndian.PutUint16(p[0x84:], 0x8664)
	binary.LittleEndian.PutUint16(p[0x86:], 1)
	binary.LittleEndian.PutUint16(p[0x94:], 240)
	opt := p[0x98:]
	binary.LittleEndian.PutUint16(opt, 0x20b)
	binary.LittleEndian.PutUint32(opt[16:], 0x200)
	binary.LittleEndian.PutUint64(opt[24:], MSVMX64FirmwareBase+secOffset+72+28)
	binary.LittleEndian.PutUint32(opt[56:], 0x300)
	binary.LittleEndian.PutUint32(opt[60:], 0x200)
	binary.LittleEndian.PutUint32(opt[108:], 16)
	section := p[0x188:]
	copy(section, ".text")
	binary.LittleEndian.PutUint32(section[8:], 0x100)
	binary.LittleEndian.PutUint32(section[12:], 0x200)
	binary.LittleEndian.PutUint32(section[16:], 0x100)
	binary.LittleEndian.PutUint32(section[20:], 0x200)
	binary.LittleEndian.PutUint32(section[36:], 0x60000020)
	return image
}

func TestInspectMSVMX64Firmware(t *testing.T) {
	image := testMSVMX64Image()
	layout, err := InspectMSVMX64Firmware(image)
	if err != nil || layout.ImageBase != 0x100000 || layout.BootFV != 0x6e0000 || layout.SECImageBase != 0x6e0064 || layout.SECEntry != 0x6e0264 {
		t.Fatalf("layout: %+v %v", layout, err)
	}
	const sec = (6 << 20) - (128 << 10)
	for _, tc := range []struct {
		name string
		edit func([]byte)
	}{
		{"main checksum", func(p []byte) { p[50]++ }},
		{"SEC checksum", func(p []byte) { p[sec+50]++ }},
		{"inactive SEC file", func(p []byte) { p[sec+72+23] = 0xe8 }},
		{"header checksum", func(p []byte) { p[sec+72+16]++ }},
		{"file size", func(p []byte) { p[sec+72+20] = 1; p[sec+72+21] = 0 }},
		{"section size", func(p []byte) { p[sec+72+24] = 1; p[sec+72+25] = 0 }},
		{"machine", func(p []byte) { p[sec+72+28+0x84] = 0 }},
		{"image base", func(p []byte) { p[sec+72+28+0x98+24] ^= 1 }},
		{"entry not executable", func(p []byte) { p[sec+72+28+0x188+39] = 0x40 }},
		{"section not XIP", func(p []byte) { p[sec+72+28+0x188+20] = 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			copyImage := append([]byte(nil), image...)
			tc.edit(copyImage)
			if _, err := InspectMSVMX64Firmware(copyImage); err == nil {
				t.Fatal("accepted invalid firmware")
			}
		})
	}
	if _, err := InspectMSVMX64Firmware(image[:len(image)-1]); err == nil {
		t.Fatal("accepted truncated image")
	}
}

func TestInspectBuiltMSVMX64Firmware(t *testing.T) {
	path := os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE")
	if path == "" {
		t.Skip("set POUF_TEST_MSVM_X64_FIRMWARE")
	}
	image, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	layout, err := InspectMSVMX64Firmware(image)
	if err != nil {
		t.Fatal(err)
	}
	// Cross-check the source-built artifact against its independent FV build map.
	if fmt.Sprintf("%x", sha256.Sum256(image)) == "31dd43f20d75ad27160e3cf03c4033e151a6ff8ff4dcc6d527e960656502ccd7" && (layout.BootFV != 0x6e0000 || layout.SECImageBase != 0x6e0064 || layout.SECEntry != 0x6e02c4) {
		t.Fatalf("SEC layout disagrees with build map: %+v", layout)
	}
	t.Logf("MSVM x64 image layout: %+v", layout)
}
