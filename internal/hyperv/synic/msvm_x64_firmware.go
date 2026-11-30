// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"fmt"
)

// MSVMX64FirmwareBase is the guest physical address used by the MSVM x64
// firmware image. Its final 128 KiB is the SEC firmware volume.
// Layout reference: Microsoft mu_msvm MsvmPkgX64.fdf, BSD-2-Clause-Patent.
const MSVMX64FirmwareBase uint64 = 0x100000

// MSVMX64FirmwareLayout identifies the in-place SEC executable and boot volume.
// It describes only the firmware image, not the CPU state or platform devices.
type MSVMX64FirmwareLayout struct {
	ImageBase    uint64
	ImageSize    uint64
	BootFV       uint64
	SECImageBase uint64
	SECEntry     uint64
}

func x64FVHeader(volume []byte, expected int) (int, error) {
	if len(volume) != expected || len(volume) < 56 || string(volume[40:44]) != "_FVH" || binary.LittleEndian.Uint64(volume[32:40]) != uint64(expected) || volume[55] != 2 {
		return 0, fmt.Errorf("invalid firmware volume header")
	}
	header := int(binary.LittleEndian.Uint16(volume[48:50]))
	if header < 56 || header > len(volume) || header%2 != 0 {
		return 0, fmt.Errorf("invalid firmware volume header length")
	}
	var sum uint16
	for i := 0; i < header; i += 2 {
		sum += binary.LittleEndian.Uint16(volume[i : i+2])
	}
	if sum != 0 {
		return 0, fmt.Errorf("invalid firmware volume header checksum")
	}
	return header, nil
}

func x64U24(b []byte) int { return int(b[0]) | int(b[1])<<8 | int(b[2])<<16 }

// InspectMSVMX64Firmware locates a fixed-address XIP SEC PE32+ image in a
// Microsoft-style 6 MiB or 8 MiB x64 firmware image. It checks volume bounds,
// checksums, file/section bounds, machine type, fixed load address and that the
// entry lies in an executable in-place section. It does not authenticate the
// image, implement a complete UEFI parser, or initialize a virtual machine.
func InspectMSVMX64Firmware(image []byte) (MSVMX64FirmwareLayout, error) {
	var result MSVMX64FirmwareLayout
	if len(image) != 6<<20 && len(image) != 8<<20 {
		return result, fmt.Errorf("unsupported MSVM x64 image size")
	}
	const secSize = 128 << 10
	secOffset := len(image) - secSize
	if _, err := x64FVHeader(image[:secOffset], secOffset); err != nil {
		return result, fmt.Errorf("main volume: %w", err)
	}
	volume := image[secOffset:]
	header, err := x64FVHeader(volume, secSize)
	if err != nil {
		return result, fmt.Errorf("SEC volume: %w", err)
	}
	result = MSVMX64FirmwareLayout{ImageBase: MSVMX64FirmwareBase, ImageSize: uint64(len(image)), BootFV: MSVMX64FirmwareBase + uint64(secOffset)}
	found := false
	eraseByte := byte(0)
	if binary.LittleEndian.Uint32(volume[44:48])&0x800 != 0 {
		eraseByte = 0xff
	}
	erasedHeader := bytes.Repeat([]byte{eraseByte}, 24)
	for off := (header + 7) &^ 7; off+24 <= len(volume); {
		file := volume[off:]
		if bytes.Equal(file[:24], erasedHeader) {
			break
		}
		size := x64U24(file[20:23])
		if size < 24 || size == 0xffffff || size > len(file) {
			return MSVMX64FirmwareLayout{}, fmt.Errorf("invalid firmware file at %#x", off)
		}
		if file[18] == 3 { // EFI_FV_FILETYPE_SECURITY_CORE
			if found || file[19]&1 != 0 {
				return MSVMX64FirmwareLayout{}, fmt.Errorf("duplicate or extended SEC file")
			}
			// The header checksum excludes the file checksum and state. The
			// state is inverted when the volume's erase polarity is one.
			var sum byte
			for i, b := range file[:24] {
				if i != 17 && i != 23 {
					sum += b
				}
			}
			state := file[23]
			if eraseByte == 0xff {
				state = ^state
			}
			if sum != 0 || state&0x3f != 7 {
				return MSVMX64FirmwareLayout{}, fmt.Errorf("invalid or inactive SEC file header")
			}
			found = true
			body := file[:size]
			peFound := false
			for pos := 24; pos+4 <= len(body); {
				sectionSize := x64U24(body[pos : pos+3])
				if sectionSize < 4 || sectionSize == 0xffffff || sectionSize > len(body)-pos {
					return MSVMX64FirmwareLayout{}, fmt.Errorf("invalid SEC section")
				}
				if body[pos+3] == 0x10 { // EFI_SECTION_PE32
					if peFound {
						return MSVMX64FirmwareLayout{}, fmt.Errorf("duplicate SEC executable")
					}
					peFound = true
					payload := body[pos+4 : pos+sectionSize]
					base := result.BootFV + uint64(off+pos+4)
					entry, peErr := x64SECEntry(payload, base)
					if peErr != nil {
						return MSVMX64FirmwareLayout{}, peErr
					}
					result.SECImageBase, result.SECEntry = base, entry
				}
				pos = (pos + sectionSize + 3) &^ 3
			}
			if !peFound {
				return MSVMX64FirmwareLayout{}, fmt.Errorf("SEC executable missing")
			}
		}
		off = (off + size + 7) &^ 7
	}
	if !found {
		return MSVMX64FirmwareLayout{}, fmt.Errorf("SEC firmware file missing")
	}
	return result, nil
}

func x64SECEntry(payload []byte, base uint64) (uint64, error) {
	file, err := pe.NewFile(bytes.NewReader(payload))
	if err != nil {
		return 0, fmt.Errorf("invalid SEC PE: %w", err)
	}
	defer file.Close()
	header, ok := file.OptionalHeader.(*pe.OptionalHeader64)
	if !ok || file.Machine != pe.IMAGE_FILE_MACHINE_AMD64 || header.ImageBase != base || uint64(header.SizeOfImage) > uint64(len(payload)) || header.SizeOfHeaders > header.SizeOfImage || header.AddressOfEntryPoint == 0 {
		return 0, fmt.Errorf("SEC PE is not fixed-address x64 XIP")
	}
	entry := uint64(header.AddressOfEntryPoint)
	entryExecutable := false
	endOfSection := uint64(header.SizeOfHeaders)
	for _, s := range file.Sections {
		start, size := uint64(s.VirtualAddress), uint64(s.Size)
		if size == 0 {
			continue
		}
		if uint64(s.Offset) != start || start < endOfSection || start+size > uint64(header.SizeOfImage) || uint64(s.VirtualSize) > size {
			return 0, fmt.Errorf("SEC PE section is not in-place")
		}
		endOfSection = start + size
		if entry >= start && entry-start < uint64(s.VirtualSize) && s.Characteristics&0x20000000 != 0 {
			entryExecutable = true
		}
	}
	if !entryExecutable {
		return 0, fmt.Errorf("SEC entry is not executable")
	}
	return base + entry, nil
}
