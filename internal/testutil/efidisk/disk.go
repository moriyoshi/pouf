// SPDX-License-Identifier: MIT OR Apache-2.0

package efidisk

import (
	"encoding/binary"
	"hash/crc32"
	"pouf/internal/hyperv/vmbus"
)

// BootDisk is a disposable GPT/FAT16 image with a project-owned
// EFI application. The application exits the diagnostic VM through port f4.
func BootDisk(program []byte) []byte {
	return bootDisk(program, 0x8664, "BOOTX64 EFI")
}

// BootDiskARM64 creates the same disposable fixture for an ARM64 EFI program.
func BootDiskARM64(program []byte) []byte {
	return bootDisk(program, 0xaa64, "BOOTAA64EFI")
}

func bootDisk(program []byte, machine uint16, filename string) []byte {
	app := efiApplication(program, machine)
	const sector = 512
	const sectors = 36 * 1024 * 1024 / sector
	const first = 2048
	const partSectors = 65536
	disk := make([]byte, sectors*sector)
	le := binary.LittleEndian
	// Protective MBR.
	disk[446+4] = 0xee
	le.PutUint32(disk[446+8:], 1)
	le.PutUint32(disk[446+12:], sectors-1)
	disk[510], disk[511] = 0x55, 0xaa
	table := make([]byte, 128*128)
	efi, _ := vmbus.ParseGUID("c12a7328-f81f-11d2-ba4b-00a0c93ec93b")
	partID, _ := vmbus.ParseGUID("452a0eb0-8ffa-48bf-b018-8e05a256ea8d")
	diskID, _ := vmbus.ParseGUID("a2bcdfb1-26c7-4b56-9cea-c739d743f00b")
	copy(table[:16], efi[:])
	copy(table[16:32], partID[:])
	le.PutUint64(table[32:], first)
	le.PutUint64(table[40:], first+partSectors-1)
	tableCRC := crc32.ChecksumIEEE(table)
	header := func(current, backup, entries uint64) []byte {
		p := make([]byte, sector)
		copy(p, "EFI PART")
		le.PutUint32(p[8:], 0x10000)
		le.PutUint32(p[12:], 92)
		le.PutUint64(p[24:], current)
		le.PutUint64(p[32:], backup)
		le.PutUint64(p[40:], 34)
		le.PutUint64(p[48:], sectors-34)
		copy(p[56:72], diskID[:])
		le.PutUint64(p[72:], entries)
		le.PutUint32(p[80:], 128)
		le.PutUint32(p[84:], 128)
		le.PutUint32(p[88:], tableCRC)
		le.PutUint32(p[16:], crc32.ChecksumIEEE(p[:92]))
		return p
	}
	copy(disk[sector:], header(1, sectors-1, 2))
	copy(disk[2*sector:], table)
	copy(disk[(sectors-33)*sector:], table)
	copy(disk[(sectors-1)*sector:], header(sectors-1, 1, sectors-33))
	fat := disk[first*sector : (first+partSectors)*sector]
	fat[0], fat[1], fat[2] = 0xeb, 0x3c, 0x90
	copy(fat[3:11], "POUF    ")
	le.PutUint16(fat[11:], sector)
	fat[13] = 4
	le.PutUint16(fat[14:], 4)
	fat[16] = 2
	le.PutUint16(fat[17:], 512)
	fat[21] = 0xf8
	le.PutUint16(fat[22:], 64)
	le.PutUint16(fat[24:], 32)
	le.PutUint16(fat[26:], 4)
	le.PutUint32(fat[32:], partSectors)
	fat[36] = 0x80
	fat[38] = 0x29
	le.PutUint32(fat[39:], 0x12345678)
	copy(fat[43:54], "POUF EFI   ")
	copy(fat[54:62], "FAT16   ")
	fat[510], fat[511] = 0x55, 0xaa
	for i := 0; i < 2; i++ {
		p := fat[(4+i*64)*sector:]
		le.PutUint16(p, 0xfff8)
		le.PutUint16(p[2:], 0xffff)
		for cluster := 2; cluster <= 3; cluster++ {
			le.PutUint16(p[cluster*2:], 0xffff)
		}
		clusters := (len(app) + 2047) / 2048
		for i := 0; i < clusters; i++ {
			next := uint16(0xffff)
			if i+1 < clusters {
				next = uint16(5 + i)
			}
			le.PutUint16(p[(4+i)*2:], next)
		}
	}
	root := (4 + 2*64) * sector
	data := (4 + 2*64 + 32) * sector
	cluster := func(n int) int { return data + (n-2)*4*sector }
	entry := func(off int, name string, attr byte, id uint16, size uint32) {
		copy(fat[off:off+11], name)
		fat[off+11] = attr
		le.PutUint16(fat[off+26:], id)
		le.PutUint32(fat[off+28:], size)
	}
	entry(root, "EFI        ", 0x10, 2, 0)
	a := cluster(2)
	entry(a, ".          ", 0x10, 2, 0)
	entry(a+32, "..         ", 0x10, 0, 0)
	entry(a+64, "BOOT       ", 0x10, 3, 0)
	a = cluster(3)
	entry(a, ".          ", 0x10, 3, 0)
	entry(a+32, "..         ", 0x10, 2, 0)
	entry(a+64, filename, 0x20, 4, uint32(len(app)))
	copy(fat[cluster(4):], app)
	return disk
}

func EFIApplication(program []byte) []byte {
	return efiApplication(program, 0x8664)
}

func efiApplication(program []byte, machine uint16) []byte {
	le := binary.LittleEndian
	if len(program) == 0 || len(program) > 0x600 {
		panic("invalid EFI probe program size")
	}
	codeSize := (len(program) + 0x1ff) &^ 0x1ff
	relocOffset := 0x200 + codeSize
	p := make([]byte, relocOffset+0x200)
	copy(p, "MZ")
	le.PutUint32(p[0x3c:], 0x80)
	copy(p[0x80:], "PE\x00\x00")
	coff := 0x84
	le.PutUint16(p[coff:], machine)
	le.PutUint16(p[coff+2:], 2)
	le.PutUint16(p[coff+16:], 0xf0)
	le.PutUint16(p[coff+18:], 0x206)
	opt := coff + 20
	le.PutUint16(p[opt:], 0x20b)
	le.PutUint32(p[opt+4:], uint32(codeSize))
	le.PutUint32(p[opt+16:], 0x1000)
	le.PutUint32(p[opt+20:], 0x1000)
	le.PutUint32(p[opt+32:], 0x1000)
	le.PutUint32(p[opt+36:], 0x200)
	le.PutUint32(p[opt+56:], 0x3000)
	le.PutUint32(p[opt+60:], 0x200)
	le.PutUint16(p[opt+68:], 10)
	le.PutUint32(p[opt+108:], 16)
	le.PutUint32(p[opt+112+5*8:], 0x2000)
	le.PutUint32(p[opt+112+5*8+4:], 12)
	section := func(off int, name string, vsize, rva, rawsize, raw, flags uint32) {
		copy(p[off:off+8], name)
		le.PutUint32(p[off+8:], vsize)
		le.PutUint32(p[off+12:], rva)
		le.PutUint32(p[off+16:], rawsize)
		le.PutUint32(p[off+20:], raw)
		le.PutUint32(p[off+36:], flags)
	}
	section(opt+0xf0, ".text", uint32(len(program)), 0x1000, uint32(codeSize), 0x200, 0x60000020)
	section(opt+0xf0+40, ".reloc", 12, 0x2000, 0x200, uint32(relocOffset), 0x42000040)
	copy(p[0x200:], program)
	le.PutUint32(p[relocOffset:], 0x1000)
	le.PutUint32(p[relocOffset+4:], 12)
	return p
}
