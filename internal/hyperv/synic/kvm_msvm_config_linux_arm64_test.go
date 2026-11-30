// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

func msvmConfigFixture(t *testing.T) (*KVMARM64Machine, MSVMARM64Config) {
	t.Helper()
	data := testMappedRAM(t, 8192)
	memory, err := NewKVMGuestMemory([]KVMRAMRegion{{GPA: 0, Data: data}})
	if err != nil {
		t.Fatal(err)
	}
	m := &KVMARM64Machine{Memory: memory, VCPUs: make([]*KVMVCPU, 2), distributor: 0xffff0000, redistributor: 0xefff0000}
	c := MSVMARM64Config{BIOSGUID: [16]byte{1}, Entropy: [64]byte{2}, LowMMIO: MSVMARM64MMIORange{Base: 0xc0000000, Size: 0x40000000}, Serial: true, VMBus: true}
	return m, c
}
func TestMSVMARM64ConfigRecords(t *testing.T) {
	m, c := msvmConfigFixture(t)
	acpi := make([]byte, 36)
	copy(acpi, "TEST")
	binary.LittleEndian.PutUint32(acpi[4:], uint32(len(acpi)))
	var sum byte
	for _, b := range acpi {
		sum += b
	}
	acpi[9] -= sum
	c.ACPITables = [][]byte{acpi}
	blob, err := m.BuildMSVMARM64Config(c)
	if err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint32(blob[8:]) != 10 || int(binary.LittleEndian.Uint32(blob[12:])) != len(blob) {
		t.Fatalf("bad blob header %x", blob[:16])
	}
	records := map[uint32][]byte{}
	for off := 0; off < len(blob); {
		if len(blob)-off < 8 {
			t.Fatal("truncated header")
		}
		kind, n := binary.LittleEndian.Uint32(blob[off:]), int(binary.LittleEndian.Uint32(blob[off+4:]))
		if n < 8 || n%8 != 0 || n > len(blob)-off {
			t.Fatalf("invalid record %#x length %d", kind, n)
		}
		if _, exists := records[kind]; exists {
			t.Fatalf("duplicate record %#x", kind)
		}
		records[kind] = blob[off+8 : off+n]
		off += n
	}
	for _, kind := range []uint32{0, 1, 3, 4, 5, 0x12, 0x13, 0x14, 0x16, 0x23} {
		if _, ok := records[kind]; !ok {
			t.Fatalf("missing record %#x", kind)
		}
	}
	if binary.LittleEndian.Uint32(records[1]) != 2048 || binary.LittleEndian.Uint64(records[3][8:]) != 8192 || records[4][0] != 2 || records[5][0] != 1 {
		t.Fatal("bad BIOS, RAM, entropy or GUID")
	}
	if binary.LittleEndian.Uint64(records[0x14]) != 0xc0000 || binary.LittleEndian.Uint64(records[0x14][8:]) != 0x40000 {
		t.Fatal("bad MMIO window")
	}
	if binary.LittleEndian.Uint32(records[0x13]) != 2 || binary.LittleEndian.Uint32(records[0x13][4:]) != 2 {
		t.Fatal("bad CPU topology")
	}
	if binary.LittleEndian.Uint64(records[0x23]) != 0xffff0000 || binary.LittleEndian.Uint64(records[0x23][8:]) != 0xefff0000 {
		t.Fatal("bad GIC addresses")
	}
	if binary.LittleEndian.Uint64(records[0x12]) != 1|1<<31 {
		t.Fatal("bad feature flags")
	}
	c.SerialConsole = true
	serialBlob, err := m.BuildMSVMARM64Config(c)
	if err != nil {
		t.Fatal(err)
	}
	for off := 0; off < len(serialBlob); {
		kind, n := binary.LittleEndian.Uint32(serialBlob[off:]), int(binary.LittleEndian.Uint32(serialBlob[off+4:]))
		if kind == 0x12 && binary.LittleEndian.Uint64(serialBlob[off+8:]) != 1|1<<7|1<<31 {
			t.Fatal("serial console flags incorrect")
		}
		off += n
	}
	// Omitting VMBus and serial must be reflected in the firmware flags.
	c.VMBus, c.Serial, c.SerialConsole, c.ACPITables = false, false, false, nil
	disabled, err := m.BuildMSVMARM64Config(c)
	if err != nil {
		t.Fatal(err)
	}
	for off := 0; off < len(disabled); {
		kind, n := binary.LittleEndian.Uint32(disabled[off:]), int(binary.LittleEndian.Uint32(disabled[off+4:]))
		if kind == 0x12 && binary.LittleEndian.Uint64(disabled[off+8:]) != 1<<30|1<<31 {
			t.Fatal("disabled feature flags incorrect")
		}
		off += n
	}
	acpi[0] = 'X'
	if string(records[0x16][:4]) != "TEST" {
		t.Fatal("blob retained ACPI input")
	}
}
func TestMSVMARM64ConfigRejectsInvalidInputs(t *testing.T) {
	m, base := msvmConfigFixture(t)
	cases := []struct {
		name string
		edit func(*MSVMARM64Config)
	}{
		{"empty guid", func(c *MSVMARM64Config) { c.BIOSGUID = [16]byte{} }},
		{"empty entropy", func(c *MSVMARM64Config) { c.Entropy = [64]byte{} }},
		{"serial console without serial", func(c *MSVMARM64Config) { c.Serial, c.SerialConsole = false, true }},
		{"SMBIOS NUL", func(c *MSVMARM64Config) { c.ChassisAssetTag = "a\x00b" }},
		{"SMBIOS non-ASCII", func(c *MSVMARM64Config) { c.SystemSerial = "é" }},
		{"SMBIOS too long", func(c *MSVMARM64Config) { c.ChassisAssetTag = strings.Repeat("a", 65) }},
		{"unaligned mmio", func(c *MSVMARM64Config) { c.LowMMIO.Base++ }},
		{"missing low mmio", func(c *MSVMARM64Config) { c.LowMMIO = MSVMARM64MMIORange{} }},
		{"GIC outside mmio", func(c *MSVMARM64Config) { c.LowMMIO = MSVMARM64MMIORange{Base: 0x80000000, Size: 0x10000000} }},
		{"high mmio below 4G", func(c *MSVMARM64Config) { c.HighMMIO = MSVMARM64MMIORange{Base: 0x80000000, Size: 4096} }},
		{"overflow", func(c *MSVMARM64Config) { c.HighMMIO = MSVMARM64MMIORange{Base: ^uint64(0) - 4095, Size: 4096} }},
		{"short ACPI", func(c *MSVMARM64Config) { c.ACPITables = [][]byte{make([]byte, 35)} }},
		{"bad ACPI", func(c *MSVMARM64Config) {
			p := make([]byte, 36)
			binary.LittleEndian.PutUint32(p[4:], 36)
			c.ACPITables = [][]byte{p}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			tc.edit(&c)
			if _, err := m.BuildMSVMARM64Config(c); !errors.Is(err, ErrConfig) {
				t.Fatalf("invalid config accepted: %v", err)
			}
		})
	}
}

func TestMSVMARM64ConfigSMBIOSStrings(t *testing.T) {
	m, c := msvmConfigFixture(t)
	c.SystemSerial = "12345678"
	c.ChassisAssetTag = "7783-7084-3265-9085-8269-3286-77"
	blob, err := m.BuildMSVMARM64Config(c)
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[uint32][]byte)
	for off := 0; off < len(blob); {
		kind, n := binary.LittleEndian.Uint32(blob[off:]), int(binary.LittleEndian.Uint32(blob[off+4:]))
		seen[kind] = blob[off+8 : off+n]
		off += n
	}
	for _, entry := range []struct {
		kind  uint32
		value string
	}{{6, c.SystemSerial}, {9, c.ChassisAssetTag}} {
		data := seen[entry.kind]
		if len(data) <= len(entry.value) || string(data[:len(entry.value)]) != entry.value || data[len(entry.value)] != 0 {
			t.Fatalf("invalid SMBIOS record %#x: %x", entry.kind, data)
		}
		for _, b := range data[len(entry.value):] {
			if b != 0 {
				t.Fatal("nonzero SMBIOS padding")
			}
		}
	}
}
