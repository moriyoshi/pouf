// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func TestMSVMX64PCConfigRecords(t *testing.T) {
	for _, mib := range []uint32{64, 256, 1024, 2048, 3072, 4096} {
		config := MSVMX64PCConfig{FirmwareSize: 6 << 20, MemoryMiB: mib, BIOSGUID: [16]byte{9}, Entropy: [64]byte{7}, SerialConsole: true, MTRRsInitialized: true}
		blob, err := BuildMSVMX64PCConfig(config)
		if err != nil {
			t.Fatal(err)
		}
		if binary.LittleEndian.Uint32(blob[8:]) != 8 || int(binary.LittleEndian.Uint32(blob[12:])) != len(blob) {
			t.Fatalf("invalid header for %d MiB", mib)
		}
		records := map[uint32][]byte{}
		for pos := 0; pos < len(blob); {
			kind, size := binary.LittleEndian.Uint32(blob[pos:]), int(binary.LittleEndian.Uint32(blob[pos+4:]))
			if size < 8 || size%8 != 0 || size > len(blob)-pos || records[kind] != nil {
				t.Fatalf("invalid record %d size %d", kind, size)
			}
			records[kind] = blob[pos+8 : pos+size]
			pos += size
		}
		memory := records[3]
		low := min(uint64(mib)<<20, uint64(3)<<30)
		wantLen := 48
		if mib == 4096 {
			wantLen = 72
		}
		if len(memory) != wantLen || binary.LittleEndian.Uint64(memory[8:]) != 0xa0000 || binary.LittleEndian.Uint64(memory[24:]) != 0x100000 || binary.LittleEndian.Uint64(memory[32:]) != low-0x100000 {
			t.Fatalf("invalid %d MiB RAM record: %x", mib, memory)
		}
		if mib == 4096 && (binary.LittleEndian.Uint64(memory[48:]) != 4<<30 || binary.LittleEndian.Uint64(memory[56:]) != 1<<30 || binary.LittleEndian.Uint64(memory[64:]) != 0) {
			t.Fatalf("invalid high RAM record: %x", memory)
		}
		if binary.LittleEndian.Uint32(records[1]) != 1536 || !bytes.Equal(records[4], config.Entropy[:]) || !bytes.Equal(records[5], config.BIOSGUID[:]) || binary.LittleEndian.Uint64(records[0x12]) != 1<<31|1<<28|1<<7|1 {
			t.Fatal("firmware configuration identity or flags differ")
		}
		mmio := records[0x14]
		if binary.LittleEndian.Uint64(mmio)*4096 != 0xc0000000 || binary.LittleEndian.Uint64(mmio[8:])*4096 != 0x40000000 {
			t.Fatal("unexpected MMIO aperture")
		}
		for i := 0; i < 16; i += 4 {
			if binary.LittleEndian.Uint32(records[0x13][i:]) != 1 {
				t.Fatal("unexpected processor topology")
			}
		}
	}
}

func TestMSVMX64Q35SplitMemory(t *testing.T) {
	for _, mib := range []uint32{3072, 4096, 6144, 8192} {
		c := MSVMX64PCConfig{FirmwareSize: 6 << 20, MemoryMiB: mib, Q35SplitRAM: true, BIOSGUID: [16]byte{1}, Entropy: [64]byte{1}}
		blob, err := BuildMSVMX64PCConfig(c)
		if err != nil {
			t.Fatal(err)
		}
		var memory []byte
		for pos := 0; pos < len(blob); {
			kind, size := binary.LittleEndian.Uint32(blob[pos:]), int(binary.LittleEndian.Uint32(blob[pos+4:]))
			if kind == 3 {
				memory = blob[pos+8 : pos+size]
			}
			pos += size
		}
		if len(memory) != 72 || binary.LittleEndian.Uint64(memory[24:]) != 0x100000 || binary.LittleEndian.Uint64(memory[32:]) != (2<<30)-0x100000 || binary.LittleEndian.Uint64(memory[48:]) != 4<<30 || binary.LittleEndian.Uint64(memory[56:]) != uint64(mib-2048)<<20 {
			t.Fatalf("invalid %d MiB split memory record: %x", mib, memory)
		}
	}
	c := MSVMX64PCConfig{FirmwareSize: 6 << 20, MemoryMiB: 2048, Q35SplitRAM: true, BIOSGUID: [16]byte{1}, Entropy: [64]byte{1}}
	if _, err := BuildMSVMX64PCConfig(c); !errors.Is(err, ErrConfig) {
		t.Fatalf("accepted unsupported split layout: %v", err)
	}
	for _, memory := range []uint32{6144, 8192} {
		c.MemoryMiB, c.Q35SplitRAM = memory, false
		if _, err := BuildMSVMX64PCConfig(c); !errors.Is(err, ErrConfig) {
			t.Fatalf("accepted %d MiB without the Q35 split: %v", memory, err)
		}
	}
}

func TestMSVMX64PCConfigRejectsUnsupportedInputs(t *testing.T) {
	valid := MSVMX64PCConfig{FirmwareSize: 8 << 20, MemoryMiB: 256, BIOSGUID: [16]byte{1}, Entropy: [64]byte{1}}
	for _, alter := range []func(*MSVMX64PCConfig){
		func(c *MSVMX64PCConfig) { c.ProcessorCount = 65 },
		func(c *MSVMX64PCConfig) { c.FirmwareSize = 7 << 20 },
		func(c *MSVMX64PCConfig) { c.MemoryMiB = 512 },
		func(c *MSVMX64PCConfig) { c.BIOSGUID = [16]byte{} },
		func(c *MSVMX64PCConfig) { c.Entropy = [64]byte{} },
		func(c *MSVMX64PCConfig) { c.SystemSerial = "bad\x00serial" },
		func(c *MSVMX64PCConfig) { c.ChassisAssetTag = string(bytes.Repeat([]byte{'x'}, 65)) },
	} {
		c := valid
		alter(&c)
		if _, err := BuildMSVMX64PCConfig(c); !errors.Is(err, ErrConfig) {
			t.Fatalf("accepted invalid config: %+v, %v", c, err)
		}
	}
	blob, err := BuildMSVMX64PCConfig(valid)
	if err != nil || len(blob) == 0 {
		t.Fatalf("valid 8 MiB config: %v", err)
	}
	for pos := 0; pos < len(blob); {
		kind, size := binary.LittleEndian.Uint32(blob[pos:]), int(binary.LittleEndian.Uint32(blob[pos+4:]))
		if kind == 0x12 && binary.LittleEndian.Uint64(blob[pos+8:]) != 1<<31 {
			t.Fatal("unrequested console or MTRR flags are set")
		}
		pos += size
	}
}

func TestMSVMX64PCConfigIdentityStrings(t *testing.T) {
	config := MSVMX64PCConfig{FirmwareSize: 6 << 20, MemoryMiB: 2048, BIOSGUID: [16]byte{1}, Entropy: [64]byte{2}, SystemSerial: "test-serial", ChassisAssetTag: "test-tag"}
	blob, err := BuildMSVMX64PCConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	want := map[uint32]string{6: config.SystemSerial, 9: config.ChassisAssetTag}
	for pos := 0; pos < len(blob); {
		kind, size := binary.LittleEndian.Uint32(blob[pos:]), int(binary.LittleEndian.Uint32(blob[pos+4:]))
		if value, ok := want[kind]; ok {
			if !bytes.Equal(bytes.TrimRight(blob[pos+8:pos+size], "\x00"), []byte(value)) {
				t.Fatalf("record %d differs", kind)
			}
			delete(want, kind)
		}
		pos += size
	}
	if len(want) != 0 {
		t.Fatalf("missing identity records: %v", want)
	}
}

func TestMSVMX64ProcessorInformation(t *testing.T) {
	for _, tc := range []struct {
		count uint32
		want  []byte
	}{
		{0, []byte{1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0}},
		{2, []byte{2, 0, 0, 0, 2, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0}},
		{4, []byte{4, 0, 0, 0, 4, 0, 0, 0, 4, 0, 0, 0, 1, 0, 0, 0}},
		{64, []byte{64, 0, 0, 0, 64, 0, 0, 0, 64, 0, 0, 0, 1, 0, 0, 0}},
	} {
		c := MSVMX64PCConfig{FirmwareSize: 6 << 20, MemoryMiB: 1024, BIOSGUID: [16]byte{1}, Entropy: [64]byte{1}, ProcessorCount: tc.count}
		blob, err := BuildMSVMX64PCConfig(c)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for pos := 0; pos < len(blob); {
			kind, size := binary.LittleEndian.Uint32(blob[pos:]), int(binary.LittleEndian.Uint32(blob[pos+4:]))
			if kind == 0x13 {
				found = true
				if !bytes.Equal(blob[pos+8:pos+size], tc.want) {
					t.Fatalf("count %d: processor record %x, want %x", tc.count, blob[pos+8:pos+size], tc.want)
				}
			}
			pos += size
		}
		if !found {
			t.Fatalf("count %d: missing processor record", tc.count)
		}
	}
}

func TestMSVMX64ConfigACPIReplacement(t *testing.T) {
	madt, err := BuildMSVMX64PCMADT(2)
	if err != nil {
		t.Fatal(err)
	}
	c := MSVMX64PCConfig{FirmwareSize: 6 << 20, MemoryMiB: 1024, BIOSGUID: [16]byte{1}, Entropy: [64]byte{1}, ProcessorCount: 2, ACPITables: [][]byte{madt}}
	blob, err := BuildMSVMX64PCConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for pos := 0; pos < len(blob); {
		kind, size := binary.LittleEndian.Uint32(blob[pos:]), int(binary.LittleEndian.Uint32(blob[pos+4:]))
		if kind == 0x16 {
			found = true
			if !bytes.Equal(blob[pos+8:pos+8+len(madt)], madt) {
				t.Fatal("ACPI record differs")
			}
		}
		pos += size
	}
	if !found {
		t.Fatal("missing ACPI replacement")
	}
	bad := append([]byte(nil), madt...)
	bad[10] ^= 1
	c.ACPITables = [][]byte{bad}
	if _, err := BuildMSVMX64PCConfig(c); !errors.Is(err, ErrConfig) {
		t.Fatalf("accepted invalid checksum: %v", err)
	}
	c.ACPITables = [][]byte{madt[:20]}
	if _, err := BuildMSVMX64PCConfig(c); !errors.Is(err, ErrConfig) {
		t.Fatalf("accepted truncated ACPI table: %v", err)
	}
	c.ACPITables = make([][]byte, 100)
	for i := range c.ACPITables {
		c.ACPITables[i] = madt
	}
	if _, err := BuildMSVMX64PCConfig(c); !errors.Is(err, ErrConfig) {
		t.Fatalf("accepted oversized ACPI configuration: %v", err)
	}
}

func TestMSVMX64PCIeApertures(t *testing.T) {
	// One MCFG allocation for segment 3, buses 0x20..0x3f.
	mcfg := make([]byte, 60)
	copy(mcfg, "MCFG")
	binary.LittleEndian.PutUint32(mcfg[4:], uint32(len(mcfg)))
	binary.LittleEndian.PutUint64(mcfg[44:], 0xb0000000)
	binary.LittleEndian.PutUint16(mcfg[52:], 3)
	mcfg[54], mcfg[55] = 0x20, 0x3f
	var sum byte
	for _, b := range mcfg {
		sum += b
	}
	mcfg[9] = -sum
	a := MSVMPCIeAperture{Segment: 3, StartBus: 0x21, EndBus: 0x3e, UID: 7, LowBase: 0xc0000000, LowLength: 0x10000000, HighBase: 0x100000000, HighLength: 0x20000000}
	c := MSVMX64PCConfig{FirmwareSize: 6 << 20, MemoryMiB: 2048, BIOSGUID: [16]byte{1}, Entropy: [64]byte{1}, ACPITables: [][]byte{mcfg}, PCIeApertures: []MSVMPCIeAperture{a}}
	blob, err := BuildMSVMX64PCConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	var record []byte
	for pos := 0; pos < len(blob); {
		kind, size := binary.LittleEndian.Uint32(blob[pos:]), int(binary.LittleEndian.Uint32(blob[pos+4:]))
		if kind == 0x28 {
			record = blob[pos+8 : pos+size]
		}
		pos += size
	}
	want := []byte{3, 0, 0x21, 0x3e, 7, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20, 0, 0, 0, 0}
	if !bytes.Equal(record, want) {
		t.Fatalf("aperture record %x, want %x", record, want)
	}
	for _, tc := range []struct {
		name   string
		change func(*MSVMX64PCConfig)
	}{
		{"missing MCFG", func(c *MSVMX64PCConfig) { c.ACPITables = nil }},
		{"wrong segment", func(c *MSVMX64PCConfig) { c.PCIeApertures[0].Segment++ }},
		{"outside bus range", func(c *MSVMX64PCConfig) { c.PCIeApertures[0].EndBus = 0x40 }},
		{"reversed bus range", func(c *MSVMX64PCConfig) { c.PCIeApertures[0].EndBus = 0x20 }},
		{"low overflow", func(c *MSVMX64PCConfig) { c.PCIeApertures[0].LowBase = ^uint64(0) }},
		{"low above 4G", func(c *MSVMX64PCConfig) { c.PCIeApertures[0].LowBase = 1 << 32 }},
		{"high below 4G", func(c *MSVMX64PCConfig) { c.PCIeApertures[0].HighBase = 0xffff0000 }},
		{"high overflow", func(c *MSVMX64PCConfig) { c.PCIeApertures[0].HighBase = ^uint64(0) }},
		{"duplicate MCFG", func(c *MSVMX64PCConfig) { c.ACPITables = [][]byte{mcfg, mcfg} }},
		{"too many entries", func(c *MSVMX64PCConfig) { c.PCIeApertures = make([]MSVMPCIeAperture, 103) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := c
			bad.PCIeApertures = append([]MSVMPCIeAperture(nil), c.PCIeApertures...)
			tc.change(&bad)
			if _, err := BuildMSVMX64PCConfig(bad); !errors.Is(err, ErrConfig) {
				t.Fatalf("accepted invalid configuration: %v", err)
			}
		})
	}
}
