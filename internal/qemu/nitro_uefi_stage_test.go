// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"hash/crc32"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"pouf/internal/testutil/efidisk"
)

func configurableTestChain() []byte {
	image := efidisk.EFIApplication([]byte{0xc3})
	section := 0x84 + 20 + 0xf0
	binary.LittleEndian.PutUint32(image[section+8:], 1024)
	binary.LittleEndian.PutUint32(image[section+16:], 1024)
	binary.LittleEndian.PutUint32(image[section+20:], uint32(len(image)))
	image = append(image, make([]byte, 1024)...)
	copy(image[len(image)-1024:], nitroPathMarker)
	return image
}

func TestNitroLoaderPath(t *testing.T) {
	for _, good := range []string{"/EFI/BOOT/BOOTX64.EFI", `\EFI\ubuntu\grubx64.efi`, "/boot.efi"} {
		if got, err := nitroLoaderPath(good); err != nil || strings.Contains(got, "\\") {
			t.Fatalf("path %q: %q %v", good, got, err)
		}
	}
	for _, bad := range []string{"", "relative.efi", "/EFI//BOOT/BOOTX64.EFI", "/EFI/../BOOTX64.EFI", "/EFI/./BOOTX64.EFI", "/EFI/X*.EFI", "/EFI/a:b.efi", "/EFI/a .efi", "/EFI/POUFORG.EFI", "/EFI/x.", "/" + strings.Repeat("a", 231)} {
		if _, err := nitroLoaderPath(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestPatchNitroChainPath(t *testing.T) {
	image := configurableTestChain()
	patched, err := patchNitroChainPath(image, "/EFI/ubuntu/POUFORG.EFI")
	if err != nil {
		t.Fatal(err)
	}
	i := bytes.Index(patched, []byte(nitroPathMarker)) + len(nitroPathMarker)
	for j, ch := range []byte(`\EFI\ubuntu\POUFORG.EFI`) {
		if got := binary.LittleEndian.Uint16(patched[i+j*2:]); got != uint16(ch) {
			t.Fatalf("path byte %d: %#x", j, got)
		}
	}
	if bytes.Equal(image, patched) || bytes.Index(image, []byte(nitroPathMarker)) < 0 {
		t.Fatal("source image was modified")
	}
	if _, err := patchNitroChainPath(efidisk.EFIApplication([]byte{0xc3}), "/EFI/ubuntu/POUFORG.EFI"); err == nil {
		t.Fatal("accepted legacy chainloader")
	}
	duplicate := append(bytes.Clone(image), []byte(nitroPathMarker)...)
	if _, err := patchNitroChainPath(duplicate, "/EFI/ubuntu/POUFORG.EFI"); err == nil {
		t.Fatal("accepted duplicate marker")
	}
	unmapped := bytes.Clone(image)
	section := 0x84 + 20 + 0xf0
	binary.LittleEndian.PutUint32(unmapped[section+8:], 16)
	if _, err := patchNitroChainPath(unmapped, "/EFI/ubuntu/POUFORG.EFI"); err == nil {
		t.Fatal("accepted unmapped configuration")
	}
}

func TestNitroUEFIStagesVendorLoader(t *testing.T) {
	for _, tool := range []string{"mdir", "mcopy", "mmd"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s unavailable", tool)
		}
	}
	dir := t.TempDir()
	raw, chainPath := filepath.Join(dir, "disk.raw"), filepath.Join(dir, "chain.efi")
	if err := os.WriteFile(raw, efidisk.BootDisk([]byte{0xc3}), 0600); err != nil {
		t.Fatal(err)
	}
	chain := configurableTestChain()
	if err := os.WriteFile(chainPath, chain, 0600); err != nil {
		t.Fatal(err)
	}
	image := raw + "@@1048576"
	if out, err := exec.Command("mmd", "-i", image, "::/EFI/vendor").CombinedOutput(); err != nil {
		t.Fatalf("mmd: %v %s", err, out)
	}
	original := filepath.Join(dir, "vendor.efi")
	loader := efidisk.EFIApplication([]byte{0x90, 0xc3})
	if err := os.WriteFile(original, loader, 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("mcopy", "-i", image, original, "::/EFI/vendor/grubx64.efi").CombinedOutput(); err != nil {
		t.Fatalf("mcopy: %v %s", err, out)
	}
	beforeLegacy, err := os.ReadFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	legacy := filepath.Join(dir, "legacy.efi")
	if err := os.WriteFile(legacy, efidisk.EFIApplication([]byte{0xc3}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := stageNitroUEFI(context.Background(), raw, legacy, "/EFI/vendor/grubx64.efi"); err == nil {
		t.Fatal("accepted a legacy chainloader for a different directory")
	}
	afterLegacy, err := os.ReadFile(raw)
	if err != nil || !bytes.Equal(beforeLegacy, afterLegacy) {
		t.Fatal("failed legacy staging modified disk")
	}
	if err := stageNitroUEFI(context.Background(), raw, chainPath, "/EFI/vendor/grubx64.efi"); err != nil {
		t.Fatal(err)
	}
	patched, err := patchNitroChainPath(chain, "/EFI/vendor/POUFORG.EFI")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		want []byte
	}{{"grubx64.efi", patched}, {"POUFORG.EFI", loader}} {
		output := filepath.Join(dir, tc.name)
		if out, err := exec.Command("mcopy", "-i", image, "::/EFI/vendor/"+tc.name, output).CombinedOutput(); err != nil {
			t.Fatalf("read back: %v %s", err, out)
		}
		got, err := os.ReadFile(output)
		if err != nil || !bytes.Equal(got, tc.want) {
			t.Fatalf("%s mismatch: %v", tc.name, err)
		}
	}
	before, err := os.ReadFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := stageNitroUEFI(context.Background(), raw, chainPath, "/EFI/vendor/grubx64.efi"); err == nil {
		t.Fatal("accepted existing backup")
	}
	after, err := os.ReadFile(raw)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("failed staging modified disk")
	}
}

func TestNitroUEFIStaging(t *testing.T) {
	for _, tool := range []string{"mdir", "mcopy"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s unavailable", tool)
		}
	}
	dir := t.TempDir()
	raw := filepath.Join(dir, "disk.raw")
	original := efidisk.EFIApplication([]byte{0x90, 0xc3})
	chain := efidisk.EFIApplication([]byte{0xcc, 0xc3})
	if err := os.WriteFile(raw, efidisk.BootDisk([]byte{0x90, 0xc3}), 0600); err != nil {
		t.Fatal(err)
	}
	chainPath := filepath.Join(dir, "chain.efi")
	if err := os.WriteFile(chainPath, chain, 0600); err != nil {
		t.Fatal(err)
	}
	if err := validateNitroChainloader(chainPath); err != nil {
		t.Fatal(err)
	}
	if err := stageNitroUEFI(context.Background(), raw, chainPath, nitroDefaultLoader); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		want []byte
	}{{"BOOTX64.EFI", chain}, {"POUFORG.EFI", original}} {
		out := filepath.Join(dir, tc.name)
		cmd := exec.Command("mcopy", "-i", raw+"@@1048576", "::/EFI/BOOT/"+tc.name, out)
		if data, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("mcopy %s: %v: %s", tc.name, err, data)
		}
		got, err := os.ReadFile(out)
		if err != nil || !bytes.Equal(got, tc.want) {
			t.Fatalf("%s contents do not match: %v", tc.name, err)
		}
	}
	before, err := os.ReadFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := stageNitroUEFI(context.Background(), raw, chainPath, nitroDefaultLoader); err == nil {
		t.Fatal("accepted an existing backup loader")
	}
	after, err := os.ReadFile(raw)
	if err != nil || sha256.Sum256(before) != sha256.Sum256(after) {
		t.Fatalf("failed staging modified the disk: %v", err)
	}
}

func TestNitroUEFIInvalidGPT(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func([]byte)
	}{
		{"bad-header-crc", func(data []byte) { data[512+16] ^= 1 }},
		{"overlapping-partition", func(data []byte) {
			table := data[1024 : 1024+128*128]
			copy(table[128:144], []byte{1})
			binary.LittleEndian.PutUint64(table[128+32:], 2048)
			binary.LittleEndian.PutUint64(table[128+40:], 2049)
			hdr := data[512:1024]
			binary.LittleEndian.PutUint32(hdr[88:], crc32.ChecksumIEEE(table))
			binary.LittleEndian.PutUint32(hdr[16:], 0)
			binary.LittleEndian.PutUint32(hdr[16:], crc32.ChecksumIEEE(hdr[:92]))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := efidisk.BootDisk([]byte{0xc3})
			tc.mutate(data)
			path := filepath.Join(t.TempDir(), "disk.raw")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if _, _, err := efiPartition(f); err == nil {
				t.Fatal("accepted invalid GPT")
			}
		})
	}
}

func TestNitroUEFIConfig(t *testing.T) {
	dir := t.TempDir()
	chain, firmware := filepath.Join(dir, "chain.efi"), filepath.Join(dir, "firmware.fd")
	if err := os.WriteFile(chain, efidisk.EFIApplication([]byte{0xc3}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(firmware, []byte{0}, 0600); err != nil {
		t.Fatal(err)
	}
	base := Config{Profile: "ec2", Network: "none", Arch: "amd64", Boot: "uefi", Accel: "tcg", CPUs: 1, MemoryMiB: 128,
		FirmwareCode: firmware, FirmwareVars: firmware, NitroUEFIChainloader: chain}
	if _, err := base.Normalize(); err != nil {
		t.Fatalf("valid configuration: %v", err)
	}
	vendor := base
	vendor.NitroUEFILoaderPath = `/EFI/vendor/grubx64.efi`
	if _, err := vendor.Normalize(); err == nil {
		t.Fatal("accepted a legacy chainloader for a vendor path")
	}
	configurable := filepath.Join(dir, "configurable.efi")
	if err := os.WriteFile(configurable, configurableTestChain(), 0600); err != nil {
		t.Fatal(err)
	}
	vendor.NitroUEFIChainloader = configurable
	if normalized, err := vendor.Normalize(); err != nil || normalized.NitroUEFILoaderPath != vendor.NitroUEFILoaderPath {
		t.Fatalf("vendor configuration: %+v %v", normalized, err)
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.Profile = "gce" },
		func(c *Config) { c.Boot = "bios" },
		func(c *Config) { c.Arch = "arm64" },
		func(c *Config) { c.Accel = "kvm" },
		func(c *Config) { c.VerifyReprovisioning = true },
		func(c *Config) { c.NitroUEFIChainloader = firmware },
		func(c *Config) { c.NitroUEFIChainloader = ""; c.NitroUEFILoaderPath = "/EFI/vendor/boot.efi" },
		func(c *Config) { c.NitroUEFILoaderPath = "/EFI/../boot.efi" },
	} {
		cfg := base
		change(&cfg)
		if _, err := cfg.Normalize(); err == nil {
			t.Fatalf("accepted incompatible chainloader configuration: %+v", cfg)
		}
	}
}

// Convert the project-owned GPT/FAT fixture to a legacy MBR without changing
// the FAT volume itself, so the same loader can exercise either layout.
func nitroMBRDisk() []byte {
	disk := efidisk.BootDisk([]byte{0x90, 0xc3})
	clear(disk[446:510])
	clear(disk[512:1024])
	disk[446+4] = 0xef
	binary.LittleEndian.PutUint32(disk[446+8:], 2048)
	binary.LittleEndian.PutUint32(disk[446+12:], 65536)
	return disk
}

func TestNitroUEFIMBRPartitionValidation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func([]byte)
		ok     bool
	}{
		{"valid", func([]byte) {}, true},
		{"missing-signature", func(d []byte) { d[510] = 0 }, false},
		{"missing-esp", func(d []byte) { d[450] = 0x83 }, false},
		{"protective-mbr", func(d []byte) { d[450] = 0xee }, false},
		{"hybrid-mbr", func(d []byte) { d[466] = 0xee }, false},
		{"zero-start", func(d []byte) { binary.LittleEndian.PutUint32(d[454:], 0) }, false},
		{"out-of-bounds", func(d []byte) { binary.LittleEndian.PutUint32(d[458:], 0xffffffff) }, false},
		{"overlap", func(d []byte) {
			e := d[462:478]
			e[4] = 0x83
			binary.LittleEndian.PutUint32(e[8:], 4096)
			binary.LittleEndian.PutUint32(e[12:], 128)
		}, false},
		{"multiple-esp", func(d []byte) {
			e := d[462:478]
			e[4] = 0xef
			binary.LittleEndian.PutUint32(e[8:], 67584)
			binary.LittleEndian.PutUint32(e[12:], 128)
		}, false},
		{"adjacent-partition", func(d []byte) {
			e := d[462:478]
			e[4] = 0x83
			binary.LittleEndian.PutUint32(e[8:], 67584)
			binary.LittleEndian.PutUint32(e[12:], 128)
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			disk := nitroMBRDisk()
			tc.mutate(disk)
			p := filepath.Join(t.TempDir(), "disk.raw")
			if err := os.WriteFile(p, disk, 0600); err != nil {
				t.Fatal(err)
			}
			f, err := os.Open(p)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			off, length, err := efiPartition(f)
			if tc.ok && (err != nil || off != 1048576 || length != 65536*512) {
				t.Fatalf("partition: offset=%d length=%d error=%v", off, length, err)
			}
			if !tc.ok && err == nil {
				t.Fatal("accepted invalid MBR")
			}
		})
	}
}

func TestNitroUEFIStagesMBR(t *testing.T) {
	for _, tool := range []string{"mdir", "mcopy"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s unavailable", tool)
		}
	}
	dir := t.TempDir()
	disk, chainPath := filepath.Join(dir, "disk.raw"), filepath.Join(dir, "chain.efi")
	before := nitroMBRDisk()
	if err := os.WriteFile(disk, before, 0600); err != nil {
		t.Fatal(err)
	}
	chain := efidisk.EFIApplication([]byte{0xcc, 0xc3})
	if err := os.WriteFile(chainPath, chain, 0600); err != nil {
		t.Fatal(err)
	}
	if err := stageNitroUEFI(context.Background(), disk, chainPath, nitroDefaultLoader); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(disk)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before[:1048576], after[:1048576]) || !bytes.Equal(before[1048576+65536*512:], after[1048576+65536*512:]) {
		t.Fatal("staging modified bytes outside the EFI partition")
	}
	for _, tc := range []struct {
		name string
		want []byte
	}{
		{"BOOTX64.EFI", chain}, {"POUFORG.EFI", efidisk.EFIApplication([]byte{0x90, 0xc3})},
	} {
		out := filepath.Join(dir, tc.name)
		if data, err := exec.Command("mcopy", "-i", disk+"@@1048576", "::/EFI/BOOT/"+tc.name, out).CombinedOutput(); err != nil {
			t.Fatalf("mcopy: %v: %s", err, data)
		}
		got, err := os.ReadFile(out)
		if err != nil || !bytes.Equal(got, tc.want) {
			t.Fatalf("%s mismatch: %v", tc.name, err)
		}
	}
}
