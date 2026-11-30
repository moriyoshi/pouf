// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package qemu

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"pouf/internal/image"
	"pouf/internal/report"
)

// The setup application writes BootBEEF only to a copied variable store.
// The test replaces the fallback loader with that application, so a guest
// login cannot pass by silently falling back to the removable-media path.
func TestNitroUEFIVendorBoot(t *testing.T) {
	source := os.Getenv("POUF_NITRO_VENDOR_IMAGE")
	qemu := os.Getenv("POUF_PLUGIN_QEMU")
	data := os.Getenv("POUF_PLUGIN_FIRMWARE")
	code := os.Getenv("POUF_PLUGIN_UEFI_CODE")
	vars := os.Getenv("POUF_PLUGIN_UEFI_VARS")
	chain := os.Getenv("POUF_NITRO_VENDOR_CHAIN")
	if source == "" || qemu == "" || data == "" || code == "" || vars == "" || chain == "" {
		t.Skip("set Debian image, QEMU, UEFI and traced Nitro chainloader artifact paths")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	root := t.TempDir()
	firmwareDigests := make(map[string]string)
	for _, path := range []string{code, vars} {
		digest, err := image.Digest(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		firmwareDigests[path] = digest
	}
	original, err := image.Inspect(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	if original.Format != "qcow2" {
		t.Fatal("vendor boot fixture requires a Debian qcow2 image")
	}
	raw := filepath.Join(root, "guest.raw")
	if err := image.RawCopy(ctx, original.Path, raw, original.VirtualSize); err != nil {
		t.Fatal(err)
	}
	disk, err := os.Open(raw)
	if err != nil {
		t.Fatal(err)
	}
	offset, _, err := efiPartition(disk)
	disk.Close()
	if err != nil {
		t.Fatal(err)
	}
	fixture := filepath.Join(root, "fixture.efi")
	build := exec.CommandContext(ctx, "python3", "testdata/build_nitro_boot_entry.py", fixture)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build EFI boot-entry fixture: %v\n%s", err, out)
	}
	// This replacement is in a disposable raw copy, not the supplied source.
	copyCmd := exec.CommandContext(ctx, "mcopy", "-o", "-i", fmt.Sprintf("%s@@%d", raw, offset), fixture, "::/EFI/BOOT/BOOTX64.EFI")
	if out, err := copyCmd.CombinedOutput(); err != nil {
		t.Fatalf("stage EFI boot-entry fixture: %v\n%s", err, out)
	}
	privateVars := filepath.Join(root, "vars.fd")
	if err := copyFile(vars, privateVars); err != nil {
		t.Fatal(err)
	}
	setup := exec.CommandContext(ctx, qemu, "-L", data, "-machine", "pc,accel=tcg", "-cpu", "max", "-smp", "2", "-m", "512", "-display", "none", "-serial", "none", "-monitor", "none", "-nic", "none", "-no-reboot", "-debugcon", "stdio", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-drive", "if=pflash,format=raw,readonly=on,file="+escape(code), "-drive", "if=pflash,format=raw,file="+escape(privateVars), "-drive", "if=none,id=root,format=raw,file="+escape(raw), "-device", "nvme,drive=root,serial=pouf,bootindex=0")
	out, setupErr := setup.CombinedOutput()
	if setupErr == nil || setup.ProcessState == nil || setup.ProcessState.ExitCode() != 33 || !bytes.Contains(out, []byte("pouf_test_boot_entry_set\n")) {
		t.Fatalf("EFI boot-entry setup: %v\n%s", setupErr, out)
	}
	preparedVarsDigest, err := image.Digest(ctx, privateVars)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := image.Inspect(ctx, raw)
	if err != nil {
		t.Fatal(err)
	}
	debug := filepath.Join(root, "debug.log")
	wrapper := filepath.Join(root, "qemu")
	script := "#!/bin/sh\nexec \"$POUF_NITRO_QEMU\" \"$@\" -L \"$POUF_NITRO_FIRMWARE\" -debugcon \"file:$POUF_NITRO_DEBUG\"\n"
	if err := os.WriteFile(wrapper, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("POUF_NITRO_QEMU", qemu)
	t.Setenv("POUF_NITRO_FIRMWARE", data)
	t.Setenv("POUF_NITRO_DEBUG", debug)
	cfg := Config{Profile: "ec2", ProviderHardware: true, RootDevice: "nitro-ebs-vfio", NetworkDevice: "ena-vfio", Network: "isolated", Arch: "amd64", Boot: "uefi", Accel: "tcg", CPUs: 2, MemoryMiB: 1024, QEMUBinary: wrapper, FirmwareCode: code, FirmwareVars: privateVars, NitroUEFIChainloader: chain, NitroUEFILoaderPath: "/EFI/debian/grubx64.efi", VerifyGuestNetwork: true}
	r, err := Run(ctx, RunOptions{Image: prepared, Config: cfg, OutputRoot: root, ExpectSerial: regexp.MustCompile("login:")})
	if err != nil || r == nil || r.Status != report.Passed {
		t.Fatalf("vendor boot: %+v: %v", r, err)
	}
	checks := make(map[string]report.Status)
	for _, check := range r.Checks {
		checks[check.Name] = check.Status
	}
	for _, name := range []string{"serial-assertion", "guest-network", "source-unchanged"} {
		if checks[name] != report.Passed {
			t.Fatalf("missing %s evidence: %+v", name, r.Checks)
		}
	}
	trace, err := os.ReadFile(debug)
	if err != nil || bytes.Count(trace, []byte("pouf_nitro_exit_ok\n")) != 1 || bytes.Contains(trace, []byte("pouf_test_boot_entry_")) {
		t.Fatalf("vendor handoff or fallback evidence: %v %q", err, trace)
	}
	again, err := image.Inspect(ctx, source)
	if err != nil || again.SHA256 != original.SHA256 {
		t.Fatalf("original source changed: %v", err)
	}
	for path, before := range firmwareDigests {
		after, err := image.Digest(ctx, path)
		if err != nil || after != before {
			t.Fatalf("firmware template changed: %s: %v", path, err)
		}
	}
	if after, err := image.Digest(ctx, privateVars); err != nil || after != preparedVarsDigest {
		t.Fatalf("runner modified the prepared variable-store template: %v", err)
	}
}

// Boot a separately prepared legacy-MBR disk through the real staged chainloader.
func TestNitroUEFIMBRGuestBoot(t *testing.T) {
	source := os.Getenv("POUF_NITRO_MBR_IMAGE")
	qemu := os.Getenv("POUF_PLUGIN_QEMU")
	data := os.Getenv("POUF_PLUGIN_FIRMWARE")
	code := os.Getenv("POUF_PLUGIN_UEFI_CODE")
	vars := os.Getenv("POUF_PLUGIN_UEFI_VARS")
	chain := os.Getenv("POUF_NITRO_VENDOR_CHAIN")
	if source == "" || qemu == "" || data == "" || code == "" || vars == "" || chain == "" {
		t.Skip("set an MBR guest image, QEMU, UEFI and traced Nitro chainloader paths")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	info, err := image.Inspect(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	if info.Format != "raw" {
		t.Fatal("MBR fixture must be a raw image")
	}
	f, err := os.Open(source)
	if err != nil {
		t.Fatal(err)
	}
	var first [512]byte
	_, readErr := f.ReadAt(first[:], 0)
	_, _, partitionErr := efiPartition(f)
	f.Close()
	if readErr != nil || partitionErr != nil || first[510] != 0x55 || first[511] != 0xaa {
		t.Fatalf("invalid MBR fixture: %v %v", readErr, partitionErr)
	}
	for i := 0; i < 4; i++ {
		if first[446+i*16+4] == 0xee {
			t.Fatal("fixture must not use protective GPT")
		}
	}
	root := t.TempDir()
	debug, wrapper := filepath.Join(root, "debug.log"), filepath.Join(root, "qemu")
	script := "#!/bin/sh\nexec \"$POUF_NITRO_QEMU\" \"$@\" -L \"$POUF_NITRO_FIRMWARE\" -debugcon \"file:$POUF_NITRO_DEBUG\"\n"
	if err := os.WriteFile(wrapper, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("POUF_NITRO_QEMU", qemu)
	t.Setenv("POUF_NITRO_FIRMWARE", data)
	t.Setenv("POUF_NITRO_DEBUG", debug)
	cfg := Config{Profile: "ec2", ProviderHardware: true, RootDevice: "nitro-ebs-vfio", NetworkDevice: "ena-vfio", Network: "isolated", Arch: "amd64", Boot: "uefi", Accel: "tcg", CPUs: 2, MemoryMiB: 1024, QEMUBinary: wrapper, FirmwareCode: code, FirmwareVars: vars, NitroUEFIChainloader: chain, VerifyGuestNetwork: true}
	r, err := Run(ctx, RunOptions{Image: info, Config: cfg, OutputRoot: root, ExpectSerial: regexp.MustCompile(`login:`)})
	if err != nil || r == nil || r.Status != report.Passed {
		if r != nil {
			serial, _ := os.ReadFile(filepath.Join(r.Directory, "serial.log"))
			t.Logf("guest serial: %s", serial)
		}
		t.Fatalf("MBR guest boot: %+v: %v", r, err)
	}
	trace, err := os.ReadFile(debug)
	if err != nil || bytes.Count(trace, []byte("pouf_nitro_exit_ok\n")) != 1 {
		t.Fatalf("missing Nitro handoff: %v %q", err, trace)
	}
	digest, err := image.Digest(ctx, source)
	if err != nil || digest != info.SHA256 {
		t.Fatalf("MBR source changed: %v", err)
	}
}
