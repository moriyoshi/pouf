// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pouf/internal/testutil/efidisk"
)

func TestMSVMX64NVMeBootCLI(t *testing.T) {
	var help bytes.Buffer
	if err := run(context.Background(), []string{"msvm-x64", "--help"}, &help, &bytes.Buffer{}); err != nil || !strings.Contains(help.String(), "nvme-boot") || !strings.Contains(help.String(), "-bundle") || !strings.Contains(help.String(), "verify-reprovisioning") {
		t.Fatalf("missing NVMe option: %v: %s", err, help.String())
	}
	if err := run(context.Background(), []string{"msvm-x64", "--bundle", "/missing", "--qemu", "/qemu"}, &bytes.Buffer{}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "bundle cannot be combined") {
		t.Fatalf("accepted conflicting bundle arguments: %v", err)
	}
	if err := run(context.Background(), []string{"msvm-x64", "--independent-worker", "--memory-mib", "1024"}, &bytes.Buffer{}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "independent worker requires") {
		t.Fatalf("accepted incompatible worker memory: %v", err)
	}
	if err := run(context.Background(), []string{"msvm-x64", "--independent-worker", "--nvme-boot"}, &bytes.Buffer{}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "independent worker requires") {
		t.Fatalf("accepted worker with NVMe boot: %v", err)
	}
	if err := run(context.Background(), []string{"msvm-x64", "--disk-size-mib", "-1"}, &bytes.Buffer{}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "disk size") {
		t.Fatalf("accepted invalid disk size: %v", err)
	}
	imagePath := filepath.Join(t.TempDir(), "disk.raw")
	if err := os.WriteFile(imagePath, make([]byte, 4096), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(context.Background(), []string{"msvm-x64", "--assert-reprovision-command", "true"}, &bytes.Buffer{}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "require reprovisioning verification") {
		t.Fatalf("accepted reprovisioning assertion without verification: %v", err)
	}
	if err := run(context.Background(), []string{"msvm-x64", "--allow-guest-reboot", "--expect-serial", "login:", "--independent-worker", "--memory-mib", "1024", "--image", imagePath}, &bytes.Buffer{}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "independent worker requires") {
		t.Fatalf("reboot worker did not retain its memory validation: %v", err)
	}
	var output bytes.Buffer
	err := run(context.Background(), []string{"msvm-x64", "--nvme-boot"}, &output, &bytes.Buffer{})
	var report struct {
		NVMeBoot        bool `json:"nvme_boot"`
		MemoryMiB       int  `json:"memory_mib"`
		ResourceDiskMiB int  `json:"resource_disk_mib"`
	}
	if err == nil || json.Unmarshal(output.Bytes(), &report) != nil || !report.NVMeBoot || report.MemoryMiB != 2048 {
		t.Fatalf("NVMe defaults: %+v, %v, %s", report, err, output.String())
	}
	output.Reset()
	err = run(context.Background(), []string{"msvm-x64", "--nvme-boot", "--memory-mib", "1024"}, &output, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "image, firmware") || json.Unmarshal(output.Bytes(), &report) != nil || !report.NVMeBoot || report.MemoryMiB != 1024 {
		t.Fatalf("NVMe 1 GiB option: %+v, %v, %s", report, err, output.String())
	}
	output.Reset()
	err = run(context.Background(), []string{"msvm-x64", "--nvme-boot", "--resource-disk-mib", "256"}, &output, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "image, firmware") || json.Unmarshal(output.Bytes(), &report) != nil || !report.NVMeBoot || report.ResourceDiskMiB != 256 {
		t.Fatalf("NVMe resource option: %+v, %v, %s", report, err, output.String())
	}
	output.Reset()
	report.NVMeBoot, report.MemoryMiB, report.ResourceDiskMiB = false, 0, 0
	err = run(context.Background(), []string{"msvm-x64"}, &output, &bytes.Buffer{})
	if err == nil || json.Unmarshal(output.Bytes(), &report) != nil || report.NVMeBoot || report.MemoryMiB != 1024 {
		t.Fatalf("synthetic-disk defaults: %+v, %v, %s", report, err, output.String())
	}
	err = run(context.Background(), []string{"msvm-x64", "--nvme-boot", "--memory-mib", "1536"}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "x64 TCG memory must") {
		t.Fatalf("accepted incompatible NVMe memory: %v", err)
	}
}

// Both MSVM runners take pouf run's reproducibility options as flags and as
// keys of their config sections, validate them before any VM work, and
// record the seed and clock with pouf run's field names.
func TestMSVMReproducibilityOptions(t *testing.T) {
	for _, cmd := range []string{"msvm", "msvm-x64"} {
		var help bytes.Buffer
		if err := run(context.Background(), []string{cmd, "--help"}, &help, &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"--seed", "--instance-id", "--clock", "--image-sha256"} {
			if !strings.Contains(help.String(), name) {
				t.Errorf("%s help lacks %s", cmd, name)
			}
		}
		base := []string{cmd, "--no-user-config", "--image", "missing", "--firmware", "missing", "--expect-serial", "ready"}
		for _, tc := range []struct {
			args []string
			want string
		}{
			{[]string{"--seed", "a\nb"}, "--seed"},
			{[]string{"--instance-id", "i-0123abcd"}, "Azure --instance-id"},
			{[]string{"--instance-id", "CD593F1F-B307-4477-BB4E-E9143C8892FB"}, "Azure --instance-id"},
			{[]string{"--clock", "2030-01-01"}, "--clock"},
			{[]string{"--image-sha256", "abc"}, "--image-sha256"},
		} {
			err := run(context.Background(), append(append([]string(nil), base...), tc.args...), &bytes.Buffer{}, &bytes.Buffer{})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s %v: %v, want %q", cmd, tc.args, err, tc.want)
			}
		}
		dir := t.TempDir()
		f := writeFile(t, dir, "bad.toml", "["+cmd+"]\nimage = \"missing\"\nfirmware = \"missing\"\nexpect-serial = \"ready\"\nseed = \"lab\"\ninstance-id = \"cd593f1f-b307-4477-bb4e-e9143c8892fb\"\nclock = \"2030-01-01T00:00:00Z\"\nimage-sha256 = \"zz\"\n")
		if err := run(context.Background(), []string{cmd, "--no-user-config", "--config", f}, &bytes.Buffer{}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "--image-sha256") {
			t.Errorf("%s: configured image-sha256 must be validated: %v", cmd, err)
		}
	}
	// msvm-x64 records the configured seed and normalized clock even when
	// the run fails validation later.
	dir := t.TempDir()
	f := writeFile(t, dir, "x.toml", "[msvm-x64]\nseed = \"lab\"\nclock = \"2030-01-01T09:00:00+09:00\"\n")
	var output bytes.Buffer
	err := run(context.Background(), []string{"msvm-x64", "--no-user-config", "--config", f}, &output, &bytes.Buffer{})
	var result struct {
		Invocation struct {
			Seed       string `json:"seed"`
			SeedSource string `json:"seed_source"`
			Reproduce  string `json:"reproduce"`
		} `json:"invocation"`
		Clock string `json:"clock"`
	}
	if err == nil || !strings.Contains(err.Error(), "image, firmware") || json.Unmarshal(output.Bytes(), &result) != nil {
		t.Fatalf("x64 config: %v: %s", err, output.String())
	}
	if result.Invocation.Seed != "lab" || result.Invocation.SeedSource != "flag" || result.Invocation.Reproduce == "" || result.Clock != "2030-01-01T00:00:00Z" {
		t.Fatalf("x64 reproducibility record: %+v", result)
	}
}

func TestMSVMX64NVMeBootCLIIntegration(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_X64_EFI_PCI_PROBE") != "1" {
		t.Skip("set POUF_TEST_MSVM_X64_EFI_PCI_PROBE and firmware/QEMU/plugin paths")
	}
	program, err := os.ReadFile("../../internal/msvmx64/testdata/efi_pci_nvme_probe.bin")
	if err != nil {
		t.Fatal(err)
	}
	image := filepath.Join(t.TempDir(), "efi.raw")
	if err := os.WriteFile(image, efidisk.BootDisk(program), 0600); err != nil {
		t.Fatal(err)
	}
	var out, serial bytes.Buffer
	args := []string{"msvm-x64", "--nvme-boot", "--image", image}
	if bundle := os.Getenv("POUF_TEST_MSVM_X64_BUNDLE"); bundle != "" {
		args = append(args, "--bundle", bundle)
	} else {
		args = append(args, "--firmware", os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE"),
			"--qemu", os.Getenv("POUF_PLUGIN_QEMU"), "--qemu-data", os.Getenv("POUF_PLUGIN_FIRMWARE"),
			"--plugin", os.Getenv("POUF_PLUGIN_VMBUS_LIBRARY"))
	}
	args = append(args, "--expect-serial", "_DONE", "--provisioning-media=false", "--timeout", "3m")
	err = run(context.Background(), args, &out, &serial)
	var report struct {
		NVMeBoot        bool `json:"nvme_boot"`
		MemoryMiB       int  `json:"memory_mib"`
		SourceUnchanged bool `json:"source_unchanged"`
	}
	if err != nil || json.Unmarshal(out.Bytes(), &report) != nil || !report.NVMeBoot || report.MemoryMiB != 2048 || !report.SourceUnchanged || !bytes.Contains(serial.Bytes(), []byte("POUF_EFI_R1_N1_L1_DONE")) {
		t.Fatalf("NVMe CLI: %+v: %v\nreport=%s\nserial=%s", report, err, out.String(), serial.String())
	}
}

func TestCLIRejectsUnverifiableChecks(t *testing.T) {
	for _, args := range [][]string{
		{"check", "missing.raw"},
		{"check", "--expect-serial", "a*", "missing.raw"},
		{"run", "--timeout", "0s", "missing.raw"},
		{"run", "--arch", "mips", "missing.raw"},
		{"metadata", "ec2", "--listen", "0.0.0.0:8000"},
		{"metadata", "azure"},
		{"check", "--verify-guest-agent", "--arch", "amd64", "missing.raw"},
		{"check", "--profile", "gce", "--verify-guest-agent", "--verify-provisioning", "--ssh-user", "nativeuser", "missing.raw"},
		{"check", "--arch", "amd64", "--verify-startup-script", "missing.raw"},
		{"check", "--arch", "amd64", "--profile", "gce", "--verify-startup-script", "--ssh-user", "debian", "missing.raw"},
		{"metadata", "update"},
		{"metadata", "update", "--socket", "missing", "--file", "missing.json", "--timeout", "0s"},
		{"metadata", "gce", "--listen", "0.0.0.0:8000"},
		{"metadata", "gce", "--instance-id", "-1"},
		{"metadata", "gce", "--project-number", "01"},
		{"check", "--arch", "amd64", "--profile", "gce", "--verify-provisioning", "missing.raw"},
		{"check", "--arch", "amd64", "--verify-provisioning", "missing.raw"},
		{"check", "--arch", "amd64", "--verify-reboot", "missing.raw"},
		{"check", "--arch", "amd64", "--verify-reprovisioning", "missing.raw"},
		{"check", "--arch", "amd64", "--verify-reprovisioning", "--verify-reboot", "--ssh-user", "debian", "missing.raw"},
		{"check", "--arch", "amd64", "--assert-command", "true", "missing.raw"},
		{"check", "--arch", "amd64", "--verify-guest-network", "missing.raw"},
	} {
		if err := run(context.Background(), args, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
}

func TestHelp(t *testing.T) {
	var out bytes.Buffer
	if err := run(context.Background(), []string{"help"}, &out, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "EC2 provisioning checks are optional") {
		t.Fatal("missing scope limitation")
	}
}

func TestMSVMCommandHelpAndRequiredOptions(t *testing.T) {
	var help bytes.Buffer
	if err := run(context.Background(), []string{"msvm", "--help"}, &help, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"firmware", "image", "expect-serial", "serial-send", "serial-send-after", "serial-send-delay", "verify-agent-goal-state", "verify-kvp-exchange", "verify-storage-io", "verify-shutdown", "verify-guest-network", "time-sync", "released-firmware-compat"} {
		if !strings.Contains(help.String(), name) {
			t.Fatalf("missing MSVM help for %s", name)
		}
	}
	if err := run(context.Background(), []string{"msvm", "--image", "missing"}, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
		t.Fatal("missing firmware and serial marker accepted")
	}
	err := run(context.Background(), []string{"msvm", "--image", "missing", "--firmware", "missing", "--verify-provisioning", "--verify-guest-network"}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "requires expect-serial") {
		t.Fatalf("network verification accepted without serial marker: %v", err)
	}
	err = run(context.Background(), []string{"msvm", "--image", "missing", "--firmware", "missing", "--expect-serial", "ready", "--assert-command", "true"}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "requires provisioning verification") {
		t.Fatalf("assertion accepted without verification: %v", err)
	}
	err = run(context.Background(), []string{"msvm", "--image", "missing", "--firmware", "missing", "--expect-serial", "ready", "--verify-network-reopen"}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "requires provisioning verification") {
		t.Fatalf("network reopen accepted without verification: %v", err)
	}
	err = run(context.Background(), []string{"msvm", "--image", "missing", "--firmware", "missing", "--expect-serial", "ready", "--verify-agent-goal-state"}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "requires provisioning verification") {
		t.Fatalf("agent goal state accepted without provisioning: %v", err)
	}
	err = run(context.Background(), []string{"msvm", "--image", "missing", "--firmware", "missing", "--expect-serial", "ready", "--verify-kvp-exchange"}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "requires provisioning verification") {
		t.Fatalf("KVP exchange accepted without provisioning: %v", err)
	}
	err = run(context.Background(), []string{"msvm", "--image", "missing", "--firmware", "missing", "--expect-serial", "ready", "--verify-storage-io"}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "requires provisioning verification") {
		t.Fatalf("storage I/O accepted without provisioning: %v", err)
	}
	for _, extra := range [][]string{{"--serial-send", "x"}, {"--serial-send-after", "prompt"}, {"--serial-send-delay", "1ms"}, {"--serial-send", "x", "--serial-send-after", "prompt", "--serial-send-delay", "-1s"}} {
		args := append([]string{"msvm", "--image", "missing", "--firmware", "missing", "--expect-serial", "ready"}, extra...)
		err := run(context.Background(), args, &bytes.Buffer{}, &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), "serial-send and serial-send-after") {
			t.Fatalf("invalid serial input accepted: %v: %v", args, err)
		}
	}
}

func TestQEMUSerialInputRequiresTriggerAndData(t *testing.T) {
	for _, extra := range [][]string{{"--serial-send", "root"}, {"--serial-send-after", "login:"}, {"--serial-send-after", "a", "--serial-send-after", "b", "--serial-send", "x"}, {"--serial-send-after", "", "--serial-send", "x"}} {
		args := append([]string{"check", "--expect-serial", "ready"}, extra...)
		args = append(args, "missing.raw")
		err := run(context.Background(), args, &bytes.Buffer{}, &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), "serial-send and serial-send-after") {
			t.Fatalf("invalid serial input accepted: %v", err)
		}
	}
}

func TestSerialStepsArePairedAndLiteral(t *testing.T) {
	steps, err := makeSerialSteps([]string{"root device", "login:"}, []string{"\r", "root\r"})
	if err != nil || len(steps) != 2 || steps[0].Trigger != "root device" || steps[0].Input != "\r" || steps[1].Trigger != "login:" || steps[1].Input != "root\r" {
		t.Fatalf("serial steps: %+v, %v", steps, err)
	}
	if _, err := makeSerialSteps(make([]string, 17), make([]string, 17)); err == nil {
		t.Fatal("too many serial steps accepted")
	}
	if _, err := makeSerialSteps([]string{strings.Repeat("x", 4097)}, []string{"a"}); err == nil {
		t.Fatal("oversized trigger accepted")
	}
}

func TestCLIRejectsConflictingNetworkOptions(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"run", "--network", "none", "--ssh", "missing.raw"}, "require isolated networking"},
		{[]string{"run", "--network", "none", "--metadata", "ec2", "missing.raw"}, "require isolated networking"},
		{[]string{"run", "--metadata", "none", "--user-data", "missing.yaml", "missing.raw"}, "require --metadata ec2"},
		{[]string{"run", "--ssh-port", "65536", "missing.raw"}, "SSH port must"},
		{[]string{"run", "--startup-script", "missing.sh", "missing.raw"}, "requires GCE metadata"},
		{[]string{"run", "--gce-metadata", "missing.json", "missing.raw"}, "requires --metadata gce"},
		{[]string{"run", "--profile", "gce", "--metadata", "ec2", "missing.raw"}, "must match"},
		{[]string{"check", "--profile", "azure", "--verify-provisioning", "missing.raw"}, "verification requires --ssh-user"},
		{[]string{"check", "--profile", "azure", "--verify-guest-agent", "--ssh-user", "debian", "missing.raw"}, "guest-agent verification requires the GCE"},
		{[]string{"run", "--profile", "azure", "--metadata", "gce", "missing.raw"}, "must match"},
		{[]string{"run", "--profile", "azure", "--provider-hardware", "missing.raw"}, "requires the experimental ARM64 TCG plugin"},
		{[]string{"run", "--profile", "ec2", "--provider-hardware", "--root-device", "virtio", "missing.raw"}, "conflicts"},
		{[]string{"run", "--profile", "ec2", "--ebs-volume-id", "vol-0123456789abcdef0", "missing.raw"}, "requires the nitro-ebs root device"},
		{[]string{"run", "--profile", "ec2", "--root-device", "nitro-ebs", "--qemu-binary", "custom", "--ebs-volume-id", "vol-bad", "missing.raw"}, "8 or 17 lowercase hexadecimal digits"},
		{[]string{"run", "--profile", "gce", "--gce-disk-device-name", "boot-disk", "missing.raw"}, "requires a GCE persistent disk root device"},
		{[]string{"run", "--profile", "gce", "--root-device", "gce-pd", "--gce-disk-device-name", "bad,name", "missing.raw"}, "lowercase RFC 1035"},
		{[]string{"run", "--profile", "generic", "--verify-reboot", "--ssh-user", "debian", "missing.raw"}, "requires the EC2, GCE or Azure profile"},
		{[]string{"run", "--profile", "azure", "--verify-reprovisioning", "--ssh-user", "debian", "missing.raw"}, "requires the EC2 or GCE profile"},
		{[]string{"check", "--expect-serial", "ready", "--reprovision-user-data", "missing.yaml", "missing.raw"}, "require --verify-reprovisioning"},
		{[]string{"check", "--expect-serial", "ready", "--assert-reprovision-command", "true", "missing.raw"}, "require --verify-reprovisioning"},
	}
	for _, tc := range cases {
		args := append([]string{"run", "--arch", "amd64", "--boot", "bios"}, tc.args[1:]...)
		err := run(context.Background(), args, &bytes.Buffer{}, &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: got %v, want %q", tc.args, err, tc.want)
		}
	}
}

func TestNativeCLIRejectsUnsupportedProfilesAndMissingInputs(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"check", "--profile", "azure", "--verify-vmbus-heartbeat", "--ssh-user", "debian", "missing.raw"}, "explicit --qemu-binary"},
		{[]string{"check", "--profile", "gce", "--verify-vmbus-heartbeat", "--qemu-binary", "custom", "--ssh-user", "debian", "missing.raw"}, "Azure profile"},
		{[]string{"check", "--profile", "azure", "--verify-vmbus-heartbeat", "--qemu-binary", "custom", "--ssh-user", "debian", "--arch", "amd64", "--accel", "tcg", "missing.raw"}, "requires Linux/amd64"},
	} {
		err := run(context.Background(), tc.args, &bytes.Buffer{}, &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatal(tc.args, err)
		}
	}
}
func TestCLIHelpIncludesNativeScopeAndExecutableSelection(t *testing.T) {
	var out bytes.Buffer
	if err := run(context.Background(), []string{"check", "--help"}, &out, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"verify-vmbus-heartbeat", "qemu-binary", "provider-hardware", "ebs-volume-id", "gce-disk-device-name", "gce-gvnic-coherent-dma", "ec2-ena-coherent-dma", "ec2-ebs-coherent-dma"} {
		if !strings.Contains(out.String(), flag) {
			t.Fatal("missing option", flag)
		}
	}
}
