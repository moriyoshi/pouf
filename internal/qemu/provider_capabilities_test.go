// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"pouf/internal/image"
	"pouf/internal/report"
)

func TestAzureNVMeFirmwareTopology(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  Config
		want report.Status
	}{
		{"azure-bios-nvme", Config{Profile: "azure", RootDevice: "nvme", Boot: "bios"}, report.Inconclusive},
		{"azure-bios-identified-nvme", Config{Profile: "azure", RootDevice: "azure-nvme", Boot: "bios"}, report.Inconclusive},
		{"azure-uefi-identified-nvme", Config{Profile: "azure", RootDevice: "azure-nvme", Boot: "uefi"}, report.Passed},
		{"azure-uefi-nvme", Config{Profile: "azure", RootDevice: "nvme", Boot: "uefi"}, report.Passed},
		{"azure-bios-scsi", Config{Profile: "azure", RootDevice: "virtio-scsi", Boot: "bios"}, report.Passed},
		{"generic-bios-nvme", Config{Profile: "generic", RootDevice: "nvme", Boot: "bios"}, report.Passed},
		{"ec2-bios-nvme", Config{Profile: "ec2", RootDevice: "nvme", Boot: "bios"}, report.Passed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &report.Report{}
			r.Add("boot", report.Passed, true, "guest reached the requested marker")
			recordProviderTopology(tc.cfg, r)
			r.Complete()
			if r.Status != tc.want {
				t.Fatalf("status=%s checks=%+v, want %s", r.Status, r.Checks, tc.want)
			}
			if tc.want == report.Inconclusive && (len(r.Checks) != 2 || r.Checks[1].Status != report.Unsupported || !r.Checks[1].Required) {
				t.Fatalf("missing required Azure firmware gap: %+v", r.Checks)
			}
		})
	}
}

func TestProviderDeviceCapabilities(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture")
	}
	for _, tc := range []struct {
		name, output, nvme string
		cfg                Config
		want               report.Status
	}{
		{"ec2", "name \"pouf-ena-experimental\", bus PCI", "x-pouf-ebs=<bool> - identity", Config{NetworkDevice: "ena", RootDevice: "nitro-ebs"}, report.Passed},
		{"ebs-vfio-only", "name \"vfio-user-pci\", bus PCI", "", Config{RootDevice: "nitro-ebs-vfio"}, report.Passed},
		{"ebs-vfio-with-ena", "name \"vfio-user-pci\", bus PCI", "", Config{RootDevice: "nitro-ebs-vfio", NetworkDevice: "ena-vfio"}, report.Passed},
		{"ec2-vfio", "name \"vfio-user-pci\", bus PCI", "", Config{NetworkDevice: "ena-vfio", RootDevice: "virtio"}, report.Passed},
		{"ec2-vfio-ebs", "name \"vfio-user-pci\", bus PCI", "x-pouf-ebs=<bool> - identity", Config{NetworkDevice: "ena-vfio", RootDevice: "nitro-ebs"}, report.Passed},
		{"gce-vfio", "name \"vfio-user-pci\", bus PCI", "", Config{NetworkDevice: "gvnic-vfio", RootDevice: "gce-pd"}, report.Passed},
		{"gce-nvme-vfio", "name \"vfio-user-pci\", bus PCI", "", Config{RootDevice: "gce-nvme-vfio"}, report.Passed},
		{"gce-nvme-vfio-missing", "name \"virtio-net-pci\", bus PCI", "", Config{RootDevice: "gce-nvme-vfio"}, report.Unsupported},
		{"gce", "name \"pouf-gve-experimental\", bus PCI", "", Config{NetworkDevice: "gvnic", RootDevice: "gce-pd"}, report.Passed},
		{"missing-nic", "name \"pouf-ena-experimental-old\", bus PCI", "x-pouf-ebs=<bool>", Config{NetworkDevice: "ena", RootDevice: "nitro-ebs"}, report.Unsupported},
		{"missing-ebs", "name \"pouf-ena-experimental\", bus PCI", "x-pouf-ebs-old=<bool>", Config{NetworkDevice: "ena", RootDevice: "nitro-ebs"}, report.Unsupported},
		{"missing-gvnic", "name \"pouf-ena-experimental\", bus PCI", "", Config{NetworkDevice: "gvnic"}, report.Unsupported},
		{"query-failed", "FAIL", "", Config{NetworkDevice: "ena"}, report.Inconclusive},
		{"ebs-only", "", "x-pouf-ebs=<bool>", Config{RootDevice: "nitro-ebs"}, report.Passed},
		{"azure-nvme", "", "model=<str> - model", Config{RootDevice: "azure-nvme"}, report.Passed},
		{"azure-nvme-missing-model", "", "model-old=<str>", Config{RootDevice: "azure-nvme"}, report.Unsupported},
		{"offline-ec2-no-nic-query", "FAIL", "x-pouf-ebs=<bool>", Config{Network: "none", NetworkDevice: "ena", RootDevice: "nitro-ebs"}, report.Passed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "qemu with spaces")
			body := "#!/bin/sh\ncase \"$2\" in\nhelp) "
			if tc.output == "FAIL" {
				body += "exit 7"
			} else {
				body += "printf '%s\\n' '" + tc.output + "'"
			}
			body += ";;\nnvme,help) printf '%s\\n' '" + tc.nvme + "';;\n*) exit 9;;\nesac\n"
			if err := os.WriteFile(path, []byte(body), 0700); err != nil {
				t.Fatal(err)
			}
			r := &report.Report{}
			err := checkProviderDevices(context.Background(), path, tc.cfg, r)
			if (err == nil) != (tc.want == report.Passed) || len(r.Checks) != 1 || r.Checks[0].Status != tc.want || !r.Checks[0].Required {
				t.Fatalf("check: %v, %+v", err, r.Checks)
			}
			r.Complete()
			if tc.want != report.Passed && r.Status != report.Inconclusive {
				t.Fatalf("missing emulator capability became guest failure: %+v", r)
			}
		})
	}
	r := &report.Report{}
	if err := checkProviderDevices(context.Background(), "/nonexistent", Config{RootDevice: "virtio", NetworkDevice: "virtio"}, r); err != nil || len(r.Checks) != 0 {
		t.Fatalf("generic devices unexpectedly queried: %v %+v", err, r.Checks)
	}
	if err := checkProviderDevices(context.Background(), "/nonexistent", Config{Network: "none", RootDevice: "gce-pd", NetworkDevice: "gvnic"}, r); err != nil || len(r.Checks) != 0 {
		t.Fatalf("offline GCE unexpectedly queried NIC capabilities: %v %+v", err, r.Checks)
	}
}

func TestRunStopsBeforeLaunchWhenProviderDeviceIsMissing(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture")
	}
	dir := t.TempDir()
	qemu := filepath.Join(dir, "qemu")
	script := `#!/bin/sh
case "$1" in
  --version) printf '%s\n' 'QEMU emulator version 1.0';;
  -device) printf '%s\n' 'name "virtio-net-pci", bus PCI';;
  *) : > "$POUF_PROVIDER_LAUNCH_MARKER"; exit 1;;
esac
`
	if err := os.WriteFile(qemu, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, "launched")
	t.Setenv("POUF_PROVIDER_LAUNCH_MARKER", marker)
	imagePath := filepath.Join(dir, "disk.raw")
	data := []byte("disposable source")
	if err := os.WriteFile(imagePath, data, 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	r, err := Run(context.Background(), RunOptions{
		Image:      image.Info{Path: imagePath, Format: "raw", VirtualSize: int64(len(data)), SHA256: fmt.Sprintf("%x", digest)},
		Config:     Config{Profile: "gce", ProviderHardware: true, QEMUBinary: qemu, Arch: "amd64", Boot: "bios", Accel: "tcg", CPUs: 1, MemoryMiB: 128},
		OutputRoot: filepath.Join(dir, "runs"),
	})
	if err == nil || r == nil || r.Status != report.Inconclusive || len(r.Command) != 0 {
		t.Fatalf("missing capability must be inconclusive before launch: %v %+v", err, r)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("QEMU launch was attempted: %v", err)
	}
	checks := map[string]report.Status{}
	for _, check := range r.Checks {
		checks[check.Name] = check.Status
	}
	if checks["provider-device-capabilities"] != report.Unsupported || checks["source-unchanged"] != report.Passed {
		t.Fatalf("unexpected capability or source result: %+v", r.Checks)
	}
}

func TestProviderDeviceCapabilitiesRealQEMU(t *testing.T) {
	provider, stock := os.Getenv("POUF_PROVIDER_QEMU"), os.Getenv("POUF_PLUGIN_QEMU")
	if provider == "" || stock == "" {
		t.Skip("set POUF_PROVIDER_QEMU and POUF_PLUGIN_QEMU")
	}
	for _, cfg := range []Config{{NetworkDevice: "ena", RootDevice: "nitro-ebs"}, {NetworkDevice: "gvnic", RootDevice: "gce-pd"}} {
		for _, tc := range []struct {
			binary string
			want   report.Status
		}{{provider, report.Passed}, {stock, report.Unsupported}} {
			r := &report.Report{}
			err := checkProviderDevices(context.Background(), tc.binary, cfg, r)
			if (err == nil) != (tc.want == report.Passed) || len(r.Checks) != 1 || r.Checks[0].Status != tc.want {
				t.Fatalf("%+v %s: %v %+v", cfg, tc.binary, err, r.Checks)
			}
		}
	}
	for _, tc := range []struct {
		binary string
		want   report.Status
	}{{provider, report.Unsupported}, {stock, report.Passed}} {
		r := &report.Report{}
		err := checkProviderDevices(context.Background(), tc.binary, Config{RootDevice: "azure-nvme"}, r)
		if (err == nil) != (tc.want == report.Passed) || len(r.Checks) != 1 || r.Checks[0].Status != tc.want {
			t.Fatalf("Azure NVMe %s: %v %+v", tc.binary, err, r.Checks)
		}
	}
}
