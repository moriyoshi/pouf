package msvmx64

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"pouf/internal/network"
	"pouf/internal/testutil/efidisk"
)

type stopOnPowerFailure struct {
	output *bytes.Buffer
	cancel context.CancelFunc
}

// stopOnRestartFailure keeps all serial output while ending a failed guest
// workload promptly. The marker is emitted after its network diagnostics.
type stopOnRestartFailure struct {
	output io.Writer
	serial *bytes.Buffer
	cancel context.CancelFunc
}

func (w stopOnRestartFailure) Write(p []byte) (int, error) {
	n, err := w.output.Write(p)
	if bytes.Contains(w.serial.Bytes(), []byte("POUF_NET_RESTART_FAIL")) {
		w.cancel()
	}
	return n, err
}

const netbsdNVMeRootCheck = `dmesg | grep -q 'ld0 at nvme0' && root=$(mount | awk '$2 == "on" && $3 == "/" {print $1}') && case "$root" in /dev/ld0[a-p]) true;; /dev/dk*) wedge=${root#/dev/}; dmesg | grep -q "$wedge at ld0:";; *) false;; esac`

var linuxKernelFault = regexp.MustCompile(`(?m)^\[\s*[0-9.]+\]\s+(?:invalid opcode:|BUG:|Kernel panic -|general protection fault:|Oops:)`)

func TestLinuxKernelFaultDetection(t *testing.T) {
	for _, tc := range []struct {
		text string
		want bool
	}{
		{"[   10.269726] invalid opcode: 0000 [#1] PREEMPT SMP\n", true},
		{"[    3.1] Kernel panic - not syncing: fatal exception\n", true},
		{"[   10.2] BUG: unable to handle page fault\n", true},
		{"[    1.2] random: crng init done\n", false},
		{"cloud-init: configuration text contains invalid opcode:\n", false},
	} {
		if got := linuxKernelFault.MatchString(tc.text); got != tc.want {
			t.Fatalf("kernel fault detection %q = %t, want %t", tc.text, got, tc.want)
		}
	}
}

func TestNetBSDNVMeRootCheck(t *testing.T) {
	dir := t.TempDir()
	for name, variable := range map[string]string{"mount": "POUF_TEST_MOUNT", "dmesg": "POUF_TEST_DMESG"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\nprintf '%s\\n' \"$"+variable+"\"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name, mounted, messages string
		want                    bool
	}{
		{"nvme wedge", "/dev/dk1 on / type ffs (local)", "ld0 at nvme0 nsid 1\ndk1 at ld0: root", true},
		{"nvme partition", "/dev/ld0a on / type ffs (local)", "ld0 at nvme0 nsid 1", true},
		{"wrong wedge parent", "/dev/dk1 on / type ffs (local)", "ld0 at nvme0 nsid 1\ndk1 at sd0: root", false},
		{"missing nvme", "/dev/dk1 on / type ffs (local)", "ld0 at virtio0\ndk1 at ld0: root", false},
		{"different root", "/dev/sd0a on / type ffs (local)", "ld0 at nvme0 nsid 1", false},
		{"not root mount", "/dev/dk1 on /data type ffs (local)", "ld0 at nvme0 nsid 1\ndk1 at ld0: root", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("/bin/sh", "-c", netbsdNVMeRootCheck)
			cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "POUF_TEST_MOUNT="+tc.mounted, "POUF_TEST_DMESG="+tc.messages)
			output, err := cmd.CombinedOutput()
			if (err == nil) != tc.want {
				t.Fatalf("check returned %v, want success %t: %s", err, tc.want, output)
			}
		})
	}
}

func readPCIProbeTable(t *testing.T, required bool) []byte {
	t.Helper()
	path := os.Getenv("POUF_TEST_MSVM_X64_NVME_PCI_ACPI")
	if path == "" {
		if !required {
			return nil
		}
		return bytes.Clone(q35PCIRootTable)
	}
	table, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(table) == 0 {
		t.Fatal("PCI probe ACPI table is empty")
	}
	return table
}

func q35ProbeMemory(t *testing.T) int {
	t.Helper()
	switch os.Getenv("POUF_TEST_MSVM_X64_Q35_MEMORY_MIB") {
	case "", "2048":
		return 2048
	case "1024":
		return 1024
	case "3072":
		return 3072
	case "4096":
		return 4096
	case "6144":
		return 6144
	case "8192":
		return 8192
	default:
		t.Fatal("Q35 memory probe must be 1024, 2048, 3072, 4096, 6144 or 8192 MiB")
		return 0
	}
}

// A tiny original EFI application reports whether the firmware exposes the
// PCI-root and NVMe pass-through protocols before ExitBootServices. Locating
// its own loaded-image protocol is a positive control for the API call.
func TestFirmwarePCIAndNVMeProtocols(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_X64_EFI_PCI_PROBE") != "1" {
		t.Skip("set POUF_TEST_MSVM_X64_EFI_PCI_PROBE and x64 firmware/QEMU/plugin paths")
	}
	program, err := os.ReadFile("testdata/efi_pci_nvme_probe.bin")
	if err != nil {
		t.Fatal(err)
	}
	if nasm := os.Getenv("POUF_TEST_NASM"); nasm != "" {
		assembled := filepath.Join(t.TempDir(), "probe.bin")
		output, err := exec.Command(nasm, "-f", "bin", "testdata/efi_pci_nvme_probe.asm", "-o", assembled).CombinedOutput()
		if err != nil {
			t.Fatalf("assemble EFI probe: %v: %s", err, output)
		}
		actual, err := os.ReadFile(assembled)
		if err != nil || !bytes.Equal(actual, program) {
			t.Fatalf("EFI probe does not match source: %v", err)
		}
		if os.Getenv("POUF_TEST_MSVM_X64_Q35_PCIE_PROBE") == "1" {
			for _, memory := range []string{"1024", "2048", "3072", "4096", "6144", "8192"} {
				bootstrap := filepath.Join(t.TempDir(), "q35-bootstrap.bin")
				args := []string{"-f", "bin", "-DPOUF_PCIE_Q35"}
				if memory == "3072" || memory == "4096" || memory == "6144" || memory == "8192" {
					high := "1024"
					if memory == "4096" {
						high = "2048"
					}
					if memory == "6144" {
						high = "4096"
					}
					if memory == "8192" {
						high = "6144"
					}
					args = append(args, "-DPOUF_RAM_2048", "-DPOUF_Q35_SPLIT", "-DPOUF_Q35_HIGH_"+high)
				} else {
					args = append(args, "-DPOUF_RAM_"+memory)
				}
				args = append(args, "../qemu/testdata/tcg_plugin_msvm_sec_mtrr_probe.asm", "-o", bootstrap)
				output, err := exec.Command(nasm, args...).CombinedOutput()
				if err != nil {
					t.Fatalf("assemble %s MiB Q35 bootstrap: %v: %s", memory, err, output)
				}
				actual, err := os.ReadFile(bootstrap)
				if err != nil {
					t.Fatal(err)
				}
				fixture, err := os.ReadFile("../hyperv/synic/msvm_x64_bootstrap/" + memory + "-q35-probe.bin")
				if err != nil || !bytes.Equal(actual, fixture) {
					t.Fatalf("%s MiB Q35 bootstrap does not match source: %v", memory, err)
				}
			}
		}
	}
	imagePath := filepath.Join(t.TempDir(), "efi-probe.raw")
	if err := os.WriteFile(imagePath, efidisk.BootDisk(program), 0600); err != nil {
		t.Fatal(err)
	}
	table := readPCIProbeTable(t, os.Getenv("POUF_TEST_MSVM_X64_Q35_PCIE_PROBE") == "1")
	if iasl := os.Getenv("POUF_TEST_IASL"); iasl != "" && os.Getenv("POUF_TEST_MSVM_X64_NVME_PCI_ACPI") == "" && len(table) != 0 {
		prefix := filepath.Join(t.TempDir(), "pci-root")
		output, err := exec.Command(iasl, "-p", prefix, "testdata/pci_root_probe.asl").CombinedOutput()
		if err != nil {
			t.Fatalf("compile PCI probe table: %v: %s", err, output)
		}
		actual, err := os.ReadFile(prefix + ".aml")
		if err != nil || !bytes.Equal(actual, table) {
			t.Fatalf("PCI probe table does not match source and compiler version: %v", err)
		}
	}
	cases := []struct {
		name   string
		table  []byte
		q35    bool
		direct bool
	}{{"without-acpi", nil, false, false}}
	if len(table) != 0 {
		cases = append(cases, struct {
			name   string
			table  []byte
			q35    bool
			direct bool
		}{"with-acpi", table, false, false})
		if os.Getenv("POUF_TEST_MSVM_X64_Q35_PCIE_PROBE") == "1" {
			cases = append(cases, struct {
				name   string
				table  []byte
				q35    bool
				direct bool
			}{"q35-pcie", table, true, false})
			if os.Getenv("POUF_TEST_MSVM_X64_Q35_NVME_EFI_DIRECT") == "1" {
				cases = append(cases, struct {
					name   string
					table  []byte
					q35    bool
					direct bool
				}{"q35-nvme-direct", table, true, true})
			}
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			var serial bytes.Buffer
			memory := 2048
			if tc.q35 {
				memory = q35ProbeMemory(t)
			}
			result, err := Run(ctx, Config{
				Image: imagePath, Firmware: os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE"),
				QEMU: os.Getenv("POUF_PLUGIN_QEMU"), QEMUData: os.Getenv("POUF_PLUGIN_FIRMWARE"),
				Plugin: os.Getenv("POUF_PLUGIN_VMBUS_LIBRARY"), Serial: &serial, MemoryMiB: memory,
				ExpectSerial: "_DONE", extraNVMeProbe: true, extraNVMePCIACPI: tc.table, q35PCIeProbe: tc.q35, q35SplitProbe: tc.q35 && memory >= 3072, nvmeDirectProbe: tc.direct,
			})
			match := regexp.MustCompile(`POUF_EFI_R[01]_N[01]_L1_DONE`).Find(serial.Bytes())
			if err != nil || !result.SourceUnchanged || len(match) == 0 {
				t.Fatalf("EFI protocol probe: %v %+v\n%s", err, result, serial.String())
			}
			if tc.q35 && string(match) != "POUF_EFI_R1_N1_L1_DONE" {
				t.Fatalf("Q35 firmware did not expose both PCI and NVMe protocols: %s", match)
			}
			t.Logf("firmware protocol result: %s", match)
		})
	}
}

// NetBSD checks both UARTs that the MSVM firmware describes. This test stops
// after the second port attaches; it is not a full guest boot check.
func TestQ35SecondUART(t *testing.T) {
	imagePath := os.Getenv("POUF_TEST_MSVM_X64_Q35_NETBSD_UART_IMAGE")
	if imagePath == "" {
		t.Skip("set POUF_TEST_MSVM_X64_Q35_NETBSD_UART_IMAGE and firmware/QEMU/plugin paths")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	var serial bytes.Buffer
	memory := q35ProbeMemory(t)
	result, err := Run(ctx, Config{
		Image: imagePath, Firmware: os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE"),
		QEMU: os.Getenv("POUF_PLUGIN_QEMU"), QEMUData: os.Getenv("POUF_PLUGIN_FIRMWARE"),
		Plugin: os.Getenv("POUF_PLUGIN_VMBUS_LIBRARY"), Serial: &serial, MemoryMiB: memory,
		ExpectSerial: "com1: ns16550a", extraNVMeProbe: true,
		extraNVMePCIACPI: readPCIProbeTable(t, true), q35PCIeProbe: true, q35SplitProbe: memory >= 3072, nvmeDirectProbe: true,
	})
	if err != nil || !result.SourceUnchanged || !result.SerialMatched || bytes.Contains(serial.Bytes(), []byte("com1: com probe failed")) {
		t.Fatalf("Q35 second UART: %+v: %v\n%s", result, err, serial.Bytes())
	}
}

func TestPublicNVMeBootEFI(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_X64_EFI_PCI_PROBE") != "1" {
		t.Skip("set POUF_TEST_MSVM_X64_EFI_PCI_PROBE and firmware/QEMU/plugin paths")
	}
	program, err := os.ReadFile("testdata/efi_pci_nvme_probe.bin")
	if err != nil {
		t.Fatal(err)
	}
	imagePath := filepath.Join(t.TempDir(), "efi-nvme.raw")
	if err := os.WriteFile(imagePath, efidisk.BootDisk(program), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	var serial bytes.Buffer
	memory, wantMemory := 0, 2048
	if os.Getenv("POUF_TEST_MSVM_X64_Q35_MEMORY_MIB") != "" {
		memory = q35ProbeMemory(t)
		wantMemory = memory
	}
	result, err := Run(ctx, Config{
		Image: imagePath, Firmware: os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE"),
		QEMU: os.Getenv("POUF_PLUGIN_QEMU"), QEMUData: os.Getenv("POUF_PLUGIN_FIRMWARE"),
		Plugin: os.Getenv("POUF_PLUGIN_VMBUS_LIBRARY"), Serial: &serial,
		ExpectSerial: "_DONE", NVMeBoot: true, MemoryMiB: memory,
	})
	if err != nil || !result.SourceUnchanged || !result.NVMeBoot || result.MemoryMiB != wantMemory || result.SyntheticOSDiskDiscardSupported || result.SyntheticOSDiskDiscarded || !bytes.Contains(serial.Bytes(), []byte("POUF_EFI_R1_N1_L1_DONE")) {
		t.Fatalf("public NVMe EFI boot: %+v: %v\n%s", result, err, serial.Bytes())
	}
}

// Allocate and verify an EFI page near the top of the 6 or 8 GiB layout and
// reject a page beyond the RAM limit without allocating gigabytes of host RAM.
func TestQ35UpperRAMFirmware(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_X64_HIGH_RAM_EFI") != "1" {
		t.Skip("set POUF_TEST_MSVM_X64_HIGH_RAM_EFI and firmware/QEMU/plugin paths")
	}
	memory, programPath := 6144, "testdata/efi_high_ram_probe.bin"
	assemblyArgs := []string{"-f", "bin"}
	if os.Getenv("POUF_TEST_MSVM_X64_Q35_MEMORY_MIB") == "8192" {
		memory, programPath = 8192, "testdata/efi_high_ram_probe_8192.bin"
		assemblyArgs = append(assemblyArgs, "-DPOUF_HIGH_RAM_8192")
	} else if value := os.Getenv("POUF_TEST_MSVM_X64_Q35_MEMORY_MIB"); value != "" && value != "6144" {
		t.Fatal("upper-RAM probe requires 6144 or 8192 MiB")
	}
	program, err := os.ReadFile(programPath)
	if err != nil {
		t.Fatal(err)
	}
	if nasm := os.Getenv("POUF_TEST_NASM"); nasm != "" {
		assembled := filepath.Join(t.TempDir(), "high-ram.bin")
		assemblyArgs = append(assemblyArgs, "testdata/efi_high_ram_probe.asm", "-o", assembled)
		output, err := exec.Command(nasm, assemblyArgs...).CombinedOutput()
		if err != nil {
			t.Fatalf("assemble high-RAM probe: %v: %s", err, output)
		}
		actual, err := os.ReadFile(assembled)
		if err != nil || !bytes.Equal(actual, program) {
			t.Fatalf("high-RAM probe does not match source: %v", err)
		}
	}
	imagePath := filepath.Join(t.TempDir(), "efi-high-ram.raw")
	if err := os.WriteFile(imagePath, efidisk.BootDisk(program), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	var serial bytes.Buffer
	result, err := Run(ctx, Config{
		Image: imagePath, Firmware: os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE"),
		QEMU: os.Getenv("POUF_PLUGIN_QEMU"), QEMUData: os.Getenv("POUF_PLUGIN_FIRMWARE"),
		Plugin: os.Getenv("POUF_PLUGIN_VMBUS_LIBRARY"), Serial: &serial,
		ExpectSerial: "_DONE", NVMeBoot: true, MemoryMiB: memory,
	})
	if err != nil || !result.SourceUnchanged || !bytes.Contains(serial.Bytes(), []byte("POUF_HIGH_RAM_OK")) {
		t.Fatalf("Q35 upper RAM: %+v: %v\n%s", result, err, serial.Bytes())
	}
}

func TestNVMeEFIWithoutSyntheticDisk(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_X64_NO_SYNTHETIC") != "1" {
		t.Skip("set POUF_TEST_MSVM_X64_NO_SYNTHETIC and firmware/QEMU/plugin paths")
	}
	program, err := os.ReadFile("testdata/efi_pci_nvme_probe.bin")
	if err != nil {
		t.Fatal(err)
	}
	imagePath := filepath.Join(t.TempDir(), "efi-nvme.raw")
	if err := os.WriteFile(imagePath, efidisk.BootDisk(program), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	var serial bytes.Buffer
	memory := q35ProbeMemory(t)
	result, err := Run(ctx, Config{
		Image: imagePath, Firmware: os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE"),
		QEMU: os.Getenv("POUF_PLUGIN_QEMU"), QEMUData: os.Getenv("POUF_PLUGIN_FIRMWARE"),
		Plugin: os.Getenv("POUF_PLUGIN_VMBUS_LIBRARY"), Serial: &serial, MemoryMiB: memory,
		ExpectSerial: "_DONE", extraNVMeProbe: true, extraNVMePCIACPI: readPCIProbeTable(t, true),
		q35PCIeProbe: true, q35SplitProbe: memory >= 3072, nvmeDirectProbe: true, nvmeNoSyntheticProbe: true,
	})
	if err != nil || !result.SourceUnchanged || !bytes.Contains(serial.Bytes(), []byte("POUF_EFI_R1_N1_L1_DONE")) {
		t.Fatalf("NVMe EFI boot without synthetic disk: %+v: %v\n%s", result, err, serial.Bytes())
	}
}

// This opt-in check verifies the Azure agent independently of cloud-init's
// separate completion marker and captures only the redacted metadata trace.
func TestAzureAgentIMDS(t *testing.T) {
	image := os.Getenv("POUF_TEST_MSVM_X64_AGENT_IMAGE")
	if image == "" {
		t.Skip("set POUF_TEST_MSVM_X64_AGENT_IMAGE and the x64 guest artifact paths")
	}
	var serial, trace bytes.Buffer
	var sawAgentVersion atomic.Bool
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Minute)
	defer cancel()
	cfg := Config{
		Image: image, Firmware: os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE"),
		QEMU: os.Getenv("POUF_PLUGIN_QEMU"), QEMUData: os.Getenv("POUF_PLUGIN_FIRMWARE"),
		Plugin: os.Getenv("POUF_PLUGIN_VMBUS_LIBRARY"), Serial: &serial, MemoryMiB: 2048,
		ExpectSerial: "End of log to /dev/console.", ProvisioningMedia: true,
		VerifyGuestNetwork: true, metadataTrace: &trace,
		metadataVersionObserver: func(version, header string) {
			t.Logf("Azure IMDS version: %s, Metadata header: %s", version, header)
			if version == "2018-02-01" && header == "True" {
				sawAgentVersion.Store(true)
			}
		},
	}
	result, err := Run(ctx, cfg)
	if err != nil || !result.SourceUnchanged || !result.SerialMatched || !result.GuestNetworkVerified ||
		result.Network.DHCPACKs == 0 || result.Network.WireServerRequests == 0 || !result.KVPNegotiated ||
		!sawAgentVersion.Load() || !bytes.Contains(trace.Bytes(), []byte(`"path":"/metadata/instance/compute","status":200`)) ||
		bytes.Contains(serial.Bytes(), []byte("Failed to get IMDS info")) {
		t.Fatalf("Azure agent: %+v: %v\nmetadata trace: %s\n%s", result, err, trace.Bytes(), serial.Bytes())
	}
	t.Logf("Azure agent fetched IMDS compute metadata; %d heartbeat replies", result.HeartbeatRepliesObserved)
}

func TestAzureAuthenticatedProvisioning(t *testing.T) {
	image := os.Getenv("POUF_TEST_MSVM_X64_PROVISION_IMAGE")
	if image == "" {
		t.Skip("set POUF_TEST_MSVM_X64_PROVISION_IMAGE and the x64 guest artifact paths")
	}
	timeout := 12 * time.Minute
	if value := os.Getenv("POUF_TEST_MSVM_X64_PROVISION_TIMEOUT"); value != "" {
		parsed, err := time.ParseDuration(value)
		if err != nil || parsed <= 0 || parsed > 45*time.Minute {
			t.Fatal("provisioning timeout must be a positive duration no longer than 45 minutes")
		}
		timeout = parsed
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var serial bytes.Buffer
	var serialOutput io.Writer = &serial
	if path := os.Getenv("POUF_TEST_MSVM_SERIAL_LOG"); path != "" {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		serialOutput = io.MultiWriter(&serial, f)
	}
	cfg := Config{
		Image: image, Firmware: os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE"),
		QEMU: os.Getenv("POUF_PLUGIN_QEMU"), QEMUData: os.Getenv("POUF_PLUGIN_FIRMWARE"),
		Plugin: os.Getenv("POUF_PLUGIN_VMBUS_LIBRARY"), Serial: serialOutput, MemoryMiB: 2048,
		ProvisioningMedia: true, VerifyProvisioning: true,
		UserData:       []byte("#cloud-config\nruncmd:\n  - [touch, /var/lib/pouf-provisioning-check]\n"),
		AssertCommands: []string{"test -f /var/lib/pouf-provisioning-check && test -d /sys/bus/vmbus/devices"},
	}
	if os.Getenv("POUF_TEST_MSVM_X64_REPROVISION") == "1" {
		cfg.VerifyReprovisioning = true
		cfg.ReprovisionUserData = []byte("#cloud-config\nruncmd:\n  - [touch, /var/lib/pouf-reprovisioning-check]\n")
		cfg.ReprovisionCommands = []string{"test -f /var/lib/pouf-reprovisioning-check"}
	}
	if os.Getenv("POUF_TEST_MSVM_X64_PROVISION_REBOOT") == "1" {
		cfg.AllowGuestReboot = true
		cfg.UserData = []byte("#cloud-config\nruncmd:\n  - [sh, -c, \"if [ ! -e /var/lib/pouf-provisioning-check ]; then touch /var/lib/pouf-provisioning-check; sync; /sbin/reboot; fi\"]\n")
		cfg.AssertCommands = append(cfg.AssertCommands, `sudo -n python3 - <<'PY'
import urllib.request, uuid
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
request = urllib.request.Request('http://169.254.169.254/metadata/instance/compute/vmId?api-version=2021-08-01&format=text', headers={'Metadata': 'true'})
with opener.open(request, timeout=10) as response:
    metadata_id = uuid.UUID(response.read().decode().strip())
with open('/sys/class/dmi/id/product_uuid') as product:
    assert metadata_id == uuid.UUID(product.read().strip())
PY`)
	}
	if os.Getenv("POUF_TEST_MSVM_X64_PROVISION_REBOOT_RESOURCE") == "1" {
		if !cfg.AllowGuestReboot {
			t.Fatal("resource reboot test requires POUF_TEST_MSVM_X64_PROVISION_REBOOT=1")
		}
		cfg.ResourceDiskMiB = 256
		cfg.UserData = []byte(`#cloud-config
runcmd:
  - |
    if [ ! -e /var/lib/pouf-provisioning-check ]; then
      for i in $(seq 1 120); do mountpoint -q /mnt && break; sleep 1; done
      mountpoint -q /mnt || exit 1
      printf 'pouf resource survives reboot\n' > /mnt/pouf-reboot-check
      touch /var/lib/pouf-provisioning-check
      sync
      /sbin/reboot
    fi
`)
		resourceAssertion := `set -eu
mountpoint -q /mnt
test "$(cat /mnt/pouf-reboot-check)" = 'pouf resource survives reboot'
test "$(findmnt -n -o SOURCE /mnt)" != "$(findmnt -n -o SOURCE /)"`
		if cfg.VerifyReprovisioning {
			cfg.ReprovisionUserData = []byte(`#cloud-config
runcmd:
  - |
    for i in $(seq 1 120); do mountpoint -q /mnt && break; sleep 1; done
    mountpoint -q /mnt || exit 1
    test ! -e /mnt/pouf-reboot-check || exit 1
    touch /var/lib/pouf-reprovisioning-check
`)
			resourceAssertion = `set -eu
mountpoint -q /mnt
test "$(findmnt -n -o SOURCE /mnt)" != "$(findmnt -n -o SOURCE /)"
if test -f /var/lib/pouf-reprovisioning-check; then
  test ! -e /mnt/pouf-reboot-check
else
  test "$(cat /mnt/pouf-reboot-check)" = 'pouf resource survives reboot'
fi`
		}
		cfg.AssertCommands = append(cfg.AssertCommands, resourceAssertion)
	}
	if os.Getenv("POUF_TEST_MSVM_X64_PROVISION_REBOOT_SHUTDOWN") == "1" {
		if !cfg.AllowGuestReboot {
			t.Fatal("shutdown after reboot test requires POUF_TEST_MSVM_X64_PROVISION_REBOOT=1")
		}
		cfg.VerifyShutdown = true
	}
	if os.Getenv("POUF_TEST_MSVM_X64_PROVISION_REBOOT_WORKER") == "1" {
		if !cfg.AllowGuestReboot {
			t.Fatal("worker reboot test requires POUF_TEST_MSVM_X64_PROVISION_REBOOT=1")
		}
		cfg.IndependentWorker = true
	}
	if os.Getenv("POUF_TEST_MSVM_X64_NVME_PROBE") == "1" {
		cfg.NVMeBoot = os.Getenv("POUF_TEST_MSVM_X64_PUBLIC_NVME_BOOT") == "1"
		if !cfg.NVMeBoot {
			cfg.extraNVMeProbe = true
			cfg.q35PCIeProbe = os.Getenv("POUF_TEST_MSVM_X64_Q35_PCIE_PROBE") == "1"
			cfg.nvmeRootProbe = os.Getenv("POUF_TEST_MSVM_X64_NVME_ROOT") == "1"
			cfg.nvmeDirectProbe = os.Getenv("POUF_TEST_MSVM_X64_NVME_DIRECT") == "1"
			cfg.nvmeNoSyntheticProbe = os.Getenv("POUF_TEST_MSVM_X64_NO_SYNTHETIC") == "1"
			cfg.extraNVMePCIACPI = readPCIProbeTable(t, cfg.q35PCIeProbe)
		}
		cfg.VerifyKVP = os.Getenv("POUF_TEST_MSVM_X64_NVME_KVP") == "1"
		cfg.AssertCommands = append(cfg.AssertCommands, `set -e
printf 'PCI devices:\n'; ls /sys/bus/pci/devices/
printf 'ACPI PCI root devices:\n'; ls -d /sys/bus/acpi/devices/PNP0A* 2>/dev/null || true
printf 'NVMe controllers:\n'; ls /sys/class/nvme/
test -d /sys/bus/vmbus/devices
test "$(cat /sys/class/nvme/nvme0/model | xargs)" = 'MSFT NVMe Accelerator v1.0'
test "$(cat /sys/class/block/nvme0n1/nsid)" = 1`)
		if cfg.nvmeRootProbe || cfg.nvmeDirectProbe || cfg.NVMeBoot {
			cfg.AssertCommands = append(cfg.AssertCommands, `root=$(findmnt -n -o SOURCE /); test "$(lsblk -no PKNAME "$root")" = nvme0n1`)
		}
		if cfg.q35PCIeProbe || cfg.NVMeBoot {
			cfg.MemoryMiB = q35ProbeMemory(t)
			cfg.q35SplitProbe = cfg.q35PCIeProbe && cfg.MemoryMiB >= 3072
		}
	}
	nvmeResource := os.Getenv("POUF_TEST_MSVM_X64_NVME_RESOURCE") == "1"
	if !nvmeResource && (cfg.nvmeNoSyntheticProbe || cfg.NVMeBoot) {
		cfg.AssertCommands = append(cfg.AssertCommands, `for sys in /sys/block/sd*; do [ -e "$sys" ] && exit 1; done; true`)
	}
	if cfg.NVMeBoot {
		// A serial-only Azure boot should not expose an automatically added
		// graphics adapter to the guest.
		cfg.AssertCommands = append(cfg.AssertCommands, `! grep -q '^0x03' /sys/bus/pci/devices/*/class`)
	}
	if os.Getenv("POUF_TEST_MSVM_X64_NVME_ECAM") == "1" {
		if !cfg.NVMeBoot {
			t.Fatal("NVMe ECAM verification requires public NVMe boot")
		}
		cfg.AssertCommands = append(cfg.AssertCommands, `sudo -n python3 - <<'PYECAM'
import os
fd = os.open('/sys/class/nvme/nvme0/device/config', os.O_RDONLY)
try:
    assert os.fstat(fd).st_size >= 4096, os.fstat(fd).st_size
    assert len(os.pread(fd, 4, 0x100)) == 4
finally:
    os.close(fd)
PYECAM`)
	}
	if os.Getenv("POUF_TEST_MSVM_X64_NVME_OS_AZURE_LINK") == "1" {
		if (!cfg.nvmeNoSyntheticProbe && !cfg.NVMeBoot) || nvmeResource {
			t.Fatal("NVMe OS-link check requires the private no-synthetic, no-resource test")
		}
		cfg.AssertCommands = append(cfg.AssertCommands, `test "$(readlink -f /dev/disk/azure/os)" = /dev/nvme0n1`)
	}
	if os.Getenv("POUF_TEST_MSVM_X64_Q35_HIGH_RAM") == "1" {
		if !cfg.q35SplitProbe && !(cfg.NVMeBoot && cfg.MemoryMiB >= 3072) {
			t.Fatal("Q35 high-RAM check requires a split-memory NVMe configuration")
		}
		minimum := 2800000
		threshold := 4
		if cfg.MemoryMiB == 4096 {
			minimum = 3800000
			threshold = 5
		}
		if cfg.MemoryMiB >= 6144 {
			minimum = 5800000
			if cfg.MemoryMiB == 8192 {
				minimum = 7800000
			}
			threshold = 4
		}
		cfg.AssertCommands = append(cfg.AssertCommands, fmt.Sprintf(`sudo -n python3 - <<'PY'
import ctypes, mmap, os, struct
with open('/proc/meminfo') as f:
    total = int(next(line for line in f if line.startswith('MemTotal:')).split()[1])
assert total > %d, total
page = os.sysconf('SC_PAGE_SIZE')
pagemap = os.open('/proc/self/pagemap', os.O_RDONLY)
blocks = []
try:
    for i in range(18):
        block = mmap.mmap(-1, 128 * 1024 * 1024)
        blocks.append(block)
        for pos in range(0, len(block), page):
            block[pos] = (pos // page + i) %% 251
        address = ctypes.addressof(ctypes.c_char.from_buffer(block))
        for pos in range(0, len(block), 256 * page):
            entry = struct.unpack('Q', os.pread(pagemap, 8, ((address + pos) // page) * 8))[0]
            physical = (entry & ((1 << 55) - 1)) * page
            if entry >> 63 and physical >= (%d << 30):
                assert block[pos] == (pos // page + i) %% 251
                raise SystemExit(0)
    raise RuntimeError('no writable guest page found in the upper high-RAM range')
finally:
    os.close(pagemap)
    for block in blocks:
        block.close()
PY`, minimum, threshold))
	}
	if nvmeResource {
		if !cfg.NVMeBoot && (!cfg.extraNVMeProbe || !cfg.nvmeDirectProbe || !cfg.q35PCIeProbe) {
			t.Fatal("NVMe resource probe requires the private direct Q35 NVMe test")
		}
		cfg.ResourceDiskMiB = 256
		if cfg.NVMeBoot || cfg.nvmeNoSyntheticProbe {
			cfg.AssertCommands = append(cfg.AssertCommands, `for sys in /sys/block/sd*; do [ -e "$sys/size" ] || continue; [ "$(cat "$sys/size")" != 8192 ] || exit 1; done`)
		}
		cfg.AssertCommands = append(cfg.AssertCommands, `set -eu
resource=
for sys in /sys/block/sd*; do
  [ -e "$sys/size" ] || continue
  if [ "$(cat "$sys/size")" = 524288 ]; then
    [ -z "$resource" ]; resource="/dev/${sys##*/}"
  fi
done
[ -n "$resource" ]
source=$(findmnt -n -o SOURCE /mnt)
test -n "$source"
test "$(lsblk -n -o PKNAME "$source")" = "${resource##*/}"
sudo -n python3 - /mnt <<'PY'
import os, sys, tempfile
fd, path = tempfile.mkstemp(prefix='pouf-resource-', dir=sys.argv[1])
try:
    data = b'pouf-nvme-resource' * 32
    assert os.write(fd, data) == len(data)
    os.fsync(fd)
    assert os.pread(fd, len(data), 0) == data
finally:
    os.close(fd)
    os.unlink(path)
PY`)
		if os.Getenv("POUF_TEST_MSVM_X64_NVME_RESOURCE_AZURE_LINKS") == "1" {
			cfg.AssertCommands = append(cfg.AssertCommands, `set -eu
test "$(readlink -f /dev/disk/azure/os)" = /dev/nvme0n1
resource=$(readlink -f /dev/disk/azure/resource)
test -b "$resource"
test "$(sudo -n blockdev --getsize64 "$resource")" = 268435456`)
		}
	}
	if os.Getenv("POUF_TEST_MSVM_X64_MODE_SENSE") == "1" {
		controls := "3"
		genericSetup := "sg=''"
		traceEnabled := "False"
		if os.Getenv("POUF_TEST_MSVM_X64_MODE_SENSE_SAVED") == "1" {
			controls = "4"
			genericSetup = `sg=''
sudo -n modprobe sg || true
for entry in /sys/class/block/"$disk"/device/scsi_generic/sg*; do
    if [ -e "$entry" ] && [ -c "/dev/${entry##*/}" ]; then sg="/dev/${entry##*/}"; break; fi
done`
			if os.Getenv("POUF_TEST_MSVM_X64_SCSI_TRACE") == "1" {
				traceEnabled = "True"
				genericSetup += `
sudo -n sh -c 'mountpoint -q /sys/kernel/tracing || mount -t tracefs tracefs /sys/kernel/tracing; echo 0 > /sys/kernel/tracing/tracing_on; echo > /sys/kernel/tracing/trace; echo 1 > /sys/kernel/tracing/events/scsi/scsi_dispatch_cmd_done/enable; echo 1 > /sys/kernel/tracing/tracing_on' || true`
			}
		}
		command := strings.ReplaceAll(`set -eu
root=$(findmnt -n -o SOURCE /)
disk=$(lsblk -no PKNAME "$root")
test -n "$disk"
test "$(tr -d ' ' < "/sys/class/block/$disk/device/vendor")" = Msft
POUF_GENERIC_SETUP
sudo -n python3 - "/dev/$disk" "$sg" <<'PY'
import ctypes, os, sys
class SGIO(ctypes.Structure):
    _fields_ = [('interface_id', ctypes.c_int), ('direction', ctypes.c_int),
        ('cmd_len', ctypes.c_ubyte), ('max_sense', ctypes.c_ubyte), ('iovecs', ctypes.c_ushort),
        ('data_len', ctypes.c_uint), ('data', ctypes.c_void_p), ('cmd', ctypes.c_void_p),
        ('sense', ctypes.c_void_p), ('timeout', ctypes.c_uint), ('flags', ctypes.c_uint),
        ('pack_id', ctypes.c_int), ('user', ctypes.c_void_p), ('status', ctypes.c_ubyte),
        ('masked', ctypes.c_ubyte), ('message', ctypes.c_ubyte), ('sense_len', ctypes.c_ubyte),
        ('host_status', ctypes.c_ushort), ('driver_status', ctypes.c_ushort),
        ('residual', ctypes.c_int), ('duration', ctypes.c_uint), ('info', ctypes.c_uint)]
libc = ctypes.CDLL(None, use_errno=True)
fd = os.open(sys.argv[1], os.O_RDONLY)
try:
    for opcode, size, header in [(0x5a, 10, 8), (0x1a, 6, 4)]:
        pages = []
        for control in range(POUF_CONTROL_COUNT):
            cmd = (ctypes.c_ubyte * size)(); cmd[0] = opcode; cmd[1] = 8
            cmd[2] = (control << 6) | 8
            cmd[4 if size == 6 else 8] = 64
            sense = (ctypes.c_ubyte * 32)(); data = (ctypes.c_ubyte * 64)()
            req = SGIO(interface_id=ord('S'), direction=-3, cmd_len=size, max_sense=32,
                       data_len=64, data=ctypes.addressof(data), cmd=ctypes.addressof(cmd),
                       sense=ctypes.addressof(sense), timeout=10000)
            if libc.ioctl(fd, 0x2285, ctypes.byref(req)) != 0:
                raise OSError(ctypes.get_errno(), 'SG_IO')
            assert req.host_status == 0, (opcode, control, req.host_status)
            if control == 3:
                if len(sys.argv) > 2 and sys.argv[2]:
                    generic_fd = os.open(sys.argv[2], os.O_RDONLY)
                    try:
                        generic_sense = (ctypes.c_ubyte * 32)(); generic_data = (ctypes.c_ubyte * 64)()
                        generic = SGIO(interface_id=ord('S'), direction=-3, cmd_len=size, max_sense=32,
                            data_len=64, data=ctypes.addressof(generic_data), cmd=ctypes.addressof(cmd),
                            sense=ctypes.addressof(generic_sense), timeout=10000)
                        if libc.ioctl(generic_fd, 0x2285, ctypes.byref(generic)) != 0:
                            raise OSError(ctypes.get_errno(), 'generic SG_IO')
                        print('generic SG_IO:', sys.argv[2], generic.status, generic.driver_status,
                              generic.sense_len, generic.residual, bytes(generic_sense).hex(), flush=True)
                    finally:
                        os.close(generic_fd)
                else:
                    print('generic SCSI device unavailable', flush=True)
                if POUF_TRACE_ENABLED:
                    try:
                        with open('/sys/kernel/tracing/trace') as trace:
                            lines = trace.readlines()
                        print('SCSI dispatch trace:\n' + ''.join(lines[-40:]), flush=True)
                    except OSError as exc:
                        print('SCSI dispatch trace unavailable:', exc, flush=True)
                assert req.status == 2 and sense[2] & 15 == 5 and sense[12] == 0x39, (opcode, req.status, req.masked, req.driver_status, req.sense_len, req.residual, req.info, bytes(sense), bytes(data))
            else:
                assert req.status == 0 and req.driver_status == 0, (opcode, control, req.status, bytes(sense))
                page = bytes(data)[header:header+20]
                assert page[:2] == bytes([8,18]), (opcode, control, req.residual, bytes(data), page)
                pages.append(page)
        assert pages[0] == pages[2] and pages[0][2] & 4 and not any(pages[1][2:]), (opcode, pages)
    print('StorVSP MODE SENSE page controls passed')
finally:
    os.close(fd)
PY`, "POUF_CONTROL_COUNT", controls)
		command = strings.ReplaceAll(command, "POUF_TRACE_ENABLED", traceEnabled)
		cfg.AssertCommands = append(cfg.AssertCommands, strings.ReplaceAll(command, "POUF_GENERIC_SETUP", genericSetup))
	}
	if os.Getenv("POUF_TEST_MSVM_X64_ZERO_SCSI") == "1" {
		cfg.AssertCommands = append(cfg.AssertCommands, `set -e
root=$(findmnt -n -o SOURCE /)
disk=$(lsblk -no PKNAME "$root")
test -n "$disk"
sudo -n python3 - "/dev/$disk" <<'PY'
import ctypes, os, sys
class SGIO(ctypes.Structure):
    _fields_ = [('interface_id', ctypes.c_int), ('direction', ctypes.c_int),
        ('cmd_len', ctypes.c_ubyte), ('max_sense', ctypes.c_ubyte), ('iovecs', ctypes.c_ushort),
        ('data_len', ctypes.c_uint), ('data', ctypes.c_void_p), ('cmd', ctypes.c_void_p),
        ('sense', ctypes.c_void_p), ('timeout', ctypes.c_uint), ('flags', ctypes.c_uint),
        ('pack_id', ctypes.c_int), ('user', ctypes.c_void_p), ('status', ctypes.c_ubyte),
        ('masked', ctypes.c_ubyte), ('message', ctypes.c_ubyte), ('sense_len', ctypes.c_ubyte),
        ('host_status', ctypes.c_ushort), ('driver_status', ctypes.c_ushort),
        ('residual', ctypes.c_int), ('duration', ctypes.c_uint), ('info', ctypes.c_uint)]
libc = ctypes.CDLL(None, use_errno=True)
fd = os.open(sys.argv[1], os.O_RDWR)
try:
    for opcode, size in [(0x28,10), (0x2a,10), (0xa8,12), (0xaa,12), (0x88,16), (0x8a,16)]:
        cmd = (ctypes.c_ubyte * size)(); cmd[0] = opcode
        sense = (ctypes.c_ubyte * 32)()
        req = SGIO(interface_id=ord('S'), direction=-1, cmd_len=size, max_sense=32,
                   cmd=ctypes.addressof(cmd), sense=ctypes.addressof(sense), timeout=10000)
        if libc.ioctl(fd, 0x2285, ctypes.byref(req)) != 0:
            raise OSError(ctypes.get_errno(), 'SG_IO')
        assert req.status == 0 and req.host_status == 0 and req.driver_status == 0, (opcode, req.status, req.host_status, req.driver_status, bytes(sense))
finally:
    os.close(fd)
PY`)
	}
	if os.Getenv("POUF_TEST_MSVM_X64_PROVISION_DIAGNOSE") == "1" {
		cfg.guestDiagnostic = func(ctx context.Context, dial func(context.Context) (net.Conn, error), signer ssh.Signer) {
			diagnoseAzureServices(ctx, t, dial, signer)
		}
	}
	rootTrim := os.Getenv("POUF_TEST_MSVM_X64_SYNTHETIC_ROOT_TRIM") == "1"
	if rootTrim {
		if cfg.NVMeBoot || cfg.nvmeDirectProbe || cfg.nvmeRootProbe {
			t.Fatal("synthetic root trim requires the StorVSP OS disk")
		}
		cfg.AssertCommands = append(cfg.AssertCommands, `set -eu
root=$(findmnt -n -o SOURCE /)
disk=$(lsblk -no PKNAME "$root")
test -n "$disk"
test "$(tr -d ' ' < "/sys/class/block/$disk/device/vendor")" = Msft
test "$(findmnt -n -o FSTYPE /)" = ext4
marker=$(mktemp /var/tmp/pouf-root-trim-XXXXXX)
trap 'rm -f "$marker"' EXIT
printf 'pouf synthetic root discard check\n' > "$marker"
sync "$marker"
before=$(sha256sum "$marker")
sudo -n fstrim --offset 1536M --length 64M /
after=$(sha256sum "$marker")
test "$before" = "$after"`)
	}
	if value := os.Getenv("POUF_TEST_MSVM_X64_DISK_SIZE_MIB"); value != "" {
		parsed, parseErr := strconv.Atoi(value)
		if parseErr != nil || parsed < 1 || parsed > 1048576 {
			t.Fatal("invalid POUF_TEST_MSVM_X64_DISK_SIZE_MIB")
		}
		cfg.DiskSizeMiB = parsed
		cfg.AssertCommands = append(cfg.AssertCommands, fmt.Sprintf(`set -eu
root=$(findmnt -n -o SOURCE /)
disk=$(lsblk -no PKNAME "$root")
test -n "$disk"
test "$(cat /sys/class/block/$disk/size)" = %d`, int64(cfg.DiskSizeMiB)*2048))
	}
	result, err := Run(ctx, cfg)
	reboots := result.GuestReboots
	if cfg.VerifyReprovisioning && result.Reprovisioning != nil && result.Reprovisioning.Initial != nil {
		reboots = result.Reprovisioning.Initial.GuestReboots
	}
	if cfg.AllowGuestReboot && reboots == 0 {
		t.Fatalf("guest did not reboot during provisioning: %+v: %v\nprovisioning: %+v", result, err, result.Provisioning)
	}
	if cfg.DiskSizeMiB != 0 && result.GuestDiskSizeBytes != int64(cfg.DiskSizeMiB)<<20 {
		t.Fatalf("incorrect guest disk capacity: %d", result.GuestDiskSizeBytes)
	}
	if err != nil || !result.SourceUnchanged || result.Provisioning == nil || !result.Provisioning.Verified ||
		result.Provisioning.Evidence == nil || result.Provisioning.HostKeyFingerprint == "" ||
		result.Fabric.LastState != "Ready" || result.Network.DHCPACKs == 0 || result.Network.MetadataRequests == 0 {
		t.Fatalf("authenticated Azure provisioning: %+v: %v\nprovisioning: %+v\n%s", result, err, result.Provisioning, serial.Bytes())
	}
	if os.Getenv("POUF_TEST_MSVM_X64_PROVISION_REBOOT_RESOURCE") == "1" && !result.ResourceDiskOpened {
		t.Fatalf("rebooted guest did not open the resource disk: %+v", result)
	}
	if cfg.VerifyShutdown && (!result.GuestPoweredOff || !result.ShutdownAcknowledged) {
		t.Fatalf("shutdown after provisioning was not verified: %+v", result)
	}
	if cfg.IndependentWorker && (!result.workerPumpSeen || !result.sharedRAMAtomicsSeen || !result.sharedRAMIOSeen || result.ExternalInterruptWrites == 0) {
		t.Fatalf("independent worker did not complete the final boot: %+v", result)
	}
	if cfg.VerifyReprovisioning && (result.Reprovisioning == nil || result.Reprovisioning.Initial == nil || result.Reprovisioning.Reprovisioned == nil || result.Reprovisioning.Initial.VMID == result.Reprovisioning.Reprovisioned.VMID) {
		t.Fatalf("fresh Azure instance evidence missing: %+v", result.Reprovisioning)
	}
	if cfg.VerifyReprovisioning {
		t.Logf("Azure reprovisioning verified two VM IDs, two SMBIOS identities and two kernel boot IDs; initial shutdown=%s", result.Reprovisioning.Initial.PowerOffSource)
	}
	if cfg.VerifyKVP && (!result.KVPNegotiated || !result.KVPSetDeleteAcknowledged) {
		t.Fatalf("NVMe probe lacked KVP service exchange: %+v", result)
	}
	if nvmeResource && (!result.ResourceDiskOpened || !result.ResourceDiskWritten) {
		t.Fatalf("NVMe resource-disk activity was not observed: %+v", result)
	}
	if rootTrim && (!result.SyntheticOSDiskDiscardSupported || !result.SyntheticOSDiskDiscarded) {
		t.Fatalf("synthetic OS-disk discard was not observed: %+v", result)
	}
	if os.Getenv("POUF_TEST_MSVM_X64_Q35_HIGH_DMA") == "1" {
		if (!cfg.q35SplitProbe && !(cfg.NVMeBoot && cfg.MemoryMiB >= 3072)) || !result.highRAMRead || !result.highRAMWrite {
			t.Fatalf("Q35 high-memory VMBus read/write not observed: read=%v write=%v", result.highRAMRead, result.highRAMWrite)
		}
	}
	t.Logf("authenticated Azure guest with datasource %s and %d checks", result.Provisioning.Evidence.Datasource, len(result.Provisioning.Checks))
}

func diagnoseAzureServices(ctx context.Context, t *testing.T, dial func(context.Context) (net.Conn, error), signer ssh.Signer) {
	for ctx.Err() == nil {
		attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
		conn, err := dial(attempt)
		if err == nil {
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			var clientConn ssh.Conn
			var channels <-chan ssh.NewChannel
			var requests <-chan *ssh.Request
			clientConn, channels, requests, err = ssh.NewClientConn(conn, "private-guest:22", &ssh.ClientConfig{User: "pouf", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: ssh.InsecureIgnoreHostKey()})
			if err == nil {
				_ = conn.SetDeadline(time.Time{})
				cancel()
				client := ssh.NewClient(clientConn, channels, requests)
				defer client.Close()
				stop := context.AfterFunc(ctx, func() { _ = client.Close() })
				defer stop()
				select {
				case <-ctx.Done():
					return
				case <-time.After(30 * time.Second):
				}
				for ctx.Err() == nil {
					session, sessionErr := client.NewSession()
					if sessionErr != nil {
						t.Logf("diagnostic SSH session: %v", sessionErr)
						return
					}
					output, commandErr := session.CombinedOutput("systemctl list-jobs --no-pager; systemctl status --no-pager cloud-config.service cloud-final.service snapd.seeded.service; timeout 15s snap changes; sudo -n journalctl -u snapd -u snapd.seeded --no-pager -n 35; ps -eo pid,ppid,stat,etime,comm,args | grep -E '[s]nap|[s]sh-keygen'")
					_ = session.Close()
					t.Logf("guest service diagnostics (error %v):\n%s", commandErr, output)
					select {
					case <-ctx.Done():
						return
					case <-time.After(90 * time.Second):
					}
				}
				return
			}
			_ = conn.Close()
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

func (w stopOnPowerFailure) Write(p []byte) (int, error) {
	n, err := w.output.Write(p)
	if bytes.Contains(w.output.Bytes(), []byte("acpi0: WARNING: powerdown failed!")) || bytes.Contains(w.output.Bytes(), []byte("Kernel panic - not syncing: Attempted to kill init!")) {
		w.cancel()
	}
	return n, err
}

func TestRunnerRejectsPluginFailureAfterSerial(t *testing.T) {
	firmware := os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE")
	if firmware == "" {
		t.Skip("set POUF_TEST_MSVM_X64_FIRMWARE for the runner failure test")
	}
	dir := t.TempDir()
	disk := filepath.Join(dir, "disk.raw")
	if err := os.WriteFile(disk, make([]byte, 4096), 0600); err != nil {
		t.Fatal(err)
	}
	qemu := filepath.Join(dir, "fake-qemu")
	script := "#!/bin/sh\nprintf 'pouf VMBus probe failed: injected failure\\n' >&2\nprintf 'login:\\n'\nexec sleep 2\n"
	if err := os.WriteFile(qemu, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var serial bytes.Buffer
	result, err := Run(ctx, Config{Image: disk, Firmware: firmware, QEMU: qemu, QEMUData: dir,
		Plugin: filepath.Join(dir, "plugin.so"), ExpectSerial: "login:", Serial: &serial})
	if err == nil || !strings.Contains(err.Error(), "VMBus plugin reported a failure") || !strings.Contains(err.Error(), "injected failure") || !result.SourceUnchanged {
		t.Fatalf("failed plugin was accepted or evidence lost: result=%+v error=%v serial=%q", result, err, serial.String())
	}
}

func TestRunnerStopsOnPluginFailureWithoutSerial(t *testing.T) {
	firmware := os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE")
	if firmware == "" {
		t.Skip("set POUF_TEST_MSVM_X64_FIRMWARE for the runner failure test")
	}
	dir := t.TempDir()
	disk := filepath.Join(dir, "disk.raw")
	if err := os.WriteFile(disk, make([]byte, 4096), 0600); err != nil {
		t.Fatal(err)
	}
	qemu := filepath.Join(dir, "fake-qemu")
	script := "#!/bin/sh\nprintf 'pouf VMBus probe fai' >&2\nsleep 0.1\nprintf 'led: injected failure\\n' >&2\nexec sleep 20\n"
	if err := os.WriteFile(qemu, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := Run(ctx, Config{Image: disk, Firmware: firmware, QEMU: qemu, QEMUData: dir,
		Plugin: filepath.Join(dir, "plugin.so"), ExpectSerial: "login:", Serial: io.Discard})
	if err == nil || errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "VMBus plugin reported a failure") || !strings.Contains(err.Error(), "injected failure") || !result.SourceUnchanged {
		t.Fatalf("plugin failure did not stop the runner: result=%+v error=%v", result, err)
	}
}

func TestRunnerResourceDiskIsPrivateAndRemoved(t *testing.T) {
	firmware := os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE")
	if firmware == "" {
		t.Skip("set POUF_TEST_MSVM_X64_FIRMWARE for the runner resource-disk test")
	}
	dir := t.TempDir()
	disk := filepath.Join(dir, "disk.raw")
	if err := os.WriteFile(disk, make([]byte, 4096), 0600); err != nil {
		t.Fatal(err)
	}
	capture := filepath.Join(dir, "resource-path")
	t.Setenv("POUF_TEST_RESOURCE_PATH_FILE", capture)
	qemu := filepath.Join(dir, "fake-qemu")
	script := `#!/bin/sh
test -f "$POUF_BOOT_HYPERV_RESOURCE" || exit 1
test "$(stat -c %s "$POUF_BOOT_HYPERV_RESOURCE")" = 1048576 || exit 2
printf '%s' "$POUF_BOOT_HYPERV_RESOURCE" > "$POUF_TEST_RESOURCE_PATH_FILE"
printf 'pouf StorVSP resource opened\npouf StorVSP resource written\n' >&2
printf 'login:\n'
exec sleep 2
`
	if err := os.WriteFile(qemu, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var serial bytes.Buffer
	result, err := Run(ctx, Config{Image: disk, Firmware: firmware, QEMU: qemu, QEMUData: dir,
		Plugin: filepath.Join(dir, "plugin.so"), ExpectSerial: "login:", Serial: &serial, ResourceDiskMiB: 1})
	if err != nil || !result.SourceUnchanged || !result.ResourceDiskOpened || !result.ResourceDiskWritten {
		t.Fatalf("resource disk result: %+v: %v", result, err)
	}
	path, err := os.ReadFile(capture)
	if err != nil {
		t.Fatal(err)
	}
	if string(path) == disk {
		t.Fatal("resource disk reused the source image")
	}
	if _, err := os.Stat(string(path)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("resource disk was not removed: %v", err)
	}
}

func TestRunnerNVMeResourceDoesNotExposeSyntheticBootDisk(t *testing.T) {
	firmware := os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE")
	if firmware == "" {
		t.Skip("set POUF_TEST_MSVM_X64_FIRMWARE for the NVMe resource-disk test")
	}
	dir := t.TempDir()
	disk := filepath.Join(dir, "disk.raw")
	if err := os.WriteFile(disk, make([]byte, 4096), 0600); err != nil {
		t.Fatal(err)
	}
	capture := filepath.Join(dir, "resource-path")
	t.Setenv("POUF_TEST_RESOURCE_PATH_FILE", capture)
	t.Setenv("POUF_BOOT_HYPERV_DISK", "/inherited/unrelated-disk")
	t.Setenv("POUF_BOOT_HYPERV_DISK_DISCARD", "1")
	qemu := filepath.Join(dir, "fake-qemu")
	script := `#!/bin/sh
test -z "${POUF_BOOT_HYPERV_DISK+x}" || exit 1
test -z "${POUF_BOOT_HYPERV_DISK_DISCARD+x}" || exit 2
test -f "$POUF_BOOT_HYPERV_RESOURCE" || exit 3
printf '%s' "$POUF_BOOT_HYPERV_RESOURCE" > "$POUF_TEST_RESOURCE_PATH_FILE"
printf 'pouf StorVSP resource opened\npouf StorVSP resource written\n' >&2
printf 'login:\n'
exec sleep 2
`
	if err := os.WriteFile(qemu, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var serial bytes.Buffer
	result, err := Run(ctx, Config{Image: disk, Firmware: firmware, QEMU: qemu, QEMUData: dir,
		Plugin: filepath.Join(dir, "plugin.so"), ExpectSerial: "login:", Serial: &serial, NVMeBoot: true, ResourceDiskMiB: 1})
	if err != nil || !result.SourceUnchanged || !result.NVMeBoot || !result.ResourceDiskOpened || !result.ResourceDiskWritten {
		t.Fatalf("NVMe resource result: %+v: %v", result, err)
	}
	path, err := os.ReadFile(capture)
	if err != nil || string(path) == disk {
		t.Fatalf("resource disk path: %q: %v", path, err)
	}
	if _, err := os.Stat(string(path)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("resource disk was not removed: %v", err)
	}
}

func TestRunnerNVMeOnlyDoesNotExposeSyntheticBootDisk(t *testing.T) {
	firmware := os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE")
	if firmware == "" {
		t.Skip("set POUF_TEST_MSVM_X64_FIRMWARE for the NVMe-only runner test")
	}
	dir := t.TempDir()
	disk := filepath.Join(dir, "disk.raw")
	if err := os.WriteFile(disk, make([]byte, 4096), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("POUF_BOOT_HYPERV_DISK", "/inherited/unrelated-disk")
	t.Setenv("POUF_BOOT_HYPERV_DISK_DISCARD", "1")
	qemu := filepath.Join(dir, "fake-qemu")
	script := `#!/bin/sh
test -z "${POUF_BOOT_HYPERV_DISK+x}" || exit 1
test -z "${POUF_BOOT_HYPERV_DISK_DISCARD+x}" || exit 2
case "$*" in *disk=on*) exit 3;; esac
printf 'login:\n'
exec sleep 2
`
	if err := os.WriteFile(qemu, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var serial bytes.Buffer
	result, err := Run(ctx, Config{Image: disk, Firmware: firmware, QEMU: qemu, QEMUData: dir,
		Plugin: filepath.Join(dir, "plugin.so"), ExpectSerial: "login:", Serial: &serial, NVMeBoot: true})
	if err != nil || !result.SourceUnchanged || !result.NVMeBoot || !result.SerialMatched {
		t.Fatalf("NVMe-only result: %+v: %v", result, err)
	}
}

func TestRunnerCancelsProvisioningAndPreservesSource(t *testing.T) {
	firmware := os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE")
	if firmware == "" {
		t.Skip("set POUF_TEST_MSVM_X64_FIRMWARE for the provisioning cancellation test")
	}
	dir := t.TempDir()
	disk := filepath.Join(dir, "disk.raw")
	if err := os.WriteFile(disk, make([]byte, 4096), 0600); err != nil {
		t.Fatal(err)
	}
	qemu := filepath.Join(dir, "fake-qemu")
	if err := os.WriteFile(qemu, []byte("#!/bin/sh\nprintf 'firmware diagnostic before timeout\\n' >&2\nexec sleep 10\n"), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var serial bytes.Buffer
	diagnosticDone := make(chan struct{})
	result, err := Run(ctx, Config{Image: disk, Firmware: firmware, QEMU: qemu, QEMUData: dir,
		Plugin: filepath.Join(dir, "plugin.so"), Serial: &serial, ProvisioningMedia: true, VerifyProvisioning: true,
		guestDiagnostic: func(ctx context.Context, _ func(context.Context) (net.Conn, error), _ ssh.Signer) {
			<-ctx.Done()
			close(diagnosticDone)
		}})
	if !errors.Is(err, context.DeadlineExceeded) || !result.SourceUnchanged || result.Provisioning == nil || result.Provisioning.Verified || result.Provisioning.Error == "" {
		t.Fatalf("cancelled provisioning result: %+v: %v", result, err)
	}
	if !strings.Contains(err.Error(), "firmware diagnostic before timeout") {
		t.Fatalf("timeout lost QEMU diagnostic output: %v", err)
	}
	select {
	case <-diagnosticDone:
	default:
		t.Fatal("guest diagnostic was not joined on cancellation")
	}
}

func TestRunnerNetworkFailureAndNormalStop(t *testing.T) {
	firmware := os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE")
	if firmware == "" {
		t.Skip("set POUF_TEST_MSVM_X64_FIRMWARE for the runner network test")
	}
	for _, tc := range []struct {
		name, body string
		wantError  bool
	}{
		{"malformed-frame", `print('network failure diagnostic', file=sys.stderr, flush=True)
s.sendall(b'\x00\x00\x00\x01')
time.sleep(10)
print('login:', flush=True)`, true},
		{"early-eof", `s.close()
time.sleep(10)
print('login:', flush=True)`, true},
		{"early-reset", `
import select, struct
frame = bytes.fromhex('ffffffffffff525400123456080600010800060400015254001234560a00020f0000000000000a000202')
s.sendall(struct.pack('!I', len(frame)) + frame)
if not select.select([s], [], [], 5)[0]: raise RuntimeError('no ARP reply')
s.close()  # unread response causes a Unix-stream reset
time.sleep(10)
print('login:', flush=True)`, true},
		{"normal-stop", `print('login:', flush=True)
time.sleep(10)`, false},
		{"reset-after-stop", `
import select, struct
frame = bytes.fromhex('ffffffffffff525400123456080600010800060400015254001234560a00020f0000000000000a000202')
s.sendall(struct.pack('!I', len(frame)) + frame)
if not select.select([s], [], [], 5)[0]: raise RuntimeError('no ARP reply')
print('login:', flush=True)
time.sleep(10)`, false},
		{"network-survives-stop-until-process-exits", `
import os
ready_r, ready_w = os.pipe()
child = os.fork()
if child == 0:
    os.close(ready_r)
    s.settimeout(1.0)
    os.write(ready_w, b'R')
    try:
        if not s.recv(1):
            print('pouf VMBus probe failed: network closed before process exit', file=sys.stderr, flush=True)
    except socket.timeout:
        pass
    os._exit(0)
os.close(ready_w)
os.read(ready_r, 1)
print('login:', flush=True)
time.sleep(10)`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			disk := filepath.Join(dir, "disk.raw")
			if err := os.WriteFile(disk, make([]byte, 4096), 0600); err != nil {
				t.Fatal(err)
			}
			qemu := filepath.Join(dir, "fake-qemu")
			script := "#!/usr/bin/env python3\nimport socket, sys, time\ns = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\ns.connect('network.sock')\n" + tc.body + "\n"
			if err := os.WriteFile(qemu, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			var serial bytes.Buffer
			result, err := Run(ctx, Config{Image: disk, Firmware: firmware, QEMU: qemu, QEMUData: dir,
				Plugin: filepath.Join(dir, "plugin.so"), ExpectSerial: "login:", Serial: &serial})
			if !result.SourceUnchanged {
				t.Fatalf("source not verified: %+v error=%v", result, err)
			}
			if tc.wantError {
				if err == nil || !strings.Contains(err.Error(), "guest network") || result.SerialMatched {
					t.Fatalf("network failure not propagated: %+v error=%v serial=%q", result, err, serial.String())
				}
				if tc.name == "malformed-frame" && (!strings.Contains(err.Error(), "invalid Ethernet frame length") || !strings.Contains(err.Error(), "network failure diagnostic")) {
					t.Fatalf("malformed frame evidence was lost: %v", err)
				}
				if tc.name == "early-reset" && !errors.Is(err, syscall.ECONNRESET) {
					t.Fatalf("expected a reported connection reset: %v", err)
				}
			} else if err != nil || !result.SerialMatched {
				t.Fatalf("normal stop misreported as network failure: %+v error=%v serial=%q", result, err, serial.String())
			}
		})
	}
}

// A serial marker can be written after the network error has already caused
// cancellation: a child holds the serial pipe while its parent is stopped.
// The marker must not retroactively turn the earlier EOF into success.
func TestRunnerPreservesNetworkEOFAfterLateSerial(t *testing.T) {
	firmware := os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE")
	if firmware == "" {
		t.Skip("set POUF_TEST_MSVM_X64_FIRMWARE for the runner network test")
	}
	dir := t.TempDir()
	disk := filepath.Join(dir, "disk.raw")
	if err := os.WriteFile(disk, make([]byte, 4096), 0600); err != nil {
		t.Fatal(err)
	}
	qemu := filepath.Join(dir, "fake-qemu")
	script := `#!/usr/bin/env python3
import os, socket, time
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect('network.sock')
child = os.fork()
if child == 0:
    s.close()
    time.sleep(1)
    print('login:', flush=True)
    os._exit(0)
s.close()
time.sleep(10)
`
	if err := os.WriteFile(qemu, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var serial bytes.Buffer
	result, err := Run(ctx, Config{Image: disk, Firmware: firmware, QEMU: qemu, QEMUData: dir,
		Plugin: filepath.Join(dir, "plugin.so"), ExpectSerial: "login:", Serial: &serial})
	if err == nil || !strings.Contains(err.Error(), "guest network") || !result.SerialMatched || !result.SourceUnchanged {
		t.Fatalf("earlier EOF was lost after serial completion: %+v error=%v serial=%q", result, err, serial.String())
	}
}

// This fake-QEMU check covers private shared RAM setup and teardown; it does
// not establish that the plugin or guest can use the mapping.
func TestRunnerSharedRAMProbeLifecycle(t *testing.T) {
	firmware := os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE")
	if firmware == "" {
		t.Skip("set POUF_TEST_MSVM_X64_FIRMWARE")
	}
	dir := t.TempDir()
	disk := filepath.Join(dir, "disk.raw")
	if err := os.WriteFile(disk, make([]byte, 4096), 0600); err != nil {
		t.Fatal(err)
	}
	capture := filepath.Join(dir, "ram-path")
	t.Setenv("POUF_TEST_SHARED_RAM_CAPTURE", capture)
	qemu := filepath.Join(dir, "fake-qemu")
	script := `#!/usr/bin/env python3
import os, socket, stat, sys, time
path = os.environ['POUF_MSVM_X64_SHARED_RAM_FILE']
s = os.stat(path)
assert stat.S_ISREG(s.st_mode) and stat.S_IMODE(s.st_mode) == 0o600 and s.st_size == 2147483648
assert any('memory-backend=poufshared' in a for a in sys.argv)
assert any('memory-backend-file,id=poufshared,mem-path=' + path in a and ',share=on' in a for a in sys.argv)
assert any('shared-ram-probe=on' in a for a in sys.argv)
assert any('shared-ram-io=on' in a for a in sys.argv)
with open(os.environ['POUF_TEST_SHARED_RAM_CAPTURE'], 'w') as f: f.write(path)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.connect('network.sock')
print('pouf experimental shared RAM atomics enabled', file=sys.stderr, flush=True)
print('pouf experimental shared RAM bulk I/O enabled', file=sys.stderr, flush=True)
print('login:', flush=True)
time.sleep(10)
`
	if err := os.WriteFile(qemu, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var serial bytes.Buffer
	result, err := Run(ctx, Config{Image: disk, Firmware: firmware, QEMU: qemu, QEMUData: dir,
		Plugin: filepath.Join(dir, "plugin.so"), ExpectSerial: "login:", Serial: &serial,
		MemoryMiB: 2048, smpProbe: true, smpSharedRAM: true, smpSharedRAMIO: true})
	if err != nil || !result.SerialMatched || !result.SourceUnchanged || !result.sharedRAMAtomicsSeen || !result.sharedRAMIOSeen {
		t.Fatalf("shared RAM runner: %+v: %v", result, err)
	}
	path, err := os.ReadFile(capture)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(string(path)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("private shared RAM was not removed: %v", err)
	}
}

func TestRunnerRejectsMissingIndependentWorkerEvidence(t *testing.T) {
	firmware := os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE")
	if firmware == "" {
		t.Skip("set POUF_TEST_MSVM_X64_FIRMWARE")
	}
	dir := t.TempDir()
	disk := filepath.Join(dir, "disk.raw")
	if err := os.WriteFile(disk, make([]byte, 4096), 0600); err != nil {
		t.Fatal(err)
	}
	qemu := filepath.Join(dir, "fake-qemu")
	script := `#!/usr/bin/env python3
import os, socket, time
network = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
network.connect('network.sock')
qtest = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
qtest.connect('msi-qtest.sock')
channel = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
channel.connect(os.environ['POUF_MSVM_X64_MSI_SOCKET'])
print('pouf experimental shared RAM atomics enabled', file=__import__('sys').stderr, flush=True)
print('pouf experimental shared RAM bulk I/O enabled', file=__import__('sys').stderr, flush=True)
print('login:', flush=True)
time.sleep(10)
`
	if err := os.WriteFile(qemu, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var serial bytes.Buffer
	result, err := Run(ctx, Config{Image: disk, Firmware: firmware, QEMU: qemu, QEMUData: dir,
		Plugin: filepath.Join(dir, "plugin.so"), ExpectSerial: "login:", Serial: &serial, IndependentWorker: true})
	if err == nil || !strings.Contains(err.Error(), "independent VMBus worker or interrupt delivery was not observed") || !result.SourceUnchanged || result.ExternalInterruptWrites != 0 {
		t.Fatalf("missing worker evidence: %+v: %v", result, err)
	}
}

func TestRunnerRejectsResetWithoutIndependentWorkerEvidence(t *testing.T) {
	firmware := os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE")
	if firmware == "" {
		t.Skip("set POUF_TEST_MSVM_X64_FIRMWARE")
	}
	dir := t.TempDir()
	disk, qemu := filepath.Join(dir, "disk.raw"), filepath.Join(dir, "fake-qemu")
	if err := os.WriteFile(disk, make([]byte, 4096), 0600); err != nil {
		t.Fatal(err)
	}
	script := `#!/usr/bin/env python3
import os, socket, time
n=socket.socket(socket.AF_UNIX); n.connect('network.sock')
t=socket.socket(socket.AF_UNIX); t.connect('msi-qtest.sock')
c=socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET); c.connect(os.environ['POUF_MSVM_X64_MSI_SOCKET'])
q=socket.socket(socket.AF_UNIX); q.connect('qmp.sock')
q.sendall(b'{"QMP":{}}\n'); q.recv(4096); q.sendall(b'{"return":{},"id":1}\n')
q.sendall(b'{"event":"SHUTDOWN","data":{"guest":true,"reason":"guest-reset"}}\n')
time.sleep(.5)
`
	if err := os.WriteFile(qemu, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	result, err := Run(ctx, Config{Image: disk, Firmware: firmware, QEMU: qemu, QEMUData: dir,
		Plugin: filepath.Join(dir, "plugin.so"), ExpectSerial: "login:", Serial: io.Discard,
		IndependentWorker: true, AllowGuestReboot: true})
	if err == nil || !strings.Contains(err.Error(), "independent VMBus worker or interrupt delivery was not observed") || !result.SourceUnchanged || result.GuestReboots != 0 {
		t.Fatalf("reset without worker evidence: %+v: %v", result, err)
	}
}

func TestRunnerDoesNotFinishOnSerialWithoutGuestNetwork(t *testing.T) {
	firmware := os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE")
	if firmware == "" {
		t.Skip("set POUF_TEST_MSVM_X64_FIRMWARE")
	}
	dir := t.TempDir()
	disk := filepath.Join(dir, "disk.raw")
	if err := os.WriteFile(disk, make([]byte, 4096), 0600); err != nil {
		t.Fatal(err)
	}
	qemu := filepath.Join(dir, "fake-qemu")
	script := "#!/usr/bin/env python3\nimport socket, time\ns=socket.socket(socket.AF_UNIX); s.connect('network.sock')\nprint('login:', flush=True)\ntime.sleep(20)\n"
	if err := os.WriteFile(qemu, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var serial bytes.Buffer
	result, err := Run(ctx, Config{Image: disk, Firmware: firmware, QEMU: qemu, QEMUData: dir,
		Plugin: filepath.Join(dir, "plugin.so"), ExpectSerial: "login:", Serial: &serial, VerifyGuestNetwork: true})
	if !errors.Is(err, context.DeadlineExceeded) || !result.SerialMatched || !result.GuestNetworkCheck || result.GuestNetworkVerified || !result.SourceUnchanged {
		t.Fatalf("serial alone completed network check: %+v error=%v", result, err)
	}
}

func TestRunnerRebootContinuation(t *testing.T) {
	firmware := os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE")
	if firmware == "" {
		t.Skip("set POUF_TEST_MSVM_X64_FIRMWARE")
	}
	for _, tc := range []struct {
		name        string
		alwaysReset bool
		diskSizeMiB int
		resource    bool
		shutdown    bool
	}{{"grown", false, 1, false, false}, {"original-size", false, 0, false, false}, {"reboot-limit", true, 1, false, false}, {"resource-disk", false, 1, true, false}, {"verified-shutdown", false, 1, true, true}} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			disk, qemu := filepath.Join(dir, "disk.raw"), filepath.Join(dir, "fake-qemu")
			resourcePath := filepath.Join(dir, "resource-path")
			t.Setenv("POUF_TEST_REBOOT_RESOURCE_PATH", resourcePath)
			if err := os.WriteFile(disk, make([]byte, 4096), 0600); err != nil {
				t.Fatal(err)
			}
			script := fmt.Sprintf(`#!/usr/bin/env python3
import os,socket,sys,time
n=socket.socket(socket.AF_UNIX); n.connect('network.sock')
q=socket.socket(socket.AF_UNIX); q.connect('qmp.sock')
q.sendall(b'{"QMP":{}}\n'); q.recv(4096); q.sendall(b'{"return":{},"id":1}\n')
with open(os.environ['POUF_BOOT_HYPERV_DISK'], 'r+b') as disk:
    first = disk.read(5) != b'pouf'
    disk.seek(0); disk.write(b'pouf'); disk.flush(); os.fsync(disk.fileno())
resource = os.environ.get('POUF_BOOT_HYPERV_RESOURCE')
if resource:
    with open(os.environ['POUF_TEST_REBOOT_RESOURCE_PATH'], 'w') as path:
        path.write(resource)
    with open(resource, 'r+b') as disk:
        if not first and disk.read(8) != b'resource':
            raise RuntimeError('resource disk contents lost across reboot')
        disk.seek(0); disk.write(b'resource'); disk.flush(); os.fsync(disk.fileno())
if first or %s:
    q.sendall(b'{"event":"SHUTDOWN","data":{"guest":true,"reason":"guest-reset"}}\n')
    if %s:
        assert '-no-shutdown' not in sys.argv
else:
    print('login:', flush=True)
    if %s:
        end = time.monotonic() + 10
        while not os.path.exists('shutdown.request') and time.monotonic() < end: time.sleep(.01)
        assert os.path.exists('shutdown.request')
        print('pouf shutdown request acknowledged', file=sys.stderr, flush=True)
        q.sendall(b'{"event":"SHUTDOWN","data":{"guest":true,"reason":"guest-shutdown"}}\n')
    time.sleep(5)
`, map[bool]string{true: "True", false: "False"}[tc.alwaysReset], map[bool]string{true: "True", false: "False"}[tc.shutdown], map[bool]string{true: "True", false: "False"}[tc.shutdown])
			if err := os.WriteFile(qemu, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			resourceMiB := 0
			if tc.resource {
				resourceMiB = 1
			}
			result, err := Run(ctx, Config{Image: disk, Firmware: firmware, QEMU: qemu, QEMUData: dir,
				Plugin: filepath.Join(dir, "plugin.so"), DiskSizeMiB: tc.diskSizeMiB, AllowGuestReboot: true,
				ResourceDiskMiB: resourceMiB, VerifyShutdown: tc.shutdown, ExpectSerial: "login:", Serial: io.Discard})
			if !result.SourceUnchanged || result.GuestReboots != map[bool]int{true: 3, false: 1}[tc.alwaysReset] ||
				(tc.alwaysReset && (err == nil || !strings.Contains(err.Error(), "reboot limit"))) || (!tc.alwaysReset && (err != nil || !result.SerialMatched)) {
				t.Fatalf("reboot continuation: %+v: %v", result, err)
			}
			if tc.resource {
				path, readErr := os.ReadFile(resourcePath)
				if readErr != nil {
					t.Fatal(readErr)
				}
				if _, statErr := os.Stat(string(path)); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatalf("resource disk was not removed: %v", statErr)
				}
			}
			if tc.shutdown && (!result.GuestPoweredOff || !result.ShutdownAcknowledged || result.PowerOffSource != "qmp-guest-shutdown") {
				t.Fatalf("shutdown after reboot was not verified: %+v", result)
			}
		})
	}
}

func TestRunnerExpandedDiskResetMonitor(t *testing.T) {
	firmware := os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE")
	if firmware == "" {
		t.Skip("set POUF_TEST_MSVM_X64_FIRMWARE")
	}
	for _, tc := range []struct {
		name, body     string
		reset, success bool
	}{
		{"normal", "q.sendall(b'{\"return\":{},\"id\":1}\\n'); print('login:',flush=True); time.sleep(5)", false, true},
		{"reset", "q.sendall(b'{\"return\":{},\"id\":1}\\n{\"event\":\"SHUTDOWN\",\"data\":{\"guest\":true,\"reason\":\"guest-reset\"}}\\n'); time.sleep(5)", true, false},
		{"bad-handshake", "q.sendall(b'{\"error\":{\"class\":\"GenericError\"},\"id\":1}\\n'); time.sleep(5)", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			disk, qemu := filepath.Join(dir, "disk.raw"), filepath.Join(dir, "fake-qemu")
			if err := os.WriteFile(disk, make([]byte, 4096), 0600); err != nil {
				t.Fatal(err)
			}
			script := "#!/usr/bin/env python3\nimport socket,time\nn=socket.socket(socket.AF_UNIX); n.connect('network.sock')\nq=socket.socket(socket.AF_UNIX); q.connect('qmp.sock')\nq.sendall(b'{\"QMP\":{}}\\n'); q.recv(4096)\n" + tc.body + "\n"
			if err := os.WriteFile(qemu, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			result, err := Run(ctx, Config{Image: disk, Firmware: firmware, QEMU: qemu, QEMUData: dir,
				Plugin: filepath.Join(dir, "plugin.so"), DiskSizeMiB: 1, ExpectSerial: "login:", Serial: io.Discard})
			if (err == nil) != tc.success || errors.Is(err, errGuestReset) != tc.reset || result.GuestRebootRequested != tc.reset || !result.SourceUnchanged {
				t.Fatalf("reset monitor: %+v: %v", result, err)
			}
		})
	}
}

func TestRunnerShutdownEvidenceAndNetworkEOF(t *testing.T) {
	firmware := os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE")
	if firmware == "" {
		t.Skip("set POUF_TEST_MSVM_X64_FIRMWARE")
	}
	for _, tc := range []struct {
		name, event string
		ack, want   bool
	}{
		{"poweroff", "guest-shutdown", true, true},
		{"emulated-pm-poweroff", "pm-s5", true, true},
		{"emulated-pm-without-ack", "pm-s5", false, false},
		{"reset", "guest-reset", true, false},
		{"without-ack", "guest-shutdown", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			disk := filepath.Join(dir, "disk.raw")
			if err := os.WriteFile(disk, make([]byte, 4096), 0600); err != nil {
				t.Fatal(err)
			}
			qemu := filepath.Join(dir, "fake-qemu")
			script := fmt.Sprintf(`#!/usr/bin/env python3
import json, os, socket, sys, time
n=socket.socket(socket.AF_UNIX); n.connect('network.sock')
q=socket.socket(socket.AF_UNIX); q.connect('qmp.sock')
q.sendall(b'{"QMP":{}}\n'); q.recv(4096); q.sendall(b'{"return":{},"id":1}\n')
with open(os.environ['POUF_BOOT_HYPERV_DISK'], 'r+b') as disk:
    disk.write(b'guest-data'); disk.flush(); os.fsync(disk.fileno())
print('login:', flush=True)
end=time.monotonic()+10
while not os.path.exists('shutdown.request') and time.monotonic()<end: time.sleep(.01)
if not os.path.exists('shutdown.request'): sys.exit(1)
if %t: print('pouf shutdown request acknowledged', file=sys.stderr, flush=True)
n.close(); time.sleep(.1)
reason=%q
if reason == 'pm-s5': print('pouf Hyper-V PM S5 requested', file=sys.stderr, flush=True)
else: q.sendall((json.dumps({'event':'SHUTDOWN','data':{'guest':True,'reason':reason}})+'\n').encode())
time.sleep(10)
`, tc.ack, tc.event)
			// Python uses capitalized Boolean literals.
			script = strings.ReplaceAll(script, "if true:", "if True:")
			script = strings.ReplaceAll(script, "if false:", "if False:")
			if err := os.WriteFile(qemu, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			var serial bytes.Buffer
			capture := filepath.Join(dir, "captured.raw")
			result, err := Run(ctx, Config{Image: disk, Firmware: firmware, QEMU: qemu, QEMUData: dir, Plugin: filepath.Join(dir, "plugin.so"), ExpectSerial: "login:", Serial: &serial, VerifyShutdown: true, captureShutdownPath: capture})
			if (err == nil) != tc.want || !result.SourceUnchanged || !result.SerialMatched {
				t.Fatalf("shutdown: %+v: %v", result, err)
			}
			if tc.want && (!result.GuestPoweredOff || !result.ShutdownAcknowledged) {
				t.Fatalf("missing shutdown evidence: %+v", result)
			}
			if tc.want {
				data, readErr := os.ReadFile(capture)
				if readErr != nil || !result.shutdownSnapshotReady || !bytes.HasPrefix(data, []byte("guest-data")) {
					t.Fatalf("verified shutdown capture: %v, ready=%t", readErr, result.shutdownSnapshotReady)
				}
			} else if _, statErr := os.Stat(capture); !errors.Is(statErr, os.ErrNotExist) || result.shutdownSnapshotReady {
				t.Fatalf("unverified shutdown captured a disk: %v, ready=%t", statErr, result.shutdownSnapshotReady)
			}
			if tc.want && tc.event == "pm-s5" && result.PowerOffSource != "hyperv-pm-s5" {
				t.Fatalf("missing PM power-off source: %+v", result)
			}
		})
	}
}

func TestRunnerRebootRejectsStalledQEMU(t *testing.T) {
	firmware := os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE")
	if firmware == "" {
		t.Skip("set POUF_TEST_MSVM_X64_FIRMWARE")
	}
	dir := t.TempDir()
	disk, qemu := filepath.Join(dir, "disk.raw"), filepath.Join(dir, "fake-qemu")
	if err := os.WriteFile(disk, make([]byte, 4096), 0600); err != nil {
		t.Fatal(err)
	}
	script := `#!/usr/bin/env python3
import socket,time
n=socket.socket(socket.AF_UNIX); n.connect('network.sock')
q=socket.socket(socket.AF_UNIX); q.connect('qmp.sock')
q.sendall(b'{"QMP":{}}\n'); q.recv(4096); q.sendall(b'{"return":{},"id":1}\n')
q.sendall(b'{"event":"SHUTDOWN","data":{"guest":true,"reason":"guest-reset"}}\n')
time.sleep(30)
`
	if err := os.WriteFile(qemu, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	result, err := Run(ctx, Config{Image: disk, Firmware: firmware, QEMU: qemu, QEMUData: dir,
		Plugin: filepath.Join(dir, "plugin.so"), AllowGuestReboot: true, VerifyShutdown: true,
		ExpectSerial: "login:", Serial: io.Discard})
	if err == nil || !strings.Contains(err.Error(), "guest reset could not be safely continued") || !result.GuestRebootRequested || result.GuestReboots != 0 || !result.SourceUnchanged {
		t.Fatalf("stalled QEMU after reset: %+v: %v", result, err)
	}
}

// arpTrace is bounded and never blocks the network callbacks. It records
// frames crossing the host network boundary, not delivery to the guest.
type arpTrace struct {
	events  chan network.ARPEvent
	dropped atomic.Uint64
}

func (a *arpTrace) observe(event network.ARPEvent) {
	select {
	case a.events <- event:
	default:
		a.dropped.Add(1)
	}
}

type icmpTrace struct {
	events  chan network.ICMPEchoEvent
	dropped atomic.Uint64
}

func (a *icmpTrace) observe(event network.ICMPEchoEvent) {
	select {
	case a.events <- event:
	default:
		a.dropped.Add(1)
	}
}

// The caller supplies a guest image already configured to use a serial console.
func TestGuestBoot(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_X64_RUNNER") != "1" {
		t.Skip("set POUF_TEST_MSVM_X64_RUNNER=1 and the x64 guest artifact paths")
	}
	var serial bytes.Buffer
	var serialOutput io.Writer = &serial
	if path := os.Getenv("POUF_TEST_MSVM_SERIAL_LOG"); path != "" {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		serialOutput = io.MultiWriter(&serial, f)
	}
	timeout := 4 * time.Minute
	if value := os.Getenv("POUF_TEST_MSVM_X64_GUEST_TIMEOUT"); value != "" {
		parsed, err := time.ParseDuration(value)
		if err != nil || parsed <= 0 || parsed > 45*time.Minute {
			t.Fatal("guest timeout must be a positive duration no longer than 45 minutes")
		}
		timeout = parsed
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cfg := Config{
		Image: os.Getenv("POUF_TEST_MSVM_X64_BOOT_DISK"), Firmware: os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE"),
		QEMU: os.Getenv("POUF_PLUGIN_QEMU"), QEMUData: os.Getenv("POUF_PLUGIN_FIRMWARE"),
		Plugin: os.Getenv("POUF_PLUGIN_VMBUS_LIBRARY"), ExpectSerial: "login:", Serial: serialOutput,
	}
	if bundle := os.Getenv("POUF_TEST_MSVM_X64_BUNDLE"); bundle != "" {
		cfg.Bundle, cfg.Firmware, cfg.QEMU, cfg.QEMUData, cfg.Plugin = bundle, "", "", "", ""
	}
	cfg.IndependentWorker = os.Getenv("POUF_TEST_MSVM_X64_INDEPENDENT_WORKER") == "1"
	var arpEvents *arpTrace
	if os.Getenv("POUF_TEST_MSVM_X64_TRACE_ARP") == "1" {
		arpEvents = &arpTrace{events: make(chan network.ARPEvent, 256)}
		cfg.arpObserver = arpEvents.observe
	}
	var icmpEvents *icmpTrace
	if os.Getenv("POUF_TEST_MSVM_X64_TRACE_ICMP") == "1" {
		icmpEvents = &icmpTrace{events: make(chan network.ICMPEchoEvent, 256)}
		cfg.icmpObserver = icmpEvents.observe
	}
	if memory := os.Getenv("POUF_TEST_MSVM_X64_MEMORY_MIB"); memory != "" {
		parsed, err := strconv.Atoi(memory)
		if err != nil {
			t.Fatal(err)
		}
		cfg.MemoryMiB = parsed
	}
	interactive := os.Getenv("POUF_TEST_MSVM_X64_INTERACTIVE") == "1"
	netbsdNVMe := os.Getenv("POUF_TEST_MSVM_X64_NETBSD_NVME_DIRECT") == "1"
	if netbsdNVMe {
		if !interactive || (cfg.MemoryMiB != 1024 && cfg.MemoryMiB != 2048 && cfg.MemoryMiB != 3072 && cfg.MemoryMiB != 4096 && cfg.MemoryMiB != 6144 && cfg.MemoryMiB != 8192) {
			t.Fatal("NetBSD direct NVMe probe requires interactive mode and a supported memory size")
		}
		if os.Getenv("POUF_TEST_MSVM_X64_PUBLIC_NVME_BOOT") == "1" {
			cfg.NVMeBoot = true
		} else {
			cfg.extraNVMeProbe, cfg.q35PCIeProbe, cfg.nvmeDirectProbe = true, true, true
			cfg.extraNVMePCIACPI = readPCIProbeTable(t, true)
			cfg.nvmeNoSyntheticProbe = os.Getenv("POUF_TEST_MSVM_X64_NO_SYNTHETIC") == "1"
			cfg.q35SplitProbe = cfg.MemoryMiB >= 3072
		}
	}
	cfg.smpProbe = os.Getenv("POUF_TEST_MSVM_X64_SMP_PROBE") == "1"
	cfg.smpSharedRAM = os.Getenv("POUF_TEST_MSVM_X64_SMP_SHARED_RAM") == "1"
	cfg.smpSharedRAMIO = os.Getenv("POUF_TEST_MSVM_X64_SHARED_RAM_IO") == "1"
	cfg.smpExternalMSI = os.Getenv("POUF_TEST_MSVM_X64_EXTERNAL_MSI") == "1"
	cfg.smpFixedMSIX = os.Getenv("POUF_TEST_MSVM_X64_FIXED_MSIX") == "1"
	cfg.smpQ35MSIProbe = os.Getenv("POUF_TEST_MSVM_X64_Q35_MSI") == "1"
	cfg.smpWorkerPump = os.Getenv("POUF_TEST_MSVM_X64_WORKER_PUMP") == "1"
	cfg.smpWorkerMemory = os.Getenv("POUF_TEST_MSVM_X64_WORKER_MEMORY") == "1"
	cfg.smpDirectMSI = os.Getenv("POUF_TEST_MSVM_X64_DIRECT_MSI") == "1"
	if cfg.smpProbe && !interactive {
		t.Fatal("SMP probe requires the interactive NetBSD check")
	}
	netbsdResource := os.Getenv("POUF_TEST_MSVM_X64_NETBSD_RESOURCE") == "1"
	if netbsdResource {
		if !interactive {
			t.Fatal("NetBSD resource-disk check requires interactive mode")
		}
		cfg.ResourceDiskMiB = 256
	}
	cfg.VerifyGuestNetwork = os.Getenv("POUF_TEST_MSVM_X64_VERIFY_GUEST_NETWORK") == "1"
	if os.Getenv("POUF_TEST_MSVM_X64_TRACE_IMDS_VERSION") == "1" {
		cfg.metadataVersionObserver = func(version, header string) { t.Logf("Azure IMDS version: %s, Metadata header: %s", version, header) }
	}
	verifyTimeSync := os.Getenv("POUF_TEST_MSVM_X64_TIME_SYNC") == "1"
	cfg.TimeSync = verifyTimeSync
	verifyShutdown := os.Getenv("POUF_TEST_MSVM_X64_SHUTDOWN_SERVICE") == "1"
	cfg.ShutdownService = verifyShutdown
	cfg.VerifyShutdown = os.Getenv("POUF_TEST_MSVM_X64_VERIFY_SHUTDOWN") == "1"
	if os.Getenv("POUF_TEST_MSVM_X64_STOP_ON_POWER_FAILURE") == "1" {
		cfg.Serial = stopOnPowerFailure{&serial, cancel}
	}
	optical := os.Getenv("POUF_TEST_MSVM_X64_OVF") == "1"
	networkRestart := os.Getenv("POUF_TEST_MSVM_X64_NETBSD_NETWORK_RESTART") == "1"
	scsiProbe := os.Getenv("POUF_TEST_MSVM_X64_NETBSD_SCSI_PROBE") == "1"
	scsiSteps := 0
	if scsiProbe && (!interactive || netbsdNVMe || networkRestart || cfg.VerifyShutdown || os.Getenv("POUF_TEST_MSVM_X64_SUSTAINED") == "1") {
		t.Fatal("NetBSD SCSI probe requires interactive synthetic-disk boot without restart, sustained workload or shutdown")
	}
	restartCount := 1
	if value := os.Getenv("POUF_TEST_MSVM_X64_NETBSD_RESTART_COUNT"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > 20 || !networkRestart {
			t.Fatal("NetBSD restart count must be between 1 and 20 and requires the network restart check")
		}
		restartCount = parsed
	}
	sustained := os.Getenv("POUF_TEST_MSVM_X64_SUSTAINED") == "1"
	heartbeatRecovery := os.Getenv("POUF_TEST_MSVM_X64_HEARTBEAT_RECOVERY") == "1"
	if heartbeatRecovery && !sustained {
		t.Fatal("heartbeat recovery probe requires the sustained workload")
	}
	cfg.heartbeatDelayProbe = heartbeatRecovery
	if sustained && (!interactive || networkRestart || cfg.VerifyShutdown) {
		t.Fatal("NetBSD sustained check requires interactive mode without restart or shutdown")
	}
	if optical && !interactive {
		t.Fatal("OVF verification requires interactive mode")
	}
	if networkRestart && !interactive {
		t.Fatal("NetBSD network restart requires interactive mode")
	}
	if optical {
		cfg.ProvisioningMedia = true
		cfg.UserData = []byte("#cloud-config\npouf-ovf-test\n")
	}
	if interactive {
		cfg.ExpectSerial = "POUF_META_OK"
		prefix := ""
		if cfg.smpProbe {
			prefix = `[ "$(sysctl -n hw.ncpu)" = 2 ] && [ "$(sysctl -n hw.ncpuonline)" = 2 ] && `
		}
		if cfg.q35SplitProbe || (cfg.NVMeBoot && cfg.MemoryMiB >= 3072) {
			minimum := uint64(2800000000)
			if cfg.MemoryMiB == 4096 {
				minimum = 3800000000
			}
			if cfg.MemoryMiB == 6144 {
				minimum = 5800000000
			}
			if cfg.MemoryMiB == 8192 {
				minimum = 7800000000
			}
			prefix += fmt.Sprintf(`[ "$(sysctl -n hw.physmem64)" -gt %d ] && `, minimum)
		}
		if netbsdNVMe {
			prefix += netbsdNVMeRootCheck + " && "
		}
		if networkRestart {
			cfg.ExpectSerial = "POUF_NET_RESTART_OK"
		}
		if optical {
			encoded := base64.StdEncoding.EncodeToString(cfg.UserData)
			prefix += "mkdir -p /mnt/pouf && mount -t cd9660 /dev/cd0a /mnt/pouf && grep -q " + encoded + " /mnt/pouf/ovf-env.xml && "
		}
		cfg.SerialSteps = []SerialStep{
			{Trigger: "login:", Input: "root\r"},
			{Trigger: "# ", Input: `if ` + prefix + `ping -c 1 -s 1400 10.0.2.2 && ftp -q 10 -H 'Metadata: true' -o /tmp/pouf-vmid 'http://169.254.169.254/metadata/instance/compute/vmId?api-version=2021-08-01&format=text' && test -s /tmp/pouf-vmid; then printf 'POUF_VM_ID='; cat /tmp/pouf-vmid; printf '\nPOUF_META_%s\n' OK; else printf 'POUF_META_%s\n' FAIL; fi` + "\r"},
		}
		if networkRestart {
			cfg.Serial = stopOnRestartFailure{output: cfg.Serial, serial: &serial, cancel: cancel}
			command := `j=1; ok=1; while [ "$j" -le ` + strconv.Itoa(restartCount) + ` ]; do printf 'POUF_RESTART_%s_BEGIN\n' "$j"; if ifconfig hvn0 down && { printf 'POUF_RESTART_%s_DOWN\n' "$j"; ifconfig hvn0 up; }; then printf 'POUF_RESTART_%s_UP\n' "$j"; i=0; while [ "$i" -lt 20 ]; do if ifconfig hvn0 | grep 'inet 10.0.2.15/' | grep -qv TENTATIVE; then break; fi; sleep 1; i=$((i+1)); done; printf 'POUF_RESTART_%s_PING\n' "$j"; if ping -c 1 -s 1400 10.0.2.2 && value=$(ftp -q 10 -H 'Metadata: true' -o - 'http://169.254.169.254/metadata/instance/compute/vmId?api-version=2021-08-01&format=text') && [ "$value" = "$(cat /tmp/pouf-vmid)" ]; then printf 'POUF_RESTART_%s_OK\n' "$j"; else ok=0; break; fi; else ok=0; break; fi; j=$((j+1)); done; if [ "$ok" = 1 ]; then printf 'POUF_NET_RESTART_%s\n' OK; else printf 'POUF_RESTART_DIAGNOSTICS_BEGIN\n'; ifconfig hvn0; netstat -rn -f inet; arp -an; printf 'POUF_RESTART_DIAGNOSTICS_END\n'; printf 'POUF_NET_RESTART_%s\n' FAIL; fi`
			cfg.SerialSteps = append(cfg.SerialSteps, SerialStep{Trigger: "POUF_META_OK", Input: command + "\r"})
		}
		if sustained {
			cfg.ExpectSerial = "POUF_SUSTAIN_OK"
			cfg.SerialSteps = append(cfg.SerialSteps, SerialStep{Trigger: "POUF_META_OK", Input: `i=0; ok=1; while [ "$i" -lt 6 ]; do v=$(ftp -q 10 -H 'Metadata: true' -o - 'http://169.254.169.254/metadata/instance/compute/vmId?api-version=2021-08-01&format=text') || { ok=0; break; }; [ "$v" = "$(cat /tmp/pouf-vmid)" ] || { ok=0; break; }; i=$((i+1)); if [ "$i" -lt 6 ]; then sleep 13; fi; done; if [ "$ok" = 1 ]; then printf 'POUF_SUSTAIN_%s\n' OK; else printf 'POUF_SUSTAIN_%s\n' FAIL; fi` + "\r"})
		}
		if scsiProbe {
			source, err := os.ReadFile("testdata/netbsd_scsi_probe.c")
			if err != nil {
				t.Fatal(err)
			}
			encoded := base64.StdEncoding.EncodeToString(source)
			cfg.ExpectSerial = "POUF_SCSI_PROBE_DONE"
			trigger := "POUF_META_OK"
			for len(encoded) > 0 {
				n := min(600, len(encoded))
				command := ""
				if scsiSteps == 0 {
					command = ": > /tmp/pouf-scsi.b64; "
				}
				command += fmt.Sprintf(`printf %%s %s >> /tmp/pouf-scsi.b64; printf 'POUF_SCSI_PART_%%s\n' %d`, encoded[:n], scsiSteps)
				cfg.SerialSteps = append(cfg.SerialSteps, SerialStep{Trigger: trigger, Input: command + "\r"})
				trigger = fmt.Sprintf("POUF_SCSI_PART_%d", scsiSteps)
				scsiSteps++
				encoded = encoded[n:]
			}
			command := `if base64 -d /tmp/pouf-scsi.b64 > /tmp/pouf-scsi.c && cc -o /tmp/pouf-scsi /tmp/pouf-scsi.c && /tmp/pouf-scsi; then printf 'POUF_SCSI_%s\n' PASS; else printf 'POUF_SCSI_%s\n' FAIL; fi; printf 'POUF_SCSI_PROBE_%s\n' DONE`
			cfg.SerialSteps = append(cfg.SerialSteps, SerialStep{Trigger: trigger, Input: command + "\r"})
			scsiSteps++
		}
	}
	if os.Getenv("POUF_TEST_MSVM_X64_NETBSD_IMDS_2025") == "1" {
		if !interactive {
			t.Fatal("NetBSD IMDS 2025 check requires interactive mode")
		}
		for i := range cfg.SerialSteps {
			cfg.SerialSteps[i].Input = strings.ReplaceAll(cfg.SerialSteps[i].Input, "api-version=2021-08-01", "api-version=2025-04-07")
		}
	}
	verifyIMDSDiscovery := os.Getenv("POUF_TEST_MSVM_X64_NETBSD_IMDS_DISCOVERY") == "1"
	if verifyIMDSDiscovery {
		if !interactive || os.Getenv("POUF_TEST_MSVM_X64_NETBSD_IMDS_2025") != "1" {
			t.Fatal("NetBSD IMDS discovery requires interactive mode and the 2025 metadata check")
		}
		prefix := `if ftp -q 10 -H 'Metadata: true' -o /tmp/pouf-api-versions 'http://169.254.169.254/metadata/versions' && grep -q '"apiVersions"' /tmp/pouf-api-versions && grep -q '"2025-04-07"' /tmp/pouf-api-versions && `
		cfg.SerialSteps[1].Input = strings.Replace(cfg.SerialSteps[1].Input, "if ", prefix, 1)
	}
	fontStatus := os.Getenv("POUF_TEST_MSVM_X64_NETBSD_FONTCONFIG_STATUS") == "1"
	fontInterrupt := os.Getenv("POUF_TEST_MSVM_X64_NETBSD_FONTCONFIG_INTERRUPT") == "1"
	if fontStatus && fontInterrupt {
		t.Fatal("fontconfig status and interruption probes are mutually exclusive")
	}
	if (fontStatus || fontInterrupt) && !interactive {
		t.Fatal("fontconfig probe requires interactive mode")
	}
	if fontStatus || fontInterrupt {
		input := "\x14" // Report the foreground process's status.
		if fontInterrupt {
			input = "\x03" // Test-only: interrupt the font-cache initialization.
		}
		cfg.SerialSteps = append([]SerialStep{{Trigger: "Updating fontconfig cache:", Input: input}}, cfg.SerialSteps...)
	}
	result, err := Run(ctx, cfg)
	if arpEvents != nil {
		// Run closes the network and waits for its callbacks before returning.
		close(arpEvents.events)
		for event := range arpEvents.events {
			t.Logf("network boundary ARP: to_guest=%t opcode=%d sender=%v target=%v", event.Sent, event.Opcode, event.Sender, event.Target)
		}
		t.Logf("network boundary ARP events dropped: %d", arpEvents.dropped.Load())
	}
	if icmpEvents != nil {
		close(icmpEvents.events)
		for event := range icmpEvents.events {
			t.Logf("network boundary ICMP: to_guest=%t type=%d source=%v destination=%v id=%d sequence=%d", event.Sent, event.Type, event.Source, event.Destination, event.Identifier, event.Sequence)
		}
		t.Logf("network boundary ICMP events dropped: %d", icmpEvents.dropped.Load())
	}
	if err != nil || !result.SerialMatched || !result.SourceUnchanged {
		t.Fatalf("guest boot: %+v: %v\n%s", result, err, serial.Bytes())
	}
	if cfg.smpSharedRAM && !result.sharedRAMAtomicsSeen {
		t.Fatal("shared RAM atomic mode was not reported by the plugin")
	}
	if cfg.smpWorkerMemory {
		if result.workerMemoryWrites == 0 {
			t.Fatal("worker did not perform mediated guest-memory writes")
		}
		t.Logf("worker completed %d mediated guest-memory writes", result.workerMemoryWrites)
	}
	if cfg.smpWorkerPump && (!result.workerPumpSeen || result.externalMSIDeliveries == 0) {
		t.Fatalf("worker pump or external interrupts were not observed: %+v", result)
	}
	if cfg.IndependentWorker {
		t.Logf("single-vCPU worker completed %d qtest MSI writes", result.ExternalInterruptWrites)
	}
	if cfg.smpFixedMSIX && (result.externalMSIRoutes == 0 || result.externalMSIRoutes >= result.externalMSIDeliveries) {
		t.Fatalf("fixed MSI-X routes were not reused: %+v", result)
	}
	if cfg.smpFixedMSIX {
		t.Logf("fixed MSI-X: %d routes for %d deliveries", result.externalMSIRoutes, result.externalMSIDeliveries)
	}
	if cfg.smpProbe && (result.CPUs != 2 || !bytes.Contains(serial.Bytes(), []byte("cpu1 at mainbus0"))) {
		t.Fatalf("NetBSD did not discover both probe CPUs: %+v\n%s", result, serial.Bytes())
	}
	if result.idleARPProbeSeen {
		t.Fatal("normal Azure guest received the test-only idle ARP probe")
	}
	resourceDevice := "sd1 at scsibus"
	if cfg.nvmeNoSyntheticProbe || (cfg.NVMeBoot && netbsdResource) {
		resourceDevice = "sd0 at scsibus"
	}
	if netbsdResource && (!result.ResourceDiskOpened || !bytes.Contains(serial.Bytes(), []byte(resourceDevice))) {
		t.Fatalf("NetBSD did not attach the resource disk: %+v\n%s", result, serial.Bytes())
	}
	if netbsdNVMe && (cfg.nvmeNoSyntheticProbe || cfg.NVMeBoot) && !netbsdResource && bytes.Contains(serial.Bytes(), []byte("sd0 at scsibus")) {
		t.Fatalf("unexpected synthetic disk in NVMe-only check: %+v\n%s", result, serial.Bytes())
	}
	if cfg.VerifyGuestNetwork && (!result.GuestNetworkCheck || !result.GuestNetworkVerified) {
		t.Fatalf("post-serial guest network probe missing: %+v", result)
	}
	if verifyTimeSync && (!result.TimeSyncReply || !bytes.Contains(serial.Bytes(), []byte("hvtimesync0 at vmbus0"))) {
		t.Fatalf("NetBSD time synchronization did not attach and reply: %+v\n%s", result, serial.Bytes())
	}
	if verifyShutdown && (!result.ShutdownServiceNegotiated || !bytes.Contains(serial.Bytes(), []byte("hvshutdown0 at vmbus0"))) {
		t.Fatalf("NetBSD shutdown service did not attach and negotiate: %+v\n%s", result, serial.Bytes())
	}
	if cfg.VerifyShutdown && (!result.GuestPoweredOff || !result.ShutdownAcknowledged) {
		t.Fatalf("NetBSD shutdown not confirmed: %+v\n%s", result, serial.Bytes())
	}
	if cfg.VerifyShutdown {
		t.Logf("guest acknowledged shutdown and powered off via %s", result.PowerOffSource)
	}
	if cfg.MemoryMiB != 0 && result.MemoryMiB != cfg.MemoryMiB {
		t.Fatalf("unexpected memory result: %+v", result)
	}
	if want := os.Getenv("POUF_TEST_MSVM_X64_STORAGE_MARKER"); want != "" && !bytes.Contains(serial.Bytes(), []byte(want)) {
		t.Fatalf("guest storage marker %q missing", want)
	}
	wantSteps := 2
	if fontStatus || fontInterrupt {
		wantSteps++
	}
	if networkRestart {
		wantSteps++
	}
	if sustained {
		wantSteps++
	}
	if scsiProbe {
		wantSteps += scsiSteps
	}
	if interactive && (result.SerialStepsSent != wantSteps || result.Network.DHCPACKs == 0 || result.Network.MetadataRequests == 0 || !bytes.Contains(serial.Bytes(), []byte("POUF_VM_ID="+result.VMID)) || bytes.Contains(serial.Bytes(), []byte("POUF_META_FAIL"))) {
		t.Fatalf("NetBSD network or metadata verification failed: %+v\n%s", result, serial.Bytes())
	}
	if scsiProbe && !bytes.Contains(serial.Bytes(), []byte("\nPOUF_SCSI_PASS\r\n")) {
		t.Fatalf("NetBSD SCSI passthrough probe failed:\n%s", serial.Bytes())
	}
	if netbsdNVMe {
		if fontInterrupt {
			t.Log("NetBSD root, Azure metadata and network checks passed after interrupting font-cache initialization")
		} else {
			t.Log("NetBSD root mounted from the NVMe namespace; Azure metadata and network checks passed")
		}
	}
	if verifyIMDSDiscovery && result.Network.MetadataRequests < 2 {
		t.Fatalf("NetBSD did not complete version discovery and metadata lookup: %+v", result.Network)
	}
	if networkRestart && (result.Network.MetadataRequests < uint64(1+restartCount) || !bytes.Contains(serial.Bytes(), []byte("POUF_NET_RESTART_OK")) || bytes.Contains(serial.Bytes(), []byte("POUF_NET_RESTART_FAIL"))) {
		t.Fatalf("NetBSD synthetic NIC restart failed: %+v\n%s", result, serial.Bytes())
	}
	if networkRestart {
		for i := 1; i <= restartCount; i++ {
			if !bytes.Contains(serial.Bytes(), []byte(fmt.Sprintf("\nPOUF_RESTART_%d_OK\r\n", i))) {
				t.Fatalf("NetBSD restart %d did not complete: %s", i, serial.Bytes())
			}
		}
		t.Logf("NetBSD recovered network and metadata after %d hvn0 restart(s); metadata requests=%d, VMBus opens=%d closes=%d reopens=%d", restartCount, result.Network.MetadataRequests, result.NetVSPOpens, result.NetVSPCloses, result.NetVSPReopens)
	}
	if sustained {
		if result.Network.MetadataRequests < 7 || result.HeartbeatRepliesObserved < 10 || result.HeartbeatSpanMillis < 60000 || bytes.Contains(serial.Bytes(), []byte("POUF_SUSTAIN_FAIL")) {
			t.Fatalf("NetBSD sustained VMBus check failed: %+v\n%s", result, serial.Bytes())
		}
		t.Logf("NetBSD: %d metadata requests; %d heartbeat replies over %d ms", result.Network.MetadataRequests, result.HeartbeatRepliesObserved, result.HeartbeatSpanMillis)
		if heartbeatRecovery && (!result.heartbeatDelaySeen || !result.heartbeatTimeoutSeen || !result.heartbeatRecoverySeen) {
			t.Fatalf("NetBSD heartbeat timeout/recovery not observed: %+v", result)
		}
	}
	if optical && (!result.ProvisioningMediaConfigured || !bytes.Contains(serial.Bytes(), []byte("Virtual CD/ROM"))) {
		t.Fatalf("synthetic optical media missing: %+v\n%s", result, serial.Bytes())
	}
	if optical && bytes.Contains(serial.Bytes(), []byte("Check Condition on CDB: 0x46")) {
		t.Fatalf("NetBSD optical GET CONFIGURATION failed:\n%s", serial.Bytes())
	}
	if optical && bytes.Contains(serial.Bytes(), []byte("Check Condition on CDB: 0x43")) {
		t.Fatalf("NetBSD optical READ TOC failed:\n%s", serial.Bytes())
	}
}

func TestGuestRebootContinuation(t *testing.T) {
	path, bundle := os.Getenv("POUF_TEST_MSVM_X64_REBOOT_IMAGE"), os.Getenv("POUF_TEST_MSVM_X64_BUNDLE")
	if path == "" || (bundle == "" && os.Getenv("POUF_PLUGIN_VMBUS_LIBRARY") == "") {
		t.Skip("set POUF_TEST_MSVM_X64_REBOOT_IMAGE and the bundle or individual artifact paths")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	var serial bytes.Buffer
	var serialOutput io.Writer = &serial
	if logPath := os.Getenv("POUF_TEST_MSVM_X64_SERIAL_LOG"); logPath != "" {
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		serialOutput = io.MultiWriter(&serial, f)
	}
	command := `if ping -c 1 -w 5 10.0.2.2 && value=$(ftp -q 10 -H 'Metadata: true' -o - 'http://169.254.169.254/metadata/instance/compute/vmId?api-version=2021-08-01&format=text'); then printf 'POUF_REBOOT_VM=%s\n' "$value"; if [ -f /etc/pouf-reboot-check ]; then printf 'POUF_REBOOT_%s\n' OK; else echo ready > /etc/pouf-reboot-check && sync && reboot; fi; else printf 'POUF_REBOOT_%s\n' FAIL; fi`
	resource := os.Getenv("POUF_TEST_MSVM_X64_NETBSD_REBOOT_RESOURCE") == "1"
	shutdown := os.Getenv("POUF_TEST_MSVM_X64_NETBSD_REBOOT_SHUTDOWN") == "1"
	worker := os.Getenv("POUF_TEST_MSVM_X64_NETBSD_REBOOT_WORKER") == "1"
	resourceMiB := 0
	if resource {
		resourceMiB = 256
		command = `if ping -c 1 -w 5 10.0.2.2 && value=$(ftp -q 10 -H 'Metadata: true' -o - 'http://169.254.169.254/metadata/instance/compute/vmId?api-version=2021-08-01&format=text') && test -c /dev/rsd1d && dmesg | grep -q 'boot device: sd0' && dmesg | grep -q 'sd1 at scsibus'; then printf 'POUF_REBOOT_VM=%s\n' "$value"; if [ -f /etc/pouf-reboot-check ]; then value=$(dd if=/dev/rsd1d bs=512 skip=1024 count=1 2>/dev/null | dd bs=1 count=21 2>/dev/null); if [ "$value" = pouf-resource-reboot ]; then printf 'POUF_REBOOT_%s\n' OK; else printf 'POUF_REBOOT_%s\n' FAIL; fi; else printf pouf-resource-reboot | dd of=/dev/rsd1d bs=512 seek=1024 count=1 conv=sync 2>/dev/null && echo ready > /etc/pouf-reboot-check && sync && reboot; fi; else printf 'POUF_REBOOT_%s\n' FAIL; fi`
	}
	mediated := os.Getenv("POUF_TEST_MSVM_X64_WORKER_MEMORY") == "1"
	cfg := Config{Image: path, Bundle: bundle, MemoryMiB: 2048,
		DiskSizeMiB: 4096, ResourceDiskMiB: resourceMiB, AllowGuestReboot: true, VerifyShutdown: shutdown, IndependentWorker: worker, smpWorkerMemory: mediated, Serial: serialOutput, ExpectSerial: "POUF_REBOOT_OK",
		SerialSteps: []SerialStep{{Trigger: "login:", Input: "root\r"}, {Trigger: "# ", Input: command + "\r"}},
	}
	if bundle == "" {
		cfg.Firmware, cfg.QEMU, cfg.QEMUData, cfg.Plugin = os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE"), os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE"), os.Getenv("POUF_PLUGIN_VMBUS_LIBRARY")
	}
	result, err := Run(ctx, cfg)
	if err != nil || !result.SourceUnchanged || !result.SerialMatched || result.GuestReboots < 1 ||
		bytes.Count(serial.Bytes(), []byte("POUF_REBOOT_VM="+result.VMID)) < 2 || bytes.Contains(serial.Bytes(), []byte("POUF_REBOOT_FAIL")) {
		t.Fatalf("guest reboot continuation: %+v: %v\n%s", result, err, serial.Bytes())
	}
	if resource && !result.ResourceDiskOpened {
		t.Fatalf("rebooted NetBSD guest did not open its resource disk: %+v", result)
	}
	if shutdown && (!result.ShutdownServiceNegotiated || !result.ShutdownAcknowledged || !result.GuestPoweredOff) {
		t.Fatalf("NetBSD shutdown after reboot was not verified: %+v\n%s", result, serial.Bytes())
	}
	if mediated && result.workerMemoryWrites == 0 {
		t.Fatal("rebooted worker did not perform mediated guest-memory writes")
	}
	if worker && (!result.workerPumpSeen || !result.sharedRAMAtomicsSeen || !result.sharedRAMIOSeen || result.ExternalInterruptWrites == 0) {
		t.Fatalf("NetBSD independent worker did not complete the final boot: %+v", result)
	}
	t.Logf("NetBSD completed %d reboot(s); resource=%t shutdown=%t worker=%t interrupt-writes=%d power-off=%s", result.GuestReboots, resource, shutdown, worker, result.ExternalInterruptWrites, result.PowerOffSource)
}

func TestGuestResetDuringDiskGrowth(t *testing.T) {
	path, bundle := os.Getenv("POUF_TEST_MSVM_X64_REBOOT_IMAGE"), os.Getenv("POUF_TEST_MSVM_X64_BUNDLE")
	if path == "" || bundle == "" {
		t.Skip("set POUF_TEST_MSVM_X64_REBOOT_IMAGE and POUF_TEST_MSVM_X64_BUNDLE")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	var serial bytes.Buffer
	result, err := Run(ctx, Config{Image: path, Bundle: bundle, MemoryMiB: 2048,
		DiskSizeMiB: 4096, Serial: &serial, ExpectSerial: "POUF_RESET_TEST_NEVER",
		SerialSteps: []SerialStep{{Trigger: "login:", Input: "root\r"}, {Trigger: "# ", Input: "reboot\r"}},
	})
	if !errors.Is(err, errGuestReset) || !result.GuestRebootRequested || !result.SourceUnchanged {
		t.Fatalf("guest reset detection: %+v: %v\n%s", result, err, serial.Bytes())
	}
}

func TestAzureCloudInit(t *testing.T) {
	image := os.Getenv("POUF_TEST_MSVM_X64_CLOUD_IMAGE")
	if image == "" {
		t.Skip("set POUF_TEST_MSVM_X64_CLOUD_IMAGE and the x64 guest artifact paths")
	}
	var serial bytes.Buffer
	timeout := 5 * time.Minute
	if value := os.Getenv("POUF_TEST_MSVM_X64_CLOUD_TIMEOUT"); value != "" {
		parsed, err := time.ParseDuration(value)
		if err != nil || parsed <= 0 || parsed > 30*time.Minute {
			t.Fatal("cloud timeout must be a positive duration no longer than 30 minutes")
		}
		timeout = parsed
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cfg := Config{
		Image: image, Firmware: os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE"),
		QEMU: os.Getenv("POUF_PLUGIN_QEMU"), QEMUData: os.Getenv("POUF_PLUGIN_FIRMWARE"),
		Plugin: os.Getenv("POUF_PLUGIN_VMBUS_LIBRARY"), ExpectSerial: "Datasource DataSourceAzure",
		Serial: &serial, MemoryMiB: 2048, ProvisioningMedia: true,
		UserData: []byte("#cloud-config\nruncmd:\n  - [sh, -c, \"test -c /dev/vmbus/hv_kvp && printf 'POUF_CLOUD_%s\\n' OK > /dev/ttyS0\"]\n"),
	}
	if bundle := os.Getenv("POUF_TEST_MSVM_X64_BUNDLE"); bundle != "" {
		cfg.Bundle, cfg.Firmware, cfg.QEMU, cfg.QEMUData, cfg.Plugin = bundle, "", "", "", ""
	}
	cfg.IndependentWorker = os.Getenv("POUF_TEST_MSVM_X64_INDEPENDENT_WORKER") == "1"
	cfg.smpProbe = os.Getenv("POUF_TEST_MSVM_X64_SMP_PROBE") == "1"
	cfg.smpSharedRAM = os.Getenv("POUF_TEST_MSVM_X64_SMP_SHARED_RAM") == "1"
	cfg.smpSharedRAMIO = os.Getenv("POUF_TEST_MSVM_X64_SHARED_RAM_IO") == "1"
	cfg.smpExternalMSI = os.Getenv("POUF_TEST_MSVM_X64_EXTERNAL_MSI") == "1"
	cfg.smpFixedMSIX = os.Getenv("POUF_TEST_MSVM_X64_FIXED_MSIX") == "1"
	cfg.smpQ35MSIProbe = os.Getenv("POUF_TEST_MSVM_X64_Q35_MSI") == "1"
	cfg.smpWorkerPump = os.Getenv("POUF_TEST_MSVM_X64_WORKER_PUMP") == "1"
	cfg.smpWorkerMemory = os.Getenv("POUF_TEST_MSVM_X64_WORKER_MEMORY") == "1"
	cfg.smpDirectMSI = os.Getenv("POUF_TEST_MSVM_X64_DIRECT_MSI") == "1"
	cfg.VerifyGuestNetwork = os.Getenv("POUF_TEST_MSVM_X64_VERIFY_GUEST_NETWORK") == "1"
	cfg.smpProbeSingleThread = os.Getenv("POUF_TEST_MSVM_X64_SMP_SINGLE_THREAD") == "1"
	if path := os.Getenv("POUF_TEST_MSVM_X64_SERIAL_LOG"); path != "" {
		if os.Getenv("POUF_TEST_MSVM_X64_STOP_ON_POWER_FAILURE") == "1" {
			t.Fatal("serial log cannot be combined with stop-on-power-failure")
		}
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		cfg.Serial = io.MultiWriter(&serial, file)
	}
	verifyTimeSync := os.Getenv("POUF_TEST_MSVM_X64_TIME_SYNC") == "1"
	if os.Getenv("POUF_TEST_MSVM_X64_TRACE_IMDS_VERSION") == "1" {
		cfg.metadataVersionObserver = func(version, header string) { t.Logf("Azure IMDS version: %s, Metadata header: %s", version, header) }
	}
	verifyPTP := os.Getenv("POUF_TEST_MSVM_X64_TIME_SYNC_PTP") == "1"
	withoutPTP := os.Getenv("POUF_TEST_MSVM_X64_TIME_SYNC_PTP_DISABLED") == "1"
	if verifyPTP && !verifyTimeSync {
		t.Fatal("PTP verification requires POUF_TEST_MSVM_X64_TIME_SYNC=1")
	}
	if withoutPTP && (verifyTimeSync || verifyPTP) {
		t.Fatal("disabled-service control cannot enable time synchronization")
	}
	cfg.TimeSync = verifyTimeSync
	ram3 := os.Getenv("POUF_TEST_MSVM_X64_RAM3072") == "1"
	verifyShutdown := os.Getenv("POUF_TEST_MSVM_X64_SHUTDOWN_SERVICE") == "1"
	cfg.ShutdownService = verifyShutdown
	cfg.VerifyShutdown = os.Getenv("POUF_TEST_MSVM_X64_VERIFY_SHUTDOWN") == "1"
	if os.Getenv("POUF_TEST_MSVM_X64_STOP_ON_POWER_FAILURE") == "1" {
		cfg.Serial = stopOnPowerFailure{&serial, cancel}
	}
	ram4 := os.Getenv("POUF_TEST_MSVM_X64_RAM4096") == "1"
	networkRestart := os.Getenv("POUF_TEST_MSVM_X64_LINUX_NETWORK_RESTART") == "1"
	networkReopen := os.Getenv("POUF_TEST_MSVM_X64_LINUX_CHANNEL_REOPEN") == "1"
	concurrentReopenIO := os.Getenv("POUF_TEST_MSVM_X64_REOPEN_CONCURRENT_IO") == "1"
	if concurrentReopenIO && (!networkReopen || !cfg.smpProbe || !cfg.smpSharedRAMIO || !cfg.smpWorkerPump || !cfg.smpDirectMSI || !cfg.VerifyGuestNetwork) {
		t.Fatal("concurrent reopen I/O requires channel reopen, two-vCPU shared-RAM I/O, direct-MSI worker and guest-network check")
	}
	reopenCount := 1
	if value := os.Getenv("POUF_TEST_MSVM_X64_LINUX_REOPEN_COUNT"); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 || parsed > 10 || !networkReopen {
			t.Fatal("Linux reopen count must be between 1 and 10 and requires the channel reopen check")
		}
		reopenCount = parsed
	}
	sustained := os.Getenv("POUF_TEST_MSVM_X64_SUSTAINED") == "1"
	resource := os.Getenv("POUF_TEST_MSVM_X64_RESOURCE_DISK") == "1"
	resourceTrim := os.Getenv("POUF_TEST_MSVM_X64_RESOURCE_TRIM") == "1"
	resourceManual := os.Getenv("POUF_TEST_MSVM_X64_RESOURCE_MANUAL_UNMAP") == "1"
	if resourceTrim && !resource {
		t.Fatal("resource trim check requires the resource disk check")
	}
	if resourceManual && (!resource || !resourceTrim) {
		t.Fatal("manual UNMAP check requires the resource disk and trim checks")
	}
	if resource {
		if sustained || networkRestart || networkReopen || verifyPTP || withoutPTP || ram3 || ram4 || cfg.VerifyShutdown {
			t.Fatal("resource disk check cannot be combined with other terminal workloads")
		}
		cfg.ResourceDiskMiB = 256
		const standardSetup = `
    for _ in range(60):
        if os.path.exists('/dev/disk/azure/resource-part1') and os.path.ismount('/mnt'):
            break
        time.sleep(1)
    resource = os.path.realpath('/dev/disk/azure/resource')
    part = os.path.realpath('/dev/disk/azure/resource-part1')
    root = os.path.realpath('/dev/disk/azure/os')
    root_mount = subprocess.check_output(['findmnt', '-n', '-o', 'SOURCE', '/'], text=True).strip()
    root_disk = subprocess.check_output(['lsblk', '-n', '-o', 'PKNAME', root_mount], text=True).strip()
    assert root_disk and os.path.exists(root) and root == os.path.realpath('/dev/' + root_disk)
    assert resource != root and os.path.exists(resource)
    assert int(subprocess.check_output(['blockdev', '--getsize64', resource])) == 256 * 1024 * 1024
    assert os.path.realpath(subprocess.check_output(['findmnt', '-n', '-o', 'SOURCE', '/mnt'], text=True).strip()) == part
`
		const manualSetup = `
    import ctypes, glob, re, struct
    root_mount = subprocess.check_output(['findmnt', '-n', '-o', 'SOURCE', '/'], text=True).strip()
    parent = subprocess.check_output(['lsblk', '-n', '-o', 'PKNAME', root_mount], text=True).strip()
    root = os.path.realpath('/dev/' + parent) if parent else os.path.realpath(root_mount)
    candidates = []
    root_ancestors = set(subprocess.check_output(['lsblk', '-snr', '-o', 'MAJ:MIN', root_mount], text=True).split())
    assert root_ancestors
    for path in glob.glob('/sys/class/block/sd*'):
        name = os.path.basename(path)
        if not re.fullmatch(r'sd[a-z]+', name): continue
        with open(path + '/size') as f: size = int(f.read()) * 512
        with open(path + '/device/vendor') as f: vendor = f.read().strip()
        with open(path + '/device/model') as f: model = f.read().strip()
        if size == 256 * 1024 * 1024 and vendor == 'Msft' and model == 'Virtual Disk':
            candidates.append('/dev/' + name)
    assert len(candidates) == 1, candidates
    resource = os.path.realpath(candidates[0])
    assert resource != root and not os.path.ismount('/mnt'), (resource, root, os.path.ismount('/mnt'))
    resource_id = subprocess.check_output(['lsblk', '-dn', '-o', 'MAJ:MIN', resource], text=True).strip()
    assert resource_id and resource_id not in root_ancestors
    assert subprocess.check_output(['lsblk', '-nr', '-o', 'TYPE', resource], text=True).split() == ['disk']
    assert not subprocess.check_output(['lsblk', '-nr', '-o', 'MOUNTPOINTS', resource], text=True).strip()
    assert subprocess.run(['blkid', '-p', resource], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 2
    class SGIO(ctypes.Structure):
        _fields_ = [('interface_id', ctypes.c_int), ('direction', ctypes.c_int),
            ('cmd_len', ctypes.c_ubyte), ('max_sense', ctypes.c_ubyte), ('iovecs', ctypes.c_ushort),
            ('data_len', ctypes.c_uint), ('data', ctypes.c_void_p), ('cmd', ctypes.c_void_p),
            ('sense', ctypes.c_void_p), ('timeout', ctypes.c_uint), ('flags', ctypes.c_uint),
            ('pack_id', ctypes.c_int), ('user', ctypes.c_void_p), ('status', ctypes.c_ubyte),
            ('masked', ctypes.c_ubyte), ('message', ctypes.c_ubyte), ('sense_len', ctypes.c_ubyte),
            ('host_status', ctypes.c_ushort), ('driver_status', ctypes.c_ushort),
            ('residual', ctypes.c_int), ('duration', ctypes.c_uint), ('info', ctypes.c_uint)]
    fd = os.open(resource, os.O_RDWR)
    try:
        assert os.pread(fd, 4096, 0) == bytes(4096)
        assert os.pread(fd, 4096, 256 * 1024 * 1024 - 4096) == bytes(4096)
        offsets = (1024 * 1024, 2 * 1024 * 1024)
        for offset in offsets:
            assert os.pwrite(fd, b'\x5a' * 512 + b'\xa5' * 512, offset) == 1024
        os.fsync(fd)
        payload = bytearray(40)
        struct.pack_into('>HH', payload, 0, 38, 32)
        for i, offset in enumerate(offsets):
            struct.pack_into('>QII', payload, 8 + 16*i, offset // 512, 1, 0)
        data = (ctypes.c_ubyte * len(payload)).from_buffer_copy(payload)
        cmd = (ctypes.c_ubyte * 10)(); cmd[0] = 0x42; cmd[8] = len(payload)
        sense = (ctypes.c_ubyte * 32)()
        req = SGIO(interface_id=ord('S'), direction=-2, cmd_len=10, max_sense=32,
                   data_len=len(payload), data=ctypes.addressof(data), cmd=ctypes.addressof(cmd),
                   sense=ctypes.addressof(sense), timeout=10000)
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.ioctl(fd, 0x2285, ctypes.byref(req)) != 0: raise OSError(ctypes.get_errno(), 'SG_IO')
        assert (req.status, req.host_status, req.driver_status, req.residual) == (0, 0, 0, 0), (req.status, req.host_status, req.driver_status, req.residual, bytes(sense))
        subprocess.run(['blockdev', '--flushbufs', resource], check=True)
        for offset in offsets:
            assert os.pread(fd, 1024, offset) == bytes(512) + b'\xa5' * 512
        print('POUF_MULTI_UNMAP_OK', flush=True)
    finally:
        os.close(fd)
    subprocess.run(['mkfs.ext4', '-q', '-F', resource], check=True)
    subprocess.run(['mount', resource, '/mnt'], check=True)
    assert os.path.realpath(subprocess.check_output(['findmnt', '-n', '-o', 'SOURCE', '/mnt'], text=True).strip()) == resource
`
		const probe = `import os, subprocess, time, traceback
try:
    RESOURCE_SETUP
    path = '/mnt/pouf-resource-check'
    data = b'pouf-resource-test' * 4096
    with open(path, 'wb') as f:
        f.write(data); f.flush(); os.fsync(f.fileno())
    DISCARD_WORKLOAD
    with open(path, 'rb') as f: assert f.read() == data
    os.unlink(path)
    print('POUF_RESOURCE_OK', flush=True)
except Exception:
    traceback.print_exc()
    print('POUF_RESOURCE_FAIL', flush=True)
finally:
    print('POUF_RESOURCE_DONE', flush=True)
`
		discardWork := "pass"
		if resourceTrim {
			discardWork = "subprocess.run(['fstrim', '-v', '/mnt'], check=True)"
		}
		setup := standardSetup
		if resourceManual {
			setup = manualSetup
		}
		prepared := strings.Replace(probe, "    RESOURCE_SETUP\n", setup, 1)
		encoded := base64.StdEncoding.EncodeToString([]byte(strings.Replace(prepared, "DISCARD_WORKLOAD", discardWork, 1)))
		cfg.UserData = append(cfg.UserData, []byte(fmt.Sprintf("  - [sh, -c, \"printf %%s %s | base64 -d | python3 > /dev/ttyS0 2>&1\"]\n", encoded))...)
		if resourceManual {
			// Leave the disposable disk blank for the guarded raw UNMAP check.
			cfg.UserData = append(cfg.UserData, []byte("mounts:\n  - [ephemeral0]\ndisk_setup:\n  ephemeral0:\n    table_type: mbr\n    layout: false\n    overwrite: false\nfs_setup: []\n")...)
		}
	}
	heartbeatRecovery := os.Getenv("POUF_TEST_MSVM_X64_HEARTBEAT_RECOVERY") == "1"
	if heartbeatRecovery && !sustained {
		t.Fatal("heartbeat recovery probe requires the sustained workload")
	}
	cfg.heartbeatDelayProbe = heartbeatRecovery
	if sustained && (networkRestart || networkReopen || cfg.VerifyShutdown || verifyPTP || withoutPTP || ram3 || ram4) {
		t.Fatal("Linux sustained check cannot be combined with other terminal workloads")
	}
	if networkRestart && networkReopen {
		t.Fatal("select only one synthetic network lifecycle check")
	}
	if ram3 && ram4 {
		t.Fatal("select only one high-memory test")
	}
	highRAM := ram3 || ram4
	highMarker := "POUF_LINUX_3G_HIGHMEM_OK"
	if highRAM {
		cfg.MemoryMiB = 3072
		minimum, threshold := "2800000", "2"
		if ram4 {
			cfg.MemoryMiB, minimum, threshold = 4096, "3800000", "4"
			highMarker = "POUF_LINUX_4G_HIGHMEM_OK"
		}
		const probe = `import ctypes, mmap, os, struct
with open('/proc/meminfo') as f:
    total = int(next(line for line in f if line.startswith('MemTotal:')).split()[1])
assert total > MEMORY_MINIMUM, total
page = os.sysconf('SC_PAGE_SIZE')
pagemap = os.open('/proc/self/pagemap', os.O_RDONLY)
blocks = []
try:
    for i in range(18):
        block = mmap.mmap(-1, 128 * 1024 * 1024)
        blocks.append(block)
        for pos in range(0, len(block), page):
            block[pos] = (pos // page + i) % 251
        address = ctypes.addressof(ctypes.c_char.from_buffer(block))
        for pos in range(0, len(block), 256 * page):
            entry = struct.unpack('Q', os.pread(pagemap, 8, ((address + pos) // page) * 8))[0]
            physical = (entry & ((1 << 55) - 1)) * page
            if entry >> 63 and physical >= (HIGH_THRESHOLD << 30):
                assert block[pos] == (pos // page + i) % 251
                print('HIGH_MARKER', flush=True)
                raise SystemExit(0)
    raise RuntimeError('no writable guest page found in high RAM')
finally:
    os.close(pagemap)
    for block in blocks:
        block.close()
`
		script := strings.NewReplacer("MEMORY_MINIMUM", minimum, "HIGH_THRESHOLD", threshold, "HIGH_MARKER", highMarker).Replace(probe)
		encoded := base64.StdEncoding.EncodeToString([]byte(script))
		cfg.UserData = append(cfg.UserData, []byte(fmt.Sprintf("  - [sh, -c, \"printf %%s %s | base64 -d | python3 > /dev/ttyS0 2>&1\"]\n", encoded))...)
	}
	if networkRestart || networkReopen {
		const probe = `import os, subprocess, time, urllib.request, uuid
url = 'http://169.254.169.254/metadata/instance/compute/vmId?api-version=2021-08-01&format=text'
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
def vm_id():
    request = urllib.request.Request(url, headers={'Metadata': 'true'})
    with opener.open(request, timeout=3) as response:
        value = response.read().decode('ascii').strip()
    return str(uuid.UUID(value))
before = vm_id()
route = subprocess.check_output(['ip', '-4', 'route', 'get', '169.254.169.254'], text=True).split()
device = route[route.index('dev') + 1]
LIFECYCLE_ACTION
for attempt in range(30):
    try:
        if vm_id() == before and subprocess.run(['ping', '-c', '1', '-W', '2', '10.0.2.2'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
            print('SUCCESS_MARKER', flush=True)
            break
    except (OSError, ValueError):
        pass
    time.sleep(1)
else:
    raise RuntimeError('synthetic network did not recover')
`
		action := `subprocess.run(['ip', 'link', 'set', 'dev', device, 'down'], check=True)
subprocess.run(['ip', 'link', 'set', 'dev', device, 'up'], check=True)`
		marker := "POUF_LINUX_NET_RESTART_OK"
		script := strings.NewReplacer("LIFECYCLE_ACTION", action, "SUCCESS_MARKER", marker).Replace(probe)
		if networkReopen {
			const reopenProbe = `import os, subprocess, time, urllib.request, uuid
url = 'http://169.254.169.254/metadata/instance/compute/vmId?api-version=2021-08-01&format=text'
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
def vm_id():
    request = urllib.request.Request(url, headers={'Metadata': 'true'})
    with opener.open(request, timeout=3) as response:
        value = response.read().decode('ascii').strip()
    return str(uuid.UUID(value))
before = vm_id()
route = subprocess.check_output(['ip', '-4', 'route', 'get', '169.254.169.254'], text=True).split()
device = route[route.index('dev') + 1]
for cycle in range(REOPEN_COUNT):
    vmbus_device = os.path.realpath('/sys/class/net/' + device + '/device')
    driver = os.path.realpath(vmbus_device + '/driver')
    assert os.path.basename(driver) == 'hv_netvsc', driver
    instance = os.path.basename(vmbus_device)
    print('POUF_LINUX_UNBIND_BEGIN', cycle, flush=True)
    with open(driver + '/unbind', 'w') as f:
        f.write(instance)
    print('POUF_LINUX_UNBIND_DONE', cycle, flush=True)
    print('POUF_LINUX_BIND_BEGIN', cycle, flush=True)
    with open(driver + '/bind', 'w') as f:
        f.write(instance)
    print('POUF_LINUX_BIND_DONE', cycle, flush=True)
    for attempt in range(30):
        try:
            if vm_id() == before and subprocess.run(['ping', '-c', '1', '-W', '2', '10.0.2.2'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
                print('POUF_LINUX_NET_REOPEN_CYCLE', cycle, flush=True)
                break
        except (OSError, ValueError):
            pass
        time.sleep(1)
    else:
        raise RuntimeError('synthetic network did not recover')
print('POUF_LINUX_NET_REOPEN_OK', flush=True)
`
			script = strings.Replace(reopenProbe, "REOPEN_COUNT", strconv.Itoa(reopenCount), 1)
			if concurrentReopenIO {
				const setup = `import hashlib, multiprocessing as mp, tempfile
def disk_worker(stop, progress, failures):
    path = None
    try:
        os.sched_setaffinity(0, {1})
        assert os.sched_getaffinity(0) == {1}
        fd, path = tempfile.mkstemp(prefix='pouf-reopen-', dir='/var/tmp')
        with os.fdopen(fd, 'w+b', buffering=0) as f:
            while not stop.is_set():
                with progress.get_lock(): i = progress.value
                payload = (i.to_bytes(8, 'little') * 16384)
                f.seek(0)
                assert f.write(payload) == len(payload)
                os.fsync(f.fileno())
                f.seek(0)
                assert hashlib.sha256(f.read()).digest() == hashlib.sha256(payload).digest()
                with progress.get_lock(): progress.value += 1
    except Exception as e:
        failures.put(repr(e))
        raise
    finally:
        if path is not None: os.unlink(path)
os.sched_setaffinity(0, {0})
assert os.sched_getaffinity(0) == {0}
stop, progress, failures = mp.Event(), mp.Value('L', 0), mp.Queue()
worker = mp.Process(target=disk_worker, args=(stop, progress, failures), daemon=True)
worker.start()
def wait_progress(previous):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        with progress.get_lock(): current = progress.value
        if current > previous: return current
        if not worker.is_alive(): raise RuntimeError('disk worker stopped: ' + str(failures.get(timeout=5)))
        time.sleep(0.1)
    raise RuntimeError('disk worker made no progress')
wait_progress(0)
`
				script = strings.Replace(script, "before = vm_id()", setup+"before = vm_id()", 1)
				script = strings.Replace(script, "    print('POUF_LINUX_UNBIND_DONE', cycle, flush=True)", "    print('POUF_LINUX_UNBIND_DONE', cycle, flush=True)\n    with progress.get_lock(): before_unbind = progress.value", 1)
				script = strings.Replace(script, "    print('POUF_LINUX_BIND_BEGIN', cycle, flush=True)", "    current = wait_progress(before_unbind)\n    print('POUF_REOPEN_DISK_PROGRESS', cycle, before_unbind, current, flush=True)\n    print('POUF_LINUX_BIND_BEGIN', cycle, flush=True)", 1)
				script = strings.Replace(script, "print('POUF_LINUX_NET_REOPEN_OK', flush=True)", "stop.set()\nworker.join(timeout=60)\nassert worker.exitcode == 0, worker.exitcode\nassert failures.empty()\nprint('POUF_REOPEN_CONCURRENT_IO_OK', flush=True)\nprint('POUF_LINUX_NET_REOPEN_OK', flush=True)", 1)
			}
			marker = "POUF_LINUX_NET_REOPEN_OK"
		}

		encoded := base64.StdEncoding.EncodeToString([]byte(script))
		cfg.UserData = append(cfg.UserData, []byte(fmt.Sprintf("  - [sh, -c, \"printf %%s %s | base64 -d | python3 > /dev/ttyS0 2>&1\"]\n", encoded))...)
		cfg.ExpectSerial = marker
	}
	if verifyPTP {
		const probe = `import email.utils, glob, os, time, urllib.request
names = [os.path.basename(p) for p in glob.glob('/sys/class/ptp/ptp*') if open(p + '/clock_name').read().strip() == 'hyperv']
assert len(names) == 1, names
fd = os.open('/dev/' + names[0], os.O_RDONLY)
try:
    clock = ((~fd) << 3) | 3
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    url = 'http://169.254.169.254/metadata/instance/compute/vmId?api-version=2021-08-01&format=text'
    def compare_host():
        before = time.clock_gettime(clock)
        request = urllib.request.Request(url, headers={'Metadata': 'true'})
        with opener.open(request, timeout=3) as response:
            server = email.utils.parsedate_to_datetime(response.headers['Date']).timestamp()
            response.read()
        after = time.clock_gettime(clock)
        assert 0 <= after - before < 2, (before, after)
        assert before - 2 <= server <= after + 1, (before, server, after)
    ptp = time.clock_gettime(clock)
    realtime = time.time()
    start = time.monotonic()
    assert abs(ptp - realtime) < 2, (ptp, realtime)
    compare_host()
    try:
        time.clock_settime(time.CLOCK_REALTIME, realtime + 60)
        assert time.time() - time.clock_gettime(clock) > 55
        compare_host()
        time.sleep(6.2)
        elapsed = time.monotonic() - start
        after = time.clock_gettime(clock)
        assert abs((after - ptp) - elapsed) < 1, (ptp, after, elapsed)
    finally:
        time.clock_settime(time.CLOCK_REALTIME, realtime + time.monotonic() - start)
finally:
    os.close(fd)
`
		encodedProbe := base64.StdEncoding.EncodeToString([]byte(probe))
		wrapper := fmt.Sprintf("import base64\ntry:\n exec(base64.b64decode('%s'))\n print('POUF_X64_PTP_OK', flush=True)\nexcept Exception as e:\n print('POUF_X64_PTP_FAIL', repr(e), flush=True)\nprint('POUF_X64_PTP_DONE', flush=True)\n", encodedProbe)
		encoded := base64.StdEncoding.EncodeToString([]byte(wrapper))
		cfg.UserData = append(cfg.UserData, []byte(fmt.Sprintf("  - [sh, -c, \"printf %%s %s | base64 -d | python3 > /dev/ttyS0 2>&1\"]\n", encoded))...)
		cfg.ExpectSerial = "POUF_X64_PTP_DONE"
	}
	if withoutPTP {
		const probe = `import glob
names = [open(p + '/clock_name').read().strip() for p in glob.glob('/sys/class/ptp/ptp*')]
print('POUF_X64_NO_PTP_' + ('FAIL' if 'hyperv' in names else 'OK'), flush=True)
print('POUF_X64_NO_PTP_DONE', flush=True)
`
		encoded := base64.StdEncoding.EncodeToString([]byte(probe))
		cfg.UserData = append(cfg.UserData, []byte(fmt.Sprintf("  - [sh, -c, \"printf %%s %s | base64 -d | python3 > /dev/ttyS0 2>&1\"]\n", encoded))...)
		cfg.ExpectSerial = "POUF_X64_NO_PTP_DONE"
	}
	if sustained {
		const probe = `import time, urllib.request, uuid
url = 'http://169.254.169.254/metadata/instance/compute/vmId?api-version=2021-08-01&format=text'
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
expected = None
for i in range(6):
    request = urllib.request.Request(url, headers={'Metadata': 'true'})
    with opener.open(request, timeout=5) as response: value = str(uuid.UUID(response.read().decode('ascii').strip()))
    assert expected is None or value == expected
    expected = value
    if i != 5: time.sleep(13)
print('POUF_X64_SUSTAIN_OK', flush=True)
`
		encoded := base64.StdEncoding.EncodeToString([]byte(probe))
		cfg.UserData = append(cfg.UserData, []byte(fmt.Sprintf("  - [sh, -c, \"printf %%s %s | base64 -d | python3 > /dev/ttyS0 2>&1\"]\n", encoded))...)
		cfg.ExpectSerial = "POUF_X64_SUSTAIN_OK"
	}
	verifyIMDS2025 := os.Getenv("POUF_TEST_MSVM_X64_IMDS_2025") == "1"
	if verifyIMDS2025 {
		if sustained || networkRestart || networkReopen || verifyPTP || withoutPTP || resource || ram3 || ram4 || cfg.VerifyShutdown {
			t.Fatal("IMDS 2025 diagnostic must run without other marker-driven workloads")
		}
		const probe = `import json, pathlib, urllib.error, urllib.request, uuid
base = 'http://169.254.169.254'
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
def request(path): return urllib.request.Request(base + path, headers={'Metadata': 'true'})
with opener.open(request('/metadata/versions'), timeout=10) as response:
    versions = json.load(response)['apiVersions']
assert versions == sorted(set(versions)) and versions[-1] == '2025-04-07', versions
try:
    opener.open(request('/metadata/instance'), timeout=10)
    raise AssertionError('missing version accepted')
except urllib.error.HTTPError as error:
    assert error.code == 400
    details = json.load(error)
    assert details['newest-versions'] == versions[-3:][::-1], details
req = request('/metadata/instance/compute/vmId?api-version=' + versions[-1] + '&format=text')
with opener.open(req, timeout=10) as response:
    value = str(uuid.UUID(response.read().decode('ascii').strip()))
assert value == str(uuid.UUID(pathlib.Path('/sys/class/dmi/id/product_uuid').read_text().strip()))
print('POUF_IMDS_2025_ID=' + value, flush=True)
print('POUF_IMDS_2025_OK', flush=True)
`
		wrapper := fmt.Sprintf("import base64\ntry:\n exec(base64.b64decode('%s'))\nexcept Exception as e:\n print('POUF_IMDS_2025_FAIL', repr(e), flush=True)\nprint('POUF_IMDS_2025_DONE', flush=True)\n", base64.StdEncoding.EncodeToString([]byte(probe)))
		encoded := base64.StdEncoding.EncodeToString([]byte(wrapper))
		cfg.UserData = append(cfg.UserData, []byte(fmt.Sprintf("  - [sh, -c, \"printf %%s %s | base64 -d | python3 > /dev/ttyS0 2>&1\"]\n", encoded))...)
		cfg.ExpectSerial = "POUF_IMDS_2025_DONE"
	}
	verifyDiscInfo := os.Getenv("POUF_TEST_MSVM_X64_DISCINFO_QUERY") == "1"
	if verifyDiscInfo {
		if cfg.ExpectSerial != "Datasource DataSourceAzure" || cfg.VerifyShutdown || cfg.VerifyGuestNetwork {
			t.Fatal("disc information query cannot be combined with other terminal workloads")
		}
		// Use the documented Linux SG_IO ABI to query the guest's optical
		// device directly. The source disk remains protected by Run's copy.
		const probe = `import ctypes, os
class Request(ctypes.Structure):
    _fields_ = [('interface', ctypes.c_int), ('direction', ctypes.c_int),
        ('cmd_len', ctypes.c_ubyte), ('sense_len', ctypes.c_ubyte), ('iov_count', ctypes.c_ushort),
        ('data_len', ctypes.c_uint), ('data', ctypes.c_void_p), ('command', ctypes.c_void_p),
        ('sense', ctypes.c_void_p), ('timeout', ctypes.c_uint), ('flags', ctypes.c_uint),
        ('packet_id', ctypes.c_int), ('user', ctypes.c_void_p), ('status', ctypes.c_ubyte),
        ('masked_status', ctypes.c_ubyte), ('message_status', ctypes.c_ubyte),
        ('sense_written', ctypes.c_ubyte), ('host_status', ctypes.c_ushort),
        ('driver_status', ctypes.c_ushort), ('residual', ctypes.c_int),
        ('duration', ctypes.c_uint), ('info', ctypes.c_uint)]
libc = ctypes.CDLL(None, use_errno=True)
fd = os.open('/dev/sr0', os.O_RDONLY | os.O_NONBLOCK)
try:
    for size in (2, 34):
        command = (ctypes.c_ubyte * 10)(0x51, 0, 0, 0, 0, 0, 0, 0, size, 0)
        data, sense = (ctypes.c_ubyte * size)(), (ctypes.c_ubyte * 32)()
        req = Request(interface=ord('S'), direction=-3, cmd_len=10, sense_len=32,
            data_len=size, data=ctypes.addressof(data), command=ctypes.addressof(command),
            sense=ctypes.addressof(sense), timeout=10000)
        if libc.ioctl(fd, 0x2285, ctypes.byref(req)) != 0:
            raise OSError(ctypes.get_errno(), 'SG_IO')
        assert (req.status, req.host_status, req.driver_status, req.residual) == (0, 0, 0, 0), (req.status, req.host_status, req.driver_status, req.residual, bytes(sense).hex())
        assert bytes(data[:2]) == bytes([0, 32]), bytes(data).hex()
        if size == 34:
            assert bytes(data[2:7]) == bytes([14, 1, 1, 1, 1]), bytes(data).hex()
            assert bytes(data[17:20]) == b'\xff\xff\xff' and bytes(data[21:24]) == b'\xff\xff\xff'
    sectors = int(open('/sys/class/block/sr0/size').read())
    assert sectors > 0 and sectors % 4 == 0, sectors
    for mode, address in ((1, 1), (0, 0)):
        for size in (2, 28):
            command = (ctypes.c_ubyte * 10)(0x52, mode, 0, 0, 0, address, 0, 0, size, 0)
            data, sense = (ctypes.c_ubyte * size)(), (ctypes.c_ubyte * 32)()
            req = Request(interface=ord('S'), direction=-3, cmd_len=10, sense_len=32,
                data_len=size, data=ctypes.addressof(data), command=ctypes.addressof(command),
                sense=ctypes.addressof(sense), timeout=10000)
            if libc.ioctl(fd, 0x2285, ctypes.byref(req)) != 0:
                raise OSError(ctypes.get_errno(), 'SG_IO track information')
            assert (req.status, req.host_status, req.driver_status, req.residual) == (0, 0, 0, 0), (req.status, req.host_status, req.driver_status, req.residual, bytes(sense).hex())
            assert bytes(data[:2]) == bytes([0, 26]), bytes(data).hex()
            if size == 28:
                assert bytes(data[2:4]) == bytes([1, 1]) and bytes(data[5:8]) == bytes([4, 1, 0]), bytes(data).hex()
                assert int.from_bytes(data[8:12], 'big') == 0 and int.from_bytes(data[24:28], 'big') == sectors // 4, bytes(data).hex()
    print('POUF_TRACKINFO_OK', flush=True)
    before = os.pread(fd, 2048, 16 * 2048)
    assert before[1:6] == b'CD001', before[:8]
    for raw, expected in (([0x1b, 0, 0, 0, 3, 0], 0),
                          ([0x1b, 0, 0, 0, 2, 0], 0x53),
                          ([0, 0, 0, 0, 0, 0], 0)):
        command, sense = (ctypes.c_ubyte * 6)(*raw), (ctypes.c_ubyte * 32)()
        req = Request(interface=ord('S'), direction=-1, cmd_len=6, sense_len=32,
            command=ctypes.addressof(command), sense=ctypes.addressof(sense), timeout=10000)
        if libc.ioctl(fd, 0x2285, ctypes.byref(req)) != 0:
            raise OSError(ctypes.get_errno(), 'SG_IO media control')
        assert req.host_status == 0 and (req.status == 0 if expected == 0 else
            req.status == 2 and req.sense_written >= 14 and sense[2] & 15 == 5 and sense[12] == expected), (raw, req.status, bytes(sense).hex())
    assert os.pread(fd, 2048, 16 * 2048) == before
    print('POUF_MEDIA_CONTROL_OK', flush=True)
finally:
    os.close(fd)
print('POUF_DISCINFO_OK', flush=True)
`
		wrapper := fmt.Sprintf("import base64\ntry:\n exec(base64.b64decode('%s'))\nexcept Exception as e:\n print('POUF_DISCINFO_FAIL', repr(e), flush=True)\nprint('POUF_DISCINFO_DONE', flush=True)\n", base64.StdEncoding.EncodeToString([]byte(probe)))
		encoded := base64.StdEncoding.EncodeToString([]byte(wrapper))
		cfg.UserData = append(cfg.UserData, []byte(fmt.Sprintf("  - [sh, -c, \"printf %%s %s | base64 -d | python3 > /dev/ttyS0 2>&1\"]\n", encoded))...)
	}
	verifyECAM := os.Getenv("POUF_TEST_MSVM_X64_VERIFY_ECAM") == "1"
	if verifyECAM {
		if !cfg.smpQ35MSIProbe {
			t.Fatal("ECAM verification requires the private Q35 MSI probe")
		}
		probe := `import os
path = '/sys/bus/pci/devices/0000:00:1e.0/config'
fd = os.open(path, os.O_RDONLY)
try:
    assert os.pread(fd, 4, 0) == b'\x36\x1b\x0d\xf0'
finally:
    os.close(fd)
print('POUF_ECAM_OK', flush=True)
`
		wrapper := fmt.Sprintf("import base64\ntry:\n exec(base64.b64decode('%s'))\nexcept Exception as e:\n print('POUF_ECAM_FAIL', repr(e), flush=True)\n", base64.StdEncoding.EncodeToString([]byte(probe)))
		encoded := base64.StdEncoding.EncodeToString([]byte(wrapper))
		cfg.UserData = append(cfg.UserData, []byte(fmt.Sprintf("  - [sh, -c, \"printf %%s %s | base64 -d | python3 > /dev/ttyS0 2>&1\"]\n", encoded))...)
	}
	verifyMSIReservation := os.Getenv("POUF_TEST_MSVM_X64_VERIFY_MSI_RESERVATION") == "1"
	if verifyMSIReservation {
		if !cfg.smpQ35MSIProbe {
			t.Fatal("MSI reservation verification requires the private Q35 MSI probe")
		}
		span := "f0000000-f0003fff"
		probe := fmt.Sprintf(`lines = [line.strip() for line in open('/proc/iomem') if '%s' in line.lower()]
print('POUF_MSI_RESOURCES', lines, flush=True)
assert any(any(label in line.lower() for label in ('pnp', 'motherboard', 'reserved')) for line in lines), lines
print('POUF_MSI_RESERVATION_OK', flush=True)
`, span)
		wrapper := fmt.Sprintf("import base64\ntry:\n exec(base64.b64decode('%s'))\nexcept Exception as e:\n print('POUF_MSI_RESERVATION_FAIL', repr(e), flush=True)\n", base64.StdEncoding.EncodeToString([]byte(probe)))
		encoded := base64.StdEncoding.EncodeToString([]byte(wrapper))
		cfg.UserData = append(cfg.UserData, []byte(fmt.Sprintf("  - [sh, -c, \"printf %%s %s | base64 -d | python3 > /dev/ttyS0 2>&1\"]\n", encoded))...)
	}
	verifyAzureDNS := os.Getenv("POUF_TEST_MSVM_X64_PLATFORM_DNS") == "1"
	if verifyAzureDNS {
		if cfg.ExpectSerial != "Datasource DataSourceAzure" || cfg.smpProbe || cfg.VerifyShutdown {
			t.Fatal("Azure platform DNS check requires a standalone cloud-init workload")
		}
		const probe = `import socket, struct
address = '168.63.129.16'
name = b'\x07gateway\x04pouf\x08internal\x00'
query = struct.pack('!HHHHHH', 0x4752, 0x100, 1, 0, 0, 0) + name + struct.pack('!HH', 1, 1)
def exact(sock, count):
    data = b''
    while len(data) < count:
        part = sock.recv(count - len(data))
        if not part: raise RuntimeError('short DNS response')
        data += part
    return data
for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.settimeout(10)
        sock.connect((address, 53))
        if kind == socket.SOCK_STREAM:
            sock.sendall(struct.pack('!H', len(query)) + query)
            response = exact(sock, struct.unpack('!H', exact(sock, 2))[0])
        else:
            sock.sendall(query)
            response = sock.recv(4096)
    assert len(response) >= 16 and response[:2] == query[:2], response
    assert struct.unpack_from('!H', response, 2)[0] & 15 == 0 and struct.unpack_from('!H', response, 6)[0] == 1, response
    assert response[-4:] == socket.inet_aton('10.0.2.2'), response
assert '10.0.2.2' in {entry[4][0] for entry in socket.getaddrinfo('gateway.pouf.internal', 80, socket.AF_INET)}
`
		wrapper := fmt.Sprintf("import base64\ntry:\n exec(base64.b64decode('%s'))\n print('POUF_AZURE_DNS_OK', flush=True)\nexcept Exception as e:\n print('POUF_AZURE_DNS_FAIL', repr(e), flush=True)\nprint('POUF_AZURE_DNS_DONE', flush=True)\n", base64.StdEncoding.EncodeToString([]byte(probe)))
		encoded := base64.StdEncoding.EncodeToString([]byte(wrapper))
		cfg.UserData = append(cfg.UserData, []byte(fmt.Sprintf("  - [sh, -c, \"printf %%s %s | base64 -d | python3 > /dev/ttyS0 2>&1\"]\n", encoded))...)
		cfg.ExpectSerial = "POUF_AZURE_DNS_DONE"
	}
	verifySMPIO := os.Getenv("POUF_TEST_MSVM_X64_SMP_IO") == "1"
	if verifySMPIO && (!cfg.smpProbe || !cfg.smpWorkerPump || !cfg.smpDirectMSI || !cfg.VerifyGuestNetwork || verifyDiscInfo) {
		t.Fatal("SMP I/O check requires the two-vCPU direct-MSI worker and guest network check, without the disc-info workload")
	}
	if cfg.smpProbe {
		// The reopen probe runs earlier in cloud-init; the SMP marker must be
		// the terminal marker so both workloads finish before Run returns.
		reopenThenSMP := networkReopen && cfg.ExpectSerial == "POUF_LINUX_NET_REOPEN_OK"
		if (cfg.ExpectSerial != "Datasource DataSourceAzure" && !reopenThenSMP) || cfg.VerifyShutdown || (cfg.VerifyGuestNetwork && !cfg.smpWorkerPump) {
			t.Fatal("Linux SMP probe cannot be combined with other terminal workloads")
		}
		const probe = `import os
online = open('/sys/devices/system/cpu/online').read().strip()
print('POUF_LINUX_SMP_' + ('OK' if online == '0-1' and len(os.sched_getaffinity(0)) == 2 else 'FAIL'), flush=True)
print('POUF_LINUX_SMP_DONE', flush=True)
`
		encoded := base64.StdEncoding.EncodeToString([]byte(probe))
		cfg.UserData = append(cfg.UserData, []byte(fmt.Sprintf("  - [sh, -c, \"printf %%s %s | base64 -d | python3 > /dev/ttyS0 2>&1\"]\n", encoded))...)
		if !verifyDiscInfo {
			cfg.ExpectSerial = "POUF_LINUX_SMP_DONE"
		}
		if verifySMPIO {
			const workload = `import hashlib, multiprocessing as mp, os, tempfile, urllib.request, uuid
url = 'http://169.254.169.254/metadata/instance/compute/vmId?api-version=2021-08-01&format=text'
def worker(cpu, barrier, results):
    path = None
    try:
        os.sched_setaffinity(0, {cpu})
        assert os.sched_getaffinity(0) == {cpu}
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        fd, path = tempfile.mkstemp(prefix='pouf-smp-', dir='/var/tmp')
        value = None
        with os.fdopen(fd, 'w+b', buffering=0) as f:
            for i in range(4):
                barrier.wait(timeout=60)
                payload = bytes([cpu, i]) * 131072
                f.seek(0)
                assert f.write(payload) == len(payload)
                os.fsync(f.fileno())
                f.seek(0)
                assert hashlib.sha256(f.read()).digest() == hashlib.sha256(payload).digest()
                req = urllib.request.Request(url, headers={'Metadata': 'true'})
                with opener.open(req, timeout=20) as response:
                    current = str(uuid.UUID(response.read().decode('ascii').strip()))
                assert value is None or current == value
                value = current
        results.put((cpu, value, None))
    except Exception as e:
        results.put((cpu, None, repr(e)))
    finally:
        if path is not None: os.unlink(path)
barrier, results = mp.Barrier(2), mp.Queue()
workers = [mp.Process(target=worker, args=(cpu, barrier, results)) for cpu in (0, 1)]
for p in workers:
    p.daemon = True
    p.start()
outcomes = [results.get(timeout=240) for _ in workers]
for p in workers:
    p.join(timeout=30)
    assert p.exitcode == 0, p.exitcode
print('POUF_SMP_IO_RESULTS', outcomes, flush=True)
assert sorted(x[0] for x in outcomes) == [0, 1] and all(x[2] is None for x in outcomes)
assert outcomes[0][1] == outcomes[1][1]
`
			wrapper := fmt.Sprintf("import base64\ntry:\n exec(base64.b64decode('%s'))\n print('POUF_SMP_IO_OK', flush=True)\nexcept Exception as e:\n print('POUF_SMP_IO_FAIL', repr(e), flush=True)\nprint('POUF_SMP_IO_DONE', flush=True)\n", base64.StdEncoding.EncodeToString([]byte(workload)))
			encoded := base64.StdEncoding.EncodeToString([]byte(wrapper))
			cfg.UserData = append(cfg.UserData, []byte(fmt.Sprintf("  - [sh, -c, \"printf %%s %s | base64 -d | python3 > /dev/ttyS0 2>&1\"]\n", encoded))...)
			cfg.ExpectSerial = "POUF_SMP_IO_DONE"
		}
	}
	result, err := Run(ctx, cfg)
	if fault := linuxKernelFault.Find(serial.Bytes()); fault != nil {
		t.Fatalf("Linux kernel fault %q: %+v: %v\n%s", fault, result, err, serial.Bytes())
	}
	if err != nil || !result.SourceUnchanged || !result.SerialMatched || !result.ProvisioningMediaConfigured || result.Network.DHCPACKs == 0 || result.Network.MetadataRequests == 0 || result.Network.WireServerRequests == 0 || !bytes.Contains(serial.Bytes(), []byte("POUF_CLOUD_OK")) {
		t.Fatalf("Azure cloud-init: %+v: %v\n%s", result, err, serial.Bytes())
	}
	if verifyECAM && (!bytes.Contains(serial.Bytes(), []byte("POUF_ECAM_OK")) || bytes.Contains(serial.Bytes(), []byte("POUF_ECAM_FAIL")) || !bytes.Contains(serial.Bytes(), []byte("reserved in ACPI motherboard resources")) || !bytes.Contains(serial.Bytes(), []byte("OS supports [ExtendedConfig")) || bytes.Contains(serial.Bytes(), []byte("not reserved in ACPI motherboard resources")) || bytes.Contains(serial.Bytes(), []byte("can't access extended PCI configuration space"))) {
		t.Fatalf("guest ECAM verification failed:\n%s", serial.Bytes())
	}
	if verifyMSIReservation && (!bytes.Contains(serial.Bytes(), []byte("POUF_MSI_RESERVATION_OK")) || bytes.Contains(serial.Bytes(), []byte("POUF_MSI_RESERVATION_FAIL"))) {
		t.Fatalf("guest MSI reservation verification failed:\n%s", serial.Bytes())
	}
	if os.Getenv("POUF_TEST_MSVM_X64_CHECK_GPE") == "1" && (!bytes.Contains(serial.Bytes(), []byte("GPEs in block 00 to 0F")) || bytes.Contains(serial.Bytes(), []byte("No handler or method for GPE"))) {
		t.Fatalf("Linux did not initialize the ACPI GPE block cleanly:\n%s", serial.Bytes())
	}
	if os.Getenv("POUF_TEST_MSVM_X64_CHECK_INQUIRY") == "1" && bytes.Contains(serial.Bytes(), []byte("INQUIRY result too short")) {
		t.Fatalf("Linux reported a short SCSI inquiry response:\n%s", serial.Bytes())
	}
	if os.Getenv("POUF_TEST_MSVM_X64_CHECK_DISCINFO") == "1" && (!bytes.Contains(serial.Bytes(), []byte("Virtual CD/ROM")) || bytes.Contains(serial.Bytes(), []byte("cmd 0x51 status:"))) {
		t.Fatalf("Linux did not discover the optical device cleanly:\n%s", serial.Bytes())
	}
	if verifyDiscInfo && (!bytes.Contains(serial.Bytes(), []byte("POUF_DISCINFO_OK")) || !bytes.Contains(serial.Bytes(), []byte("POUF_TRACKINFO_OK")) || !bytes.Contains(serial.Bytes(), []byte("POUF_MEDIA_CONTROL_OK")) || bytes.Contains(serial.Bytes(), []byte("POUF_DISCINFO_FAIL")) || !bytes.Contains(serial.Bytes(), []byte("Datasource DataSourceAzure"))) {
		t.Fatalf("guest disc information query failed:\n%s", serial.Bytes())
	}
	if cfg.smpSharedRAM && !result.sharedRAMAtomicsSeen {
		t.Fatal("shared RAM atomic mode was not reported by the plugin")
	}
	if cfg.smpWorkerMemory {
		if result.workerMemoryWrites == 0 {
			t.Fatal("worker did not perform mediated guest-memory writes")
		}
		t.Logf("worker completed %d mediated guest-memory writes", result.workerMemoryWrites)
	}
	if cfg.smpWorkerPump && (!result.workerPumpSeen || result.externalMSIDeliveries == 0) {
		t.Fatalf("worker pump or external interrupts were not observed: %+v", result)
	}
	if cfg.IndependentWorker {
		t.Logf("single-vCPU worker completed %d qtest MSI writes", result.ExternalInterruptWrites)
	}
	if cfg.smpFixedMSIX && (result.externalMSIRoutes == 0 || result.externalMSIRoutes >= result.externalMSIDeliveries) {
		t.Fatalf("fixed MSI-X routes were not reused: %+v", result)
	}
	if cfg.smpFixedMSIX {
		t.Logf("fixed MSI-X: %d routes for %d deliveries", result.externalMSIRoutes, result.externalMSIDeliveries)
	}
	if os.Getenv("POUF_TEST_MSVM_X64_EXPECT_AP_PUMP") == "1" && !result.apIdlePumpSeen {
		t.Fatal("AP idle pump was not observed in the diagnostic plugin")
	}
	if os.Getenv("POUF_TEST_MSVM_X64_EXPECT_HLT_POLL") == "1" && !result.bspHaltPollSeen {
		t.Fatal("BSP HLT polling was not observed in the diagnostic plugin")
	}
	if os.Getenv("POUF_TEST_MSVM_X64_EXPECT_HLT_BYPASS") == "1" && !result.bspHaltBypassSeen {
		t.Fatal("BSP HLT bypass was not observed in the diagnostic plugin")
	}
	if cfg.smpProbe && (result.CPUs != 2 || !bytes.Contains(serial.Bytes(), []byte("POUF_LINUX_SMP_OK")) || bytes.Contains(serial.Bytes(), []byte("POUF_LINUX_SMP_FAIL"))) {
		t.Fatalf("Linux did not bring both probe CPUs online: %+v\n%s", result, serial.Bytes())
	}
	if verifyAzureDNS && (result.Network.DNS != network.WireServerIP || !bytes.Contains(serial.Bytes(), []byte("POUF_AZURE_DNS_OK")) || bytes.Contains(serial.Bytes(), []byte("POUF_AZURE_DNS_FAIL"))) {
		t.Fatalf("Azure platform DNS verification failed: %+v\n%s", result.Network, serial.Bytes())
	}
	if verifySMPIO && (!bytes.Contains(serial.Bytes(), []byte("POUF_SMP_IO_OK")) || bytes.Contains(serial.Bytes(), []byte("POUF_SMP_IO_FAIL"))) {
		t.Fatalf("two-vCPU storage and metadata workload failed:\n%s", serial.Bytes())
	}
	if result.idleARPProbeSeen {
		t.Fatal("normal Azure guest received the test-only idle ARP probe")
	}
	if verifyIMDS2025 && (!bytes.Contains(serial.Bytes(), []byte("POUF_IMDS_2025_OK")) || !bytes.Contains(serial.Bytes(), []byte("POUF_IMDS_2025_ID="+result.VMID)) || bytes.Contains(serial.Bytes(), []byte("POUF_IMDS_2025_FAIL"))) {
		t.Fatalf("Azure IMDS 2025 guest query failed: %+v\n%s", result, serial.Bytes())
	}
	if cfg.VerifyGuestNetwork && (!result.GuestNetworkCheck || !result.GuestNetworkVerified) {
		t.Fatalf("post-serial guest network probe missing: %+v", result)
	}
	if resource && (!result.ResourceDiskOpened || !result.ResourceDiskWritten || !bytes.Contains(serial.Bytes(), []byte("POUF_RESOURCE_OK")) || bytes.Contains(serial.Bytes(), []byte("POUF_RESOURCE_FAIL"))) {
		t.Fatalf("Azure resource disk was not verified: %+v\n%s", result, serial.Bytes())
	}
	if resourceTrim && (!result.ResourceDiskDiscardSupported || !result.ResourceDiskDiscarded) {
		t.Fatalf("resource discard was not observed: %+v\n%s", result, serial.Bytes())
	}
	if resourceManual && !bytes.Contains(serial.Bytes(), []byte("POUF_MULTI_UNMAP_OK")) {
		t.Fatalf("guest multi-range UNMAP not verified:\n%s", serial.Bytes())
	}
	if verifyTimeSync && !result.TimeSyncReply {
		t.Fatalf("Linux did not reply to time synchronization: %+v\n%s", result, serial.Bytes())
	}
	if verifyShutdown && !result.ShutdownServiceNegotiated {
		t.Fatalf("Linux did not negotiate the shutdown service: %+v\n%s", result, serial.Bytes())
	}
	if cfg.VerifyShutdown && (!result.GuestPoweredOff || !result.ShutdownAcknowledged) {
		t.Fatalf("Linux shutdown not confirmed: %+v\n%s", result, serial.Bytes())
	}
	if cfg.VerifyShutdown {
		t.Logf("guest acknowledged shutdown and powered off via %s", result.PowerOffSource)
	}
	if sustained {
		if result.Network.MetadataRequests < 6 || result.HeartbeatRepliesObserved < 10 || result.HeartbeatSpanMillis < 60000 {
			t.Fatalf("Linux sustained VMBus check failed: %+v\n%s", result, serial.Bytes())
		}
		t.Logf("Linux: %d metadata requests; %d heartbeat replies over %d ms", result.Network.MetadataRequests, result.HeartbeatRepliesObserved, result.HeartbeatSpanMillis)
		if heartbeatRecovery && (!result.heartbeatDelaySeen || !result.heartbeatTimeoutSeen || !result.heartbeatRecoverySeen) {
			t.Fatalf("Linux heartbeat timeout/recovery not observed: %+v", result)
		}
	}
	if verifyPTP && (!bytes.Contains(serial.Bytes(), []byte("POUF_X64_PTP_OK")) || bytes.Contains(serial.Bytes(), []byte("POUF_X64_PTP_FAIL"))) {
		t.Fatalf("x64 Hyper-V PTP clock verification failed: %+v\n%s", result, serial.Bytes())
	}
	if withoutPTP && (!bytes.Contains(serial.Bytes(), []byte("POUF_X64_NO_PTP_OK")) || bytes.Contains(serial.Bytes(), []byte("POUF_X64_NO_PTP_FAIL")) || result.TimeSyncReply) {
		t.Fatalf("x64 disabled time-sync control failed: %+v\n%s", result, serial.Bytes())
	}
	if networkRestart && (result.Network.MetadataRequests < 2 || !bytes.Contains(serial.Bytes(), []byte("POUF_LINUX_NET_RESTART_OK"))) {
		t.Fatalf("Linux synthetic NIC restart failed: %+v\n%s", result, serial.Bytes())
	}
	if networkRestart {
		t.Logf("Linux recovered network and metadata after synthetic NIC restart; metadata requests=%d", result.Network.MetadataRequests)
	}
	if networkReopen && (result.NetVSPOpens < uint64(reopenCount+1) || result.NetVSPCloses < uint64(reopenCount) || result.NetVSPReopens < uint64(reopenCount) || result.Network.MetadataRequests < uint64(reopenCount+1) || !bytes.Contains(serial.Bytes(), []byte("POUF_LINUX_NET_REOPEN_OK"))) {
		t.Fatalf("Linux VMBus network channel reopen failed: %+v\n%s", result, serial.Bytes())
	}
	if concurrentReopenIO && (!bytes.Contains(serial.Bytes(), []byte("POUF_REOPEN_CONCURRENT_IO_OK")) || bytes.Count(serial.Bytes(), []byte("POUF_REOPEN_DISK_PROGRESS")) != reopenCount) {
		t.Fatalf("concurrent disk I/O did not progress during every network channel reopen:\n%s", serial.Bytes())
	}
	if networkReopen {
		last := 0
		for cycle := 0; cycle < reopenCount; cycle++ {
			for _, marker := range []string{"POUF_LINUX_UNBIND_BEGIN", "POUF_LINUX_UNBIND_DONE", "POUF_LINUX_BIND_BEGIN", "POUF_LINUX_BIND_DONE", "POUF_LINUX_NET_REOPEN_CYCLE"} {
				want := []byte(fmt.Sprintf("%s %d", marker, cycle))
				index := bytes.Index(serial.Bytes()[last:], want)
				if index < 0 {
					t.Fatalf("Linux VMBus network stage %s for cycle %d missing or out of order:\n%s", marker, cycle, serial.Bytes())
				}
				last += index + len(want)
			}
		}
		t.Logf("Linux completed %d network channel reopens: opens=%d closes=%d reopens=%d metadata requests=%d", reopenCount, result.NetVSPOpens, result.NetVSPCloses, result.NetVSPReopens, result.Network.MetadataRequests)
	}

	if highRAM && (result.MemoryMiB != cfg.MemoryMiB || !bytes.Contains(serial.Bytes(), []byte(highMarker))) {
		t.Fatalf("Linux did not verify high RAM: %+v\n%s", result, serial.Bytes())
	}
	if ram4 && (!result.highRAMRead || !result.highRAMWrite) {
		t.Fatalf("VMBus plugin did not read and write high guest RAM: read=%v write=%v", result.highRAMRead, result.highRAMWrite)
	}
	t.Logf("Azure cloud-init completed with KVP device present; KVP negotiated=%v", result.KVPNegotiated)
}

type stopOnAzureBoot struct {
	output *bytes.Buffer
	cancel context.CancelFunc
}

func (w stopOnAzureBoot) Write(p []byte) (int, error) {
	n, err := w.output.Write(p)
	if bytes.Contains(w.output.Bytes(), []byte("Datasource DataSourceAzure")) {
		w.cancel()
	}
	return n, err
}

// TestAzureLinuxInitramfsDiagnostic captures guest state when the experimental
// SMP boot fails to discover its root disk. It requires a disposable raw cloud
// image and intentionally reaches a diagnostic shell rather than a full boot.
func TestAzureLinuxInitramfsDiagnostic(t *testing.T) {
	image := os.Getenv("POUF_TEST_MSVM_X64_INITRAMFS_IMAGE")
	if image == "" {
		t.Skip("set POUF_TEST_MSVM_X64_INITRAMFS_IMAGE and the x64 guest artifact paths")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	var serial bytes.Buffer
	cfg := Config{
		Image: image, Firmware: os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE"),
		QEMU: os.Getenv("POUF_PLUGIN_QEMU"), QEMUData: os.Getenv("POUF_PLUGIN_FIRMWARE"),
		Plugin: os.Getenv("POUF_PLUGIN_VMBUS_LIBRARY"), MemoryMiB: 2048,
		ExpectSerial: "POUF_INIT_DONE", Serial: stopOnAzureBoot{&serial, cancel}, ProvisioningMedia: true,
		SerialSteps: []SerialStep{{Trigger: "(initramfs)", Input: `echo POUF_INIT_BEGIN; uname -r; cat /proc/cmdline; cat /proc/modules; cat /proc/sys/kernel/modprobe; ls /lib/modules; ls /lib/modules/*; ls /lib/modules/*/kernel/drivers/hv; ls /lib/modules/*/modules.*; cat /sys/bus/acpi/devices/MSFT1000:00/modalias; ls /sys/bus/vmbus/devices; cat /proc/sys/kernel/modules_disabled; echo POUF_PROCESS_LIST; ps 2>&1; echo POUF_PROCESS_END; echo POUF_INTERRUPTS; cat /proc/interrupts; echo POUF_DMESG_BEFORE; dmesg | tail -n 50; echo POUF_DMESG_END; echo POUF_TRIGGER_BEGIN; udevadm trigger --subsystem-match=acpi --action=add 2>&1; echo POUF_TRIGGER_EXIT=$?; udevadm settle --timeout=10 2>&1; echo POUF_SETTLE_EXIT=$?; cat /proc/modules; echo POUF_TRIGGER_END; type modprobe; modprobe hv_vmbus 2>&1; echo POUF_INIT_PROBE_EXIT=$?; echo POUF_DMESG_AFTER; dmesg | tail -n 50; echo POUF_DMESG_END; ls /sys/bus/vmbus/devices; printf 'POUF_INIT_%s\n' DONE` + "\r"}},
	}
	cfg.smpProbe = true
	cfg.smpSharedRAM = true
	result, err := Run(ctx, cfg)
	if !result.SourceUnchanged {
		t.Fatalf("initramfs diagnostic source changed: %+v: %v", result, err)
	}
	if bytes.Contains(serial.Bytes(), []byte("Datasource DataSourceAzure")) && errors.Is(err, context.Canceled) {
		t.Skip("guest booted successfully without entering initramfs")
	}
	if !result.SerialMatched || result.SerialStepsSent != 1 {
		t.Fatalf("initramfs diagnostic: %+v: %v\n%s", result, err, serial.Bytes())
	}
	if err != nil {
		t.Fatalf("initramfs diagnostic: %+v: %v\n%s", result, err, serial.Bytes())
	}
	t.Logf("initramfs diagnostic output:\n%s", serial.Bytes())
}

func TestStopOnRestartFailureHandlesSplitSerialMarker(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var serial, extra bytes.Buffer
	writer := stopOnRestartFailure{output: io.MultiWriter(&serial, &extra), serial: &serial, cancel: cancel}
	if _, err := writer.Write([]byte("POUF_NET_RESTART_FA")); err != nil {
		t.Fatal(err)
	}
	if ctx.Err() != nil {
		t.Fatal("cancelled before the full failure marker")
	}
	if _, err := writer.Write([]byte("IL\r\n")); err != nil {
		t.Fatal(err)
	}
	if ctx.Err() == nil || serial.String() != extra.String() {
		t.Fatal("failure was not cancelled or serial output was lost")
	}
}

func TestARPTraceDropsEventsWithoutBlocking(t *testing.T) {
	trace := &arpTrace{events: make(chan network.ARPEvent, 1)}
	first := network.ARPEvent{Opcode: 1}
	trace.observe(first)
	trace.observe(network.ARPEvent{Opcode: 2})
	if got := <-trace.events; got != first || trace.dropped.Load() != 1 {
		t.Fatalf("unexpected bounded trace: event=%+v dropped=%d", got, trace.dropped.Load())
	}
}

func TestICMPTraceDropsEventsWithoutBlocking(t *testing.T) {
	trace := &icmpTrace{events: make(chan network.ICMPEchoEvent, 1)}
	first := network.ICMPEchoEvent{Type: 8, Identifier: 5}
	trace.observe(first)
	trace.observe(network.ICMPEchoEvent{Type: 0})
	if got := <-trace.events; got != first || trace.dropped.Load() != 1 {
		t.Fatalf("unexpected bounded trace: event=%+v dropped=%d", got, trace.dropped.Load())
	}
}
