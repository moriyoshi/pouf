// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime/pprof"
	"strconv"
	"strings"
	"testing"
	"time"

	"pouf/internal/image"
	"pouf/internal/report"
	"pouf/internal/testutil/efidisk"
)

// TestProviderBootMatrix boots a preconfigured disk to a serial login
// prompt. It verifies boot, not provider driver binding or provisioning.
func TestProviderBootMatrix(t *testing.T) {
	if profile := os.Getenv("POUF_BOOT_CPU_PROFILE"); profile != "" {
		f, err := os.Create(profile)
		if err != nil {
			t.Fatal(err)
		}
		if err := pprof.StartCPUProfile(f); err != nil {
			f.Close()
			t.Fatal(err)
		}
		defer func() { pprof.StopCPUProfile(); _ = f.Close() }()
	}
	path, guest, binary := os.Getenv("POUF_BOOT_IMAGE"), os.Getenv("POUF_BOOT_GUEST"), os.Getenv("POUF_BOOT_QEMU")
	if path == "" || guest == "" || binary == "" {
		t.Skip("set POUF_BOOT_IMAGE, POUF_BOOT_GUEST (linux or netbsd), and POUF_BOOT_QEMU")
	}
	if guest != "linux" && guest != "netbsd" {
		t.Fatalf("unsupported POUF_BOOT_GUEST %q", guest)
	}
	uefi := os.Getenv("POUF_BOOT_UEFI") == "1"
	allowGuestReboot := os.Getenv("POUF_BOOT_ALLOW_REBOOT") == "1"
	resizeReboot := os.Getenv("POUF_BOOT_REQUIRE_RESIZE_REBOOT") == "1"
	if resizeReboot && (!allowGuestReboot || guest != "netbsd") {
		t.Fatal("resize reboot probe requires NetBSD and POUF_BOOT_ALLOW_REBOOT=1")
	}
	arch := os.Getenv("POUF_BOOT_ARCH")
	if arch == "" {
		arch = "amd64"
	}
	if arch != "amd64" && arch != "arm64" {
		t.Fatalf("unsupported POUF_BOOT_ARCH %q", arch)
	}
	if arch == "arm64" && !uefi {
		t.Fatal("ARM64 boot matrix requires UEFI")
	}
	uefiCode, uefiVars := os.Getenv("POUF_BOOT_UEFI_CODE"), os.Getenv("POUF_BOOT_UEFI_VARS")
	if uefi {
		if uefiCode == "" || uefiVars == "" || os.Getenv("POUF_BOOT_HYPERV_TCG") == "1" || os.Getenv("POUF_BOOT_NITRO_HANDOFF") == "1" || os.Getenv("POUF_BOOT_NETBSD_LIVE") == "1" {
			t.Fatal("UEFI boot requires code and variable templates and a serial-configured guest without BIOS test wrappers")
		}
		for _, file := range []string{uefiCode, uefiVars} {
			digest, err := image.Digest(context.Background(), file)
			if err != nil {
				t.Fatalf("digest UEFI firmware: %v", err)
			}
			t.Cleanup(func() {
				after, err := image.Digest(context.Background(), file)
				if err != nil || after != digest {
					t.Errorf("UEFI source %s changed: digest=%s error=%v", file, after, err)
				}
			})
		}
	} else if uefiCode != "" || uefiVars != "" {
		t.Fatal("UEFI firmware paths require POUF_BOOT_UEFI=1")
	}
	if os.Getenv("POUF_BOOT_NITRO_KEEP_LINT0") == "1" && os.Getenv("POUF_BOOT_NITRO_HANDOFF") != "1" {
		t.Fatal("LINT0 diagnostic requires the Nitro handoff test")
	}
	hypervTCG := os.Getenv("POUF_BOOT_HYPERV_TCG") == "1"
	if hypervTCG {
		realBinary, err := filepath.Abs(binary)
		if err != nil {
			t.Fatal(err)
		}
		binary, err = filepath.Abs("testdata/hyperv_boot_qemu.py")
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("POUF_BOOT_HYPERV_QEMU", realBinary)
	}
	if os.Getenv("POUF_BOOT_NITRO_HANDOFF") == "1" {
		if hypervTCG || os.Getenv("POUF_BOOT_PROFILE") != "ec2" {
			t.Fatal("Nitro handoff test requires the EC2 profile without the Hyper-V wrapper")
		}
		realBinary, err := filepath.Abs(binary)
		if err != nil {
			t.Fatal(err)
		}
		binary, err = filepath.Abs("testdata/nitro_handoff_qemu.py")
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("POUF_BOOT_NITRO_QEMU", realBinary)
	}
	if guest == "netbsd" && os.Getenv("POUF_BOOT_NETBSD_LIVE") == "1" {
		realBinary, err := filepath.Abs(binary)
		if err != nil {
			t.Fatal(err)
		}
		binary, err = filepath.Abs("testdata/netbsd_boot_console.py")
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("POUF_BOOT_REAL_QEMU", realBinary)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	info, err := image.Inspect(ctx, path)
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	profiles := []struct{ profile, root, nic string }{
		{"ec2", "nitro-ebs", "ena"},
		{"gce", "virtio", "gvnic"},
		{"azure", "virtio", "virtio"},
	}
	filter := os.Getenv("POUF_BOOT_PROFILE")
	if filter != "" && filter != "ec2" && filter != "gce" && filter != "azure" {
		t.Fatalf("unsupported POUF_BOOT_PROFILE %q", filter)
	}
	login := regexp.MustCompile(`(?m)^[^\r\n]{0,80}login: ?`)
	rootShell := os.Getenv("POUF_BOOT_NETBSD_ROOT_SHELL") == "1"
	discovery := os.Getenv("POUF_BOOT_NETBSD_HYPERV_DISCOVERY") == "1"
	enaCycle := os.Getenv("POUF_BOOT_NETBSD_ENA_CYCLE") == "1"
	nitroSMP := os.Getenv("POUF_BOOT_NETBSD_NITRO_SMP") == "1"
	if nitroSMP && (!enaCycle || os.Getenv("POUF_BOOT_NITRO_HANDOFF") != "1") {
		t.Fatal("Nitro SMP check requires the ENA cycle and BIOS handoff diagnostics")
	}
	enaJumbo := os.Getenv("POUF_BOOT_NETBSD_ENA_JUMBO") == "1"
	enaTCP := os.Getenv("POUF_BOOT_NETBSD_ENA_TCP") == "1"
	enaKeepAlive := os.Getenv("POUF_BOOT_NETBSD_ENA_KEEPALIVE") == "1"
	if enaKeepAlive {
		if enaCycle || enaJumbo || enaTCP {
			t.Fatal("ENA keepalive probe must run without other ENA workloads")
		}
		t.Setenv("POUF_ENA_TRACE_KEEPALIVE", "1")
	}
	gceMetadata := os.Getenv("POUF_BOOT_NETBSD_GCE_METADATA") == "1"
	azureMetadata := os.Getenv("POUF_BOOT_NETBSD_AZURE_METADATA") == "1"
	kernelConfig := os.Getenv("POUF_BOOT_NETBSD_KERNEL_CONFIG") == "1"
	gvnicProbe := os.Getenv("POUF_BOOT_NETBSD_GVNIC_PROBE") == "1"
	gceSustained := os.Getenv("POUF_BOOT_NETBSD_GCE_SUSTAINED") == "1"
	gceNVMeReset := os.Getenv("POUF_BOOT_NETBSD_GCE_NVME_RESET") == "1"
	gceReset := gceNVMeReset || os.Getenv("POUF_BOOT_NETBSD_GCE_RESET") == "1"
	gceRootSelected := os.Getenv("POUF_BOOT_ROOT_DEVICE") == "gce-pd" || os.Getenv("POUF_BOOT_ROOT_DEVICE") == "gce-nvme-vfio" || os.Getenv("POUF_BOOT_PROVIDER_HARDWARE") == "1" && os.Getenv("POUF_BOOT_ROOT_DEVICE") == ""
	if gceMetadata && (!rootShell || guest != "netbsd" || filter != "gce" || hypervTCG || !gceRootSelected || os.Getenv("POUF_BOOT_NETWORK_DEVICE") != "virtio") {
		t.Fatal("NetBSD GCE metadata probe requires the GCE profile, root shell, GCE persistent disk and virtio network")
	}
	azureRoot := os.Getenv("POUF_BOOT_ROOT_DEVICE")
	if azureMetadata && (!rootShell || guest != "netbsd" || filter != "azure" || hypervTCG || (azureRoot != "nvme" && azureRoot != "azure-nvme") || os.Getenv("POUF_BOOT_NETWORK_DEVICE") != "virtio") {
		t.Fatal("NetBSD Azure metadata probe requires root shell, Azure profile, NVMe and virtio network")
	}
	if kernelConfig && (!rootShell || guest != "netbsd" || arch != "arm64" || filter != "azure" || hypervTCG || azureMetadata) {
		t.Fatal("NetBSD kernel configuration probe requires an ARM64 Azure root shell without another serial workload")
	}
	if gvnicProbe && (!rootShell || guest != "netbsd" || filter != "gce" || hypervTCG || gceMetadata || kernelConfig || discovery) {
		t.Fatal("NetBSD gVNIC probe requires a GCE root shell without another serial workload")
	}
	if gceSustained && (!gceMetadata || enaKeepAlive) {
		t.Fatal("NetBSD GCE sustained check requires the GCE metadata probe")
	}
	if gceNVMeReset && (!gceMetadata || gceSustained || !allowGuestReboot || os.Getenv("POUF_BOOT_ROOT_DEVICE") != "gce-nvme-vfio") {
		t.Fatal("NetBSD GCE NVMe reset check requires GCE metadata, reboot continuation and the independent GCE NVMe disk")
	}
	if gceReset && (!gceMetadata || gceSustained || !allowGuestReboot) {
		t.Fatal("NetBSD GCE reset check requires GCE metadata and reboot continuation")
	}
	if (enaCycle || enaJumbo || enaTCP || enaKeepAlive) && (!rootShell || guest != "netbsd" || filter != "ec2" || hypervTCG || discovery || enaCycle && enaJumbo || enaCycle && enaTCP) {
		t.Fatal("NetBSD ENA probes require the EC2 profile, live-image root shell and Nitro QEMU; the cycle probe cannot be combined with jumbo or TCP")
	}
	vmbusProbe := os.Getenv("POUF_BOOT_NETBSD_VMBUS_AUTOEOI_PROBE") == "1"
	vmbusPlugin := os.Getenv("POUF_BOOT_NETBSD_VMBUS_PLUGIN_PROBE") == "1"
	linuxVMBus := os.Getenv("POUF_BOOT_LINUX_VMBUS_PLUGIN_PROBE") == "1"
	idlePump := os.Getenv("POUF_BOOT_HYPERV_IDLE_PUMP") == "1"
	x2apic := os.Getenv("POUF_BOOT_HYPERV_X2APIC") == "1"
	if x2apic && !linuxVMBus {
		t.Fatal("x2APIC experiment requires the Linux VMBus plugin probe")
	}
	linuxVMBusIO := os.Getenv("POUF_BOOT_LINUX_VMBUS_IO_PROBE") == "1"
	linuxVMBusRoot := os.Getenv("POUF_BOOT_LINUX_VMBUS_ROOT_PROBE") == "1"
	arm64VMBusRoot := os.Getenv("POUF_ARM64_HVC_ROOT_PROBE") == "1"
	arm64EFIOnlyRoot := os.Getenv("POUF_ARM64_HVC_EFI_ONLY_ROOT") == "1"
	arm64VMBusNet := os.Getenv("POUF_ARM64_HVC_NET") == "1"
	arm64AsyncNet := os.Getenv("POUF_ARM64_HVC_ASYNC_NET") == "1"
	arm64DelayedNet := os.Getenv("POUF_ARM64_HVC_DELAYED_PROBE") == "1"
	arm64KVP := os.Getenv("POUF_ARM64_HVC_KVP") == "1"
	arm64KVPGuestDiag := os.Getenv("POUF_ARM64_HVC_KVP_GUEST_DIAG") == "1"
	arm64KVPExchange := os.Getenv("POUF_ARM64_HVC_KVP_EXCHANGE") == "1"
	arm64MicrosoftIdentity := os.Getenv("POUF_ARM64_HVC_EXPECT_MICROSOFT_VIRT") == "1"
	arm64KVPNegotiated := os.Getenv("POUF_ARM64_HVC_EXPECT_KVP_NEGOTIATED") == "1"
	if arm64VMBusRoot && (arch != "arm64" || guest != "linux" || filter != "azure" || hypervTCG || linuxVMBus || os.Getenv("POUF_ARM64_HVC_BOOT_PLUGIN") == "" || os.Getenv("POUF_ARM64_HVC_BOOT_ACPI") != "1" || os.Getenv("POUF_ARM64_HVC_FADT") != "1" || os.Getenv("POUF_ARM64_HVC_SMCCC11") != "1" || os.Getenv("POUF_ARM64_HVC_DRIVER_DIAG") == "1" || os.Getenv("POUF_ARM64_HVC_TEST_DISK") != "") {
		t.Fatal("ARM64 synthetic root probe requires the Azure Linux HVC, ACPI, FADT and SMCCC diagnostics without another disk or guest diagnostic")
	}
	if arm64EFIOnlyRoot && (arm64VMBusRoot || arch != "arm64" || guest != "linux" || filter != "azure" || hypervTCG || os.Getenv("POUF_ARM64_HVC_BOOT_PLUGIN") == "" || os.Getenv("POUF_ARM64_HVC_BOOT_ACPI") != "1" || os.Getenv("POUF_ARM64_HVC_FADT") != "1" || os.Getenv("POUF_ARM64_HVC_SMCCC11") != "1" || os.Getenv("POUF_ARM64_HVC_DRIVER_DIAG") == "1" || os.Getenv("POUF_ARM64_HVC_TEST_DISK") == "") {
		t.Fatal("ARM64 EFI-only root probe requires an EFI boot image and a separate disposable synthetic root disk")
	}
	if arm64VMBusNet && (!(arm64VMBusRoot || arm64EFIOnlyRoot) || os.Getenv("POUF_BOOT_OFFLINE") == "1" || os.Getenv("POUF_BOOT_NETWORK_DEVICE") != "virtio") {
		t.Fatal("ARM64 NetVSP diagnostic requires the synthetic root probe and the diagnostic virtio network placeholder")
	}
	if (arm64AsyncNet && !arm64VMBusNet) || ((arm64DelayedNet || arm64KVP) && !arm64AsyncNet) || (arm64AsyncNet && os.Getenv("POUF_ARM64_HVC_BOOT_LOG") == "") {
		t.Fatal("ARM64 asynchronous network probe requires NetVSP and a diagnostic log; delayed and KVP probes require asynchronous networking")
	}
	if arm64KVPGuestDiag && (!arm64KVP || !arm64EFIOnlyRoot) {
		t.Fatal("ARM64 KVP guest diagnostic requires the EFI-only synthetic root and KVP probes")
	}
	if arm64KVPExchange && !arm64KVPGuestDiag {
		t.Fatal("ARM64 KVP exchange requires the guest KVP diagnostic")
	}
	if arm64MicrosoftIdentity && !arm64KVPGuestDiag {
		t.Fatal("ARM64 Microsoft virtualization assertion requires the KVP guest diagnostic")
	}
	if arm64KVPNegotiated && !arm64KVP {
		t.Fatal("ARM64 KVP negotiation assertion requires the KVP probe")
	}
	if linuxVMBusIO && !linuxVMBus {
		t.Fatal("Linux VMBus I/O probe requires the Linux VMBus plugin probe")
	}
	if linuxVMBusRoot && (!linuxVMBus || linuxVMBusIO) {
		t.Fatal("Linux VMBus root probe requires the plugin probe without the scratch I/O probe")
	}
	var linuxScratch string
	var linuxPatternDigest [32]byte
	var linuxRootPartUUID string
	if arm64EFIOnlyRoot {
		if info.Format != "raw" {
			t.Fatal("EFI-only boot image must be raw")
		}
		boot, err := os.Open(info.Path)
		if err != nil {
			t.Fatal(err)
		}
		err = image.ValidateEFIOnlyGPT(boot, info.VirtualSize)
		_ = boot.Close()
		if err != nil {
			t.Fatalf("boot image must contain only one GPT EFI partition: %v", err)
		}
		bootStat, bootErr := os.Stat(info.Path)
		rootStat, rootErr := os.Stat(os.Getenv("POUF_ARM64_HVC_TEST_DISK"))
		if bootErr != nil || rootErr != nil || os.SameFile(bootStat, rootStat) {
			t.Fatal("EFI boot image and synthetic root disk must be separate files")
		}
		output, err := exec.Command("sfdisk", "--part-uuid", os.Getenv("POUF_ARM64_HVC_TEST_DISK"), "1").CombinedOutput()
		if err != nil || strings.TrimSpace(string(output)) == "" {
			t.Fatalf("read synthetic root PARTUUID: %v: %s", err, output)
		}
		linuxRootPartUUID = strings.ToLower(strings.TrimSpace(string(output)))
	}
	if linuxVMBus || arm64VMBusRoot {
		if linuxVMBus && (guest != "linux" || !hypervTCG || filter != "azure" || vmbusPlugin || os.Getenv("POUF_PLUGIN_VMBUS_ARCHIVE") == "" || os.Getenv("POUF_PLUGIN_VMBUS_HEADER") == "" || os.Getenv("POUF_BOOT_HYPERV_FIRMWARE") == "") {
			t.Fatal("Linux VMBus probe requires Linux Azure, Hyper-V TCG, archive, header and firmware")
		}
		if linuxVMBusRoot || arm64VMBusRoot {
			original := info
			t.Cleanup(func() {
				digest, err := image.Digest(context.Background(), original.Path)
				if err != nil || !strings.EqualFold(digest, original.SHA256) {
					t.Errorf("original Linux image changed: digest=%s error=%v", digest, err)
				}
			})
			dir := t.TempDir()
			rootPath := filepath.Join(dir, "stor-root.raw")
			bootPath := filepath.Join(dir, "virtio-boot.raw")
			convertCtx, stop := context.WithTimeout(context.Background(), 3*time.Minute)
			defer stop()
			for _, dest := range []string{rootPath, bootPath} {
				cmd := exec.CommandContext(convertCtx, "qemu-img", "convert", "-f", original.Format, "-O", "raw", "--", original.Path, dest)
				if output, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("prepare disposable Linux disk: %v: %s", err, output)
				}
			}
			compare := exec.CommandContext(convertCtx, "qemu-img", "compare", "-f", original.Format, "-F", "raw", "--", original.Path, rootPath)
			if output, err := compare.CombinedOutput(); err != nil {
				t.Fatalf("verify disposable StorVSP root copy: %v: %s", err, output)
			}
			partUUID := func(disk string) string {
				t.Helper()
				output, err := exec.Command("sfdisk", "--part-uuid", disk, "1").CombinedOutput()
				if err != nil {
					t.Fatalf("read partition UUID: %v: %s", err, output)
				}
				return strings.ToLower(strings.TrimSpace(string(output)))
			}
			linuxRootPartUUID = partUUID(rootPath)
			if linuxRootPartUUID == "" || linuxRootPartUUID != partUUID(bootPath) {
				t.Fatal("disposable disks do not have the same initial partition UUID")
			}
			if output, err := exec.Command("sgdisk", "--partition-guid=1:R", bootPath).CombinedOutput(); err != nil {
				t.Fatalf("disambiguate boot disk: %v: %s", err, output)
			}
			if partUUID(bootPath) == linuxRootPartUUID {
				t.Fatal("boot and StorVSP root partition UUIDs still match")
			}
			info, err = image.Inspect(convertCtx, bootPath)
			if err != nil {
				t.Fatal(err)
			}
			if arm64VMBusRoot {
				t.Setenv("POUF_ARM64_HVC_TEST_DISK", rootPath)
			} else {
				t.Setenv("POUF_BOOT_HYPERV_DISK", rootPath)
			}
		} else {
			scratch := filepath.Join(t.TempDir(), "linux-stor-test.raw")
			linuxScratch = scratch
			f, err := os.OpenFile(scratch, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.Truncate(8 << 20); err != nil {
				f.Close()
				t.Fatal(err)
			}
			if linuxVMBusIO {
				pattern := make([]byte, 512)
				for i := range pattern {
					pattern[i] = byte(i*37 + 11)
				}
				linuxPatternDigest = sha256.Sum256(pattern)
				if _, err := f.WriteAt(pattern, 16*512); err != nil {
					f.Close()
					t.Fatal(err)
				}
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			t.Setenv("POUF_BOOT_HYPERV_DISK", scratch)
		}
		if linuxVMBus {
			t.Setenv("POUF_BOOT_HYPERV_NET", "1")
			if x2apic {
				t.Setenv("POUF_BOOT_HYPERV_FORCE_XAPIC", "0")
			} else {
				t.Setenv("POUF_BOOT_HYPERV_FORCE_XAPIC", "1")
			}
		}
	}
	vmbusNet := os.Getenv("POUF_BOOT_NETBSD_VMBUS_NET_PROBE") == "1"
	vmbusDisk := os.Getenv("POUF_BOOT_NETBSD_VMBUS_DISK_PROBE") == "1"
	vmbusRoot := os.Getenv("POUF_BOOT_NETBSD_VMBUS_ROOT_PROBE") == "1"
	storRoot := os.Getenv("POUF_BOOT_NETBSD_VMBUS_ROOT_DEVICE")
	if storRoot == "" {
		storRoot = "sd0a"
	}
	if !regexp.MustCompile(`^(sd0[a-p]|dk[0-9]+)$`).MatchString(storRoot) || !vmbusRoot && os.Getenv("POUF_BOOT_NETBSD_VMBUS_ROOT_DEVICE") != "" {
		t.Fatal("VMBus root device must be an sd0 partition or dk wedge and requires the VMBus root probe")
	}
	if idlePump && !linuxVMBus {
		t.Fatal("idle pump diagnostic requires the Linux VMBus plugin probe")
	}
	if vmbusRoot && (!vmbusPlugin || !vmbusNet || vmbusDisk || rootShell || discovery) {
		t.Fatal("VMBus root probe requires plugin and NetVSP, without the scratch disk or shell/discovery probes")
	}
	if vmbusRoot {
		if info.Format != "raw" {
			t.Fatal("VMBus root probe requires a raw image")
		}
		t.Setenv("POUF_BOOT_NETBSD_ASK_ROOT", "1")
		copyPath := filepath.Join(t.TempDir(), "stor-root.raw")
		source, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		target, err := os.OpenFile(copyPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			source.Close()
			t.Fatal(err)
		}
		hasher := sha256.New()
		copied, copyErr := io.Copy(io.MultiWriter(target, hasher), source)
		closeSource, closeTarget := source.Close(), target.Close()
		if copyErr != nil || closeSource != nil || closeTarget != nil {
			t.Fatalf("copy disposable root: %v %v %v", copyErr, closeSource, closeTarget)
		}
		if copied != info.VirtualSize || fmt.Sprintf("%x", hasher.Sum(nil)) != info.SHA256 {
			t.Fatal("disposable root copy does not match the inspected source")
		}
		t.Log("disposable StorVSP root copy matches the inspected source SHA-256")
		t.Setenv("POUF_BOOT_HYPERV_DISK", copyPath)
	}
	if vmbusDisk && !vmbusPlugin {
		t.Fatal("VMBus disk probe requires the VMBus plugin probe")
	}
	var diskPath string
	var diskDigest [32]byte
	if vmbusDisk {
		diskPath = filepath.Join(t.TempDir(), "stor-test.raw")
		disk, err := os.OpenFile(diskPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		pattern := make([]byte, 512)
		for i := range pattern {
			pattern[i] = byte(i*37 + 11)
		}
		diskDigest = sha256.Sum256(pattern)
		if err := disk.Truncate(8 << 20); err != nil {
			t.Fatal(err)
		}
		if _, err := disk.WriteAt(pattern, 16*512); err != nil {
			t.Fatal(err)
		}
		if err := disk.Close(); err != nil {
			t.Fatal(err)
		}
		t.Setenv("POUF_BOOT_HYPERV_DISK", diskPath)
	}
	if vmbusNet && !vmbusPlugin {
		t.Fatal("VMBus network probe requires the VMBus plugin probe")
	}
	if vmbusNet {
		t.Setenv("POUF_BOOT_HYPERV_NET", "1")
	}
	if vmbusPlugin && (guest != "netbsd" || !hypervTCG || os.Getenv("POUF_BOOT_NETBSD_LIVE") != "1" || filter != "azure" || (!vmbusRoot && (!rootShell || !discovery)) || os.Getenv("POUF_PLUGIN_VMBUS_ARCHIVE") == "" || os.Getenv("POUF_PLUGIN_VMBUS_HEADER") == "" || os.Getenv("POUF_BOOT_HYPERV_FIRMWARE") == "") {
		t.Fatal("VMBus plugin probe requires NetBSD live Azure, Hyper-V TCG, root/discovery or VMBus-root mode, archive, header and firmware")
	}
	if vmbusProbe {
		if guest != "netbsd" || !hypervTCG || os.Getenv("POUF_BOOT_NETBSD_LIVE") != "1" || os.Getenv("POUF_BOOT_PROFILE") != "azure" || rootShell || discovery {
			t.Fatal("VMBus AutoEOI probe requires the NetBSD live image, Azure profile and Hyper-V TCG without the root shell probe")
		}
	}
	if vmbusPlugin || linuxVMBus {
		cc := os.Getenv("CC")
		if cc == "" {
			cc = "cc"
		}
		plugin := filepath.Join(t.TempDir(), "vmbus-probe.so")
		archive, header := os.Getenv("POUF_PLUGIN_VMBUS_ARCHIVE"), os.Getenv("POUF_PLUGIN_VMBUS_HEADER")
		build := exec.Command(cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
			"-I"+filepath.Dir(header), "-I../../cmd/pouf-vmbus-qemu", "-o", plugin,
			"testdata/tcg_plugin_vmbus_probe.c", "-Wl,--whole-archive", archive,
			"-Wl,--no-whole-archive", "-pthread", "-ldl", "-lm")
		if output, err := build.CombinedOutput(); err != nil {
			t.Fatalf("compile VMBus probe: %v\n%s", err, output)
		}
		t.Setenv("POUF_BOOT_HYPERV_PLUGIN", plugin)
	}
	if vmbusProbe || vmbusPlugin || linuxVMBus {
		// Test-only SSDT AML: Scope(\_SB_) { Device(VMB0) {
		// Name(_HID, "VMBUS"); Name(_STA, 0x0f) } }. The table only
		// describes the node; a separate experimental backend supplies the
		// service. It must never be used as a normal boot profile.
		aml := []byte{0x10, 0x20, 0x5c, 0x5f, 0x53, 0x42, 0x5f, 0x5b, 0x82, 0x18, 0x56, 0x4d, 0x42, 0x30, 0x08, 0x5f, 0x48, 0x49, 0x44, 0x0d, 0x56, 0x4d, 0x42, 0x55, 0x53, 0x00, 0x08, 0x5f, 0x53, 0x54, 0x41, 0x0a, 0x0f}
		acpiPath := filepath.Join(t.TempDir(), "vmbus-test.aml")
		if err := os.WriteFile(acpiPath, aml, 0600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("POUF_BOOT_HYPERV_TEST_ACPI", acpiPath)
	}
	if discovery && (!rootShell || !hypervTCG || os.Getenv("POUF_BOOT_PROFILE") != "azure") {
		t.Fatal("NetBSD Hyper-V discovery requires the Azure profile, Hyper-V TCG and root shell probes")
	}
	if rootShell {
		if guest != "netbsd" || (os.Getenv("POUF_BOOT_NETBSD_LIVE") != "1" && !uefi) {
			t.Fatal("root shell probe requires the NetBSD live image bootstrap or a serial-configured UEFI guest")
		}
		login = regexp.MustCompile(`(?m)^[a-zA-Z0-9._-]*# `)
	}
	for _, profile := range profiles {
		if filter != "" && profile.profile != filter {
			continue
		}
		t.Run(profile.profile, func(t *testing.T) {
			timeout := 5 * time.Minute
			if raw := os.Getenv("POUF_BOOT_TIMEOUT"); raw != "" {
				var err error
				timeout, err = time.ParseDuration(raw)
				if err != nil || timeout <= 0 || timeout > 30*time.Minute {
					t.Fatal("POUF_BOOT_TIMEOUT must be a positive duration no longer than 30 minutes")
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			cfg := Config{Arch: arch, Boot: "bios", Accel: "tcg", MemoryMiB: 1024, CPUs: 2, AllowGuestReboot: allowGuestReboot, GCENVMeCoherentDMA: os.Getenv("POUF_BOOT_GCE_COHERENT_DMA") == "1",
				Profile: profile.profile, RootDevice: profile.root, NetworkDevice: profile.nic, QEMUBinary: binary}
			if os.Getenv("POUF_ARM64_HVC_BOOT_PLUGIN") != "" {
				if arch != "arm64" || guest != "linux" || hypervTCG {
					t.Fatal("ARM64 HVC guest diagnostic requires Linux ARM64 without the x86 Hyper-V wrapper")
				}
				cfg.CPUs = 1
				if os.Getenv("POUF_ARM64_HVC_BOOT_ACPI") == "1" {
					dir := t.TempDir()
					object, binary := filepath.Join(dir, "installer.o"), filepath.Join(dir, "installer.bin")
					assembler := []string{"-o", object, "testdata/arm64_install_vmbus_acpi.S"}
					if os.Getenv("POUF_ARM64_HVC_FADT") == "1" {
						assembler = append([]string{"--defsym", "POUF_FADT_HV=1"}, assembler...)
					}
					for _, cmd := range []*exec.Cmd{
						exec.Command("as", assembler...),
						exec.Command("objcopy", "-O", "binary", "-j", ".text", object, binary),
					} {
						if out, err := cmd.CombinedOutput(); err != nil {
							t.Fatalf("build ARM64 ACPI installer: %v\n%s", err, out)
						}
					}
					program, err := os.ReadFile(binary)
					if err != nil || len(program) == 0 || len(program) > 1536 {
						t.Fatalf("invalid ARM64 ACPI installer: size=%d error=%v", len(program), err)
					}
					image := filepath.Join(dir, "installer.raw")
					if err := os.WriteFile(image, efidisk.BootDiskARM64(program), 0600); err != nil {
						t.Fatal(err)
					}
					t.Setenv("POUF_ARM64_HVC_INSTALL_DISK", image)
				}
			}
			if size := os.Getenv("POUF_BOOT_DISK_MIB"); size != "" {
				cfg.DiskSizeMiB, err = strconv.Atoi(size)
				if err != nil || cfg.DiskSizeMiB <= 0 {
					t.Fatal("POUF_BOOT_DISK_MIB must be a positive integer")
				}
			}
			cfg.VerifyGuestNetwork = os.Getenv("POUF_BOOT_VERIFY_NETWORK") == "1"
			if uefi {
				cfg.Boot, cfg.FirmwareCode, cfg.FirmwareVars = "uefi", uefiCode, uefiVars
			}
			if os.Getenv("POUF_BOOT_OFFLINE") == "1" {
				if os.Getenv("POUF_BOOT_PROVIDER_HARDWARE") != "1" {
					t.Fatal("offline provider disk probe requires provider hardware")
				}
				cfg.Network = "none"
			}
			if os.Getenv("POUF_BOOT_PROVIDER_HARDWARE") == "1" {
				nicOverride := os.Getenv("POUF_BOOT_NETWORK_DEVICE")
				validNIC := nicOverride == "" || profile.profile == "gce" && nicOverride == "virtio" || profile.profile == "ec2" && nicOverride == "ena-vfio"
				if (profile.profile != "ec2" && profile.profile != "gce") || os.Getenv("POUF_BOOT_ROOT_DEVICE") != "" || !validNIC {
					t.Fatal("provider hardware probe accepts GCE virtio or EC2 ena-vfio network overrides")
				}
				cfg.ProviderHardware, cfg.RootDevice, cfg.NetworkDevice = true, "", nicOverride
				var err error
				cfg, err = cfg.Normalize()
				if err != nil {
					t.Fatal(err)
				}
			}
			if hypervTCG {
				cfg.CPUs = 1
			}
			if override := os.Getenv("POUF_BOOT_ROOT_DEVICE"); override != "" {
				cfg.RootDevice = override
			}
			if override := os.Getenv("POUF_BOOT_NETWORK_DEVICE"); override != "" {
				cfg.NetworkDevice = override
			}
			if (linuxVMBusIO || linuxVMBusRoot || arm64VMBusRoot || arm64EFIOnlyRoot) && cfg.RootDevice != "virtio" {
				t.Fatal("Linux VMBus disk probes require a virtio boot disk so /dev/sda is the StorVSP disk")
			}
			if (enaCycle || enaJumbo || enaTCP || enaKeepAlive) && cfg.NetworkDevice != "ena" && cfg.NetworkDevice != "ena-vfio" {
				t.Fatal("NetBSD ENA probe requires the ENA network device")
			}
			if gvnicProbe && cfg.NetworkDevice != "gvnic" && cfg.NetworkDevice != "gvnic-vfio" {
				t.Fatal("NetBSD gVNIC probe requires a gVNIC network device")
			}
			if os.Getenv("POUF_BOOT_NETBSD_NVME_ROOT") == "1" && (guest != "netbsd" || (cfg.RootDevice != "nvme" && cfg.RootDevice != "azure-nvme" && cfg.RootDevice != "gce-nvme-vfio")) {
				t.Fatal("NVMe root probe requires NetBSD and an NVMe root device")
			}
			opts := RunOptions{Image: info, Config: cfg, OutputRoot: t.TempDir(), ExpectSerial: login}
			if arm64KVPGuestDiag {
				script, err := os.ReadFile("testdata/arm64_kvp_guest_diag.sh")
				if err != nil {
					t.Fatal(err)
				}
				command := "printf %s " + base64.StdEncoding.EncodeToString(script) + " | base64 -d | sh"
				if arm64KVPExchange {
					command = "printf %s " + base64.StdEncoding.EncodeToString(script) + " | base64 -d | POUF_KVP_EXCHANGE=1 sh"
				}
				opts.AzureMetadata.UserData = []byte("#cloud-config\nbootcmd:\n  - [sh, -c, " + strconv.Quote(command) + "]\n")
				opts.ExpectSerial = regexp.MustCompile(`POUF_KVP_DIAG_DONE`)
			}
			if os.Getenv("POUF_ARM64_HVC_DRIVER_DIAG") == "1" {
				if arch != "arm64" || guest != "linux" || os.Getenv("POUF_ARM64_HVC_BOOT_PLUGIN") == "" {
					t.Fatal("ARM64 VMBus driver diagnostic requires Linux ARM64 and the HVC boot plugin")
				}
				opts.ExpectSerial = regexp.MustCompile(`POUF_ARM64_HV_DIAG_DONE`)
			}
			if linuxVMBusIO {
				zeroDigest := sha256.Sum256(make([]byte, 512))
				// Only the synthetic secondary SCSI disk is written. The boot
				// image is still protected by the runner's disposable overlay.
				script := fmt.Sprintf(`if test -b /dev/sda && dd if=/dev/sda of=/tmp/pouf-stor-before bs=512 skip=16 count=1 2>/dev/null && [ "$(sha256sum /tmp/pouf-stor-before | cut -d' ' -f1)" = %x ] && dd if=/dev/zero of=/dev/sda bs=512 seek=16 count=1 conv=notrunc,fsync 2>/dev/null && dd if=/dev/sda of=/tmp/pouf-stor-after bs=512 skip=16 count=1 iflag=direct 2>/dev/null && [ "$(sha256sum /tmp/pouf-stor-after | cut -d' ' -f1)" = %x ]; then echo POUF_LINUX_STOR_OK > /dev/console; else echo POUF_LINUX_STOR_FAIL > /dev/console; fi`, linuxPatternDigest, zeroDigest)
				opts.AzureMetadata.UserData = []byte("#cloud-config\npackage_update: false\npackage_upgrade: false\nruncmd:\n  - [sh, -c, " + strconv.Quote(script) + "]\n")
				opts.ExpectSerial = regexp.MustCompile(`POUF_LINUX_STOR_(OK|FAIL)`)
			}
			if linuxVMBusRoot {
				script := `if test -b /dev/sda1 && rootdev=$(findmnt -n -o MAJ:MIN /) && partdev=$(lsblk -dn -o MAJ:MIN /dev/sda1) && [ -n "$rootdev" ] && [ "$rootdev" = "$partdev" ]; then echo POUF_LINUX_ROOT_OK > /dev/console; else echo POUF_LINUX_ROOT_FAIL > /dev/console; fi`
				if idlePump {
					script = "sleep 3; " + script
				}
				opts.AzureMetadata.UserData = []byte("#cloud-config\npackage_update: false\npackage_upgrade: false\nruncmd:\n  - [sh, -c, " + strconv.Quote(script) + "]\n")
				opts.ExpectSerial = regexp.MustCompile(`POUF_LINUX_ROOT_(OK|FAIL)`)
			}
			if rootShell {
				opts.SerialSendAfter, opts.SerialSend = "login:", "root\r"
			}
			if vmbusRoot {
				opts.SerialSteps = []SerialStep{
					{Trigger: "root device", Input: storRoot + "\r\r\r\r"},
					{Trigger: "login:", Input: "root\r" + `if ping -c 1 -s 1400 10.0.2.2 && ftp -q 10 -H 'Metadata: true' -o /tmp/pouf-vmid 'http://169.254.169.254/metadata/instance/compute/vmId?api-version=2021-08-01&format=text' && grep -Eq '^[0-9a-fA-F-]{36}$' /tmp/pouf-vmid; then printf 'POUF_ROOT_HVN_%s\n' OK; else printf 'POUF_ROOT_HVN_%s\n' FAIL; fi` + "\r"},
				}
				opts.ExpectSerial = regexp.MustCompile(`POUF_ROOT_HVN_(OK|FAIL)`)
			}
			if enaCycle {
				// Wait for each guest command to finish before sending the next;
				// a single login/command burst can overflow the serial input.
				command := `if ping -c 2 -s 1400 10.0.2.2 && ifconfig ena0 down && ifconfig ena0 up; then i=0; while [ "$i" -lt 20 ]; do if ifconfig ena0 | grep 'inet 10.0.2.15/' | grep -qv TENTATIVE; then break; fi; sleep 1; i=$((i+1)); done; ifconfig ena0; netstat -rn -f inet; if ping -c 2 -s 1400 10.0.2.2; then printf 'POUF_ENA_%s\n' OK; else printf 'POUF_ENA_%s\n' FAIL; fi; else printf 'POUF_ENA_%s\n' FAIL; fi` + "\r"
				opts.SerialSendAfter, opts.SerialSend = "", ""
				opts.SerialSteps = []SerialStep{{Trigger: "login:", Input: "root\r"}}
				if nitroSMP {
					opts.SerialSteps = append(opts.SerialSteps,
						SerialStep{Trigger: "# ", Input: `if [ "$(sysctl -n hw.ncpuonline)" = 2 ]; then printf 'POUF_SMP_%s\n' OK; else printf 'POUF_SMP_%s\n' FAIL; fi; printf 'POUF_SMP_%s\n' DONE` + "\r"},
						SerialStep{Trigger: "POUF_SMP_DONE", Input: command})
				} else {
					opts.SerialSteps = append(opts.SerialSteps, SerialStep{Trigger: "# ", Input: command})
				}
				opts.ExpectSerial = regexp.MustCompile(`POUF_ENA_(OK|FAIL)`)
			}
			if enaJumbo {
				opts.SerialSend += `if ifconfig ena0 mtu 9000 && ping -D -c 2 -s 8972 10.0.2.2; then printf 'POUF_JUMBO_%s\n' OK; else printf 'POUF_JUMBO_%s\n' FAIL; fi` + "\r"
				opts.ExpectSerial = regexp.MustCompile(`POUF_JUMBO_(OK|FAIL)`)
			}
			if enaTCP {
				// A harmless shell script near the EC2 user-data size limit also
				// gives the guest a multi-packet HTTP response to verify.
				opts.Metadata.UserData = append([]byte("#!/bin/sh\n#"), bytes.Repeat([]byte("pouf-network-test-"), 850)...)
				sum := sha256.Sum256(opts.Metadata.UserData)
				opts.SerialSend += fmt.Sprintf(`if ftp -o /tmp/pouf-userdata http://169.254.169.254/latest/user-data && [ "$(sha256 -q /tmp/pouf-userdata)" = %x ]; then printf 'POUF_TCP_%%s\n' OK; else printf 'POUF_TCP_%%s\n' FAIL; fi`, sum) + "\r"
				opts.ExpectSerial = regexp.MustCompile(`POUF_TCP_(OK|FAIL)`)
			}
			if enaKeepAlive {
				opts.Metadata.UserData = []byte("pouf-ena-keepalive-test\n")
				opts.SerialSend += `i=0; ok=1; while [ "$i" -lt 6 ]; do if ! ping -c 1 -w 5 10.0.2.2 || ! ftp -q 10 -o /tmp/pouf-keepalive http://169.254.169.254/latest/user-data || [ "$(cat /tmp/pouf-keepalive)" != pouf-ena-keepalive-test ]; then ok=0; break; fi; i=$((i+1)); if [ "$i" -lt 6 ]; then sleep 13; fi; done; if [ "$ok" = 1 ]; then printf 'POUF_KEEPALIVE_%s\n' OK; else printf 'POUF_KEEPALIVE_%s\n' FAIL; fi` + "\r"
				opts.ExpectSerial = regexp.MustCompile(`POUF_KEEPALIVE_(OK|FAIL)`)
			}
			if gceMetadata {
				// Split the marker so echoing the input cannot satisfy the check.
				if gceReset {
					command := `if ping -c 1 -s 1400 10.0.2.2 && value=$(ftp -q 10 -H 'Metadata-Flavor: Google' -o - 'http://169.254.169.254/computeMetadata/v1/instance/hostname') && [ "$value" = 'pouf.c.pouf-local.internal' ]; then echo pouf > /etc/pouf-gce-reset && sync && reboot; else printf 'POUF_GCE_%s\n' FAIL; fi`
					verify := `ok=; if [ "$(cat /etc/pouf-gce-reset)" = pouf ]; then i=0; while [ "$i" -lt 10 ]; do value=$(ftp -q 3 -H 'Metadata-Flavor: Google' -o - 'http://169.254.169.254/computeMetadata/v1/instance/hostname') && [ "$value" = 'pouf.c.pouf-local.internal' ] && { ok=yes; break; }; i=$((i+1)); sleep 1; done; fi; if [ "$ok" = yes ]; then printf 'POUF_GCE_%s\n' OK; else printf 'POUF_GCE_%s\n' FAIL; fi`
					opts.SerialSendAfter, opts.SerialSend = "", ""
					opts.SerialSteps = []SerialStep{{Trigger: "login:", Input: "root\r"}, {Trigger: "# ", Input: command + "\r"}, {Trigger: "login:", Input: "root\r"}, {Trigger: "# ", Input: verify + "\r"}}
				} else if gceSustained {
					opts.SerialSend += `i=0; ok=1; while [ "$i" -lt 6 ]; do if ! v=$(ftp -q 10 -H 'Metadata-Flavor: Google' -o - 'http://169.254.169.254/computeMetadata/v1/instance/hostname') || [ "$v" != pouf.c.pouf-local.internal ]; then ok=0; break; fi; i=$((i+1)); if [ "$i" -lt 6 ]; then sleep 13; fi; done; if [ "$ok" = 1 ]; then printf 'POUF_GCE_%s\n' OK; else printf 'POUF_GCE_%s\n' FAIL; fi` + "\r"
				} else {
					opts.SerialSend += `if ping -c 1 -s 1400 10.0.2.2 && value=$(ftp -q 10 -H 'Metadata-Flavor: Google' -o - 'http://169.254.169.254/computeMetadata/v1/instance/hostname') && [ "$value" = 'pouf.c.pouf-local.internal' ]; then printf 'POUF_GCE_%s\n' OK; else printf 'POUF_GCE_%s\n' FAIL; fi` + "\r"
				}
				opts.ExpectSerial = regexp.MustCompile(`POUF_GCE_(OK|FAIL)`)
			}
			if azureMetadata {
				opts.SerialSendAfter, opts.SerialSend = "", ""
				opts.SerialSteps = []SerialStep{
					{Trigger: "login:", Input: "root\r"},
					{Trigger: "# ", Input: `if value=$(ftp -q 10 -H 'Metadata: true' -o - 'http://169.254.169.254/metadata/instance/compute/vmId?api-version=2021-08-01&format=text') && printf '%s' "$value" | grep -Eq '^[0-9a-fA-F-]{36}$'; then printf 'POUF_AZURE_%s=%s\n' ID "$value"; else printf 'POUF_AZURE_%s\n' FAIL; fi` + "\r"},
				}
				opts.ExpectSerial = regexp.MustCompile(`POUF_AZURE_(ID=[0-9a-fA-F-]{36}|FAIL)`)
			}
			if kernelConfig {
				opts.SerialSendAfter, opts.SerialSend = "", ""
				opts.SerialSteps = []SerialStep{
					{Trigger: "login:", Input: "root\r"},
					{Trigger: "# ", Input: `if [ -d /stand ] && m="$(find /stand -type f \( -name '*vmbus*.kmod' -o -name '*hvn*.kmod' -o -name '*hvs*.kmod' -o -name '*hyperv*.kmod' \) -print 2>/dev/null)"; then if [ -n "$m" ]; then printf 'POUF_KMOD_%s\n%s\n' PRESENT "$m"; else printf 'POUF_KMOD_%s\n' ABSENT; fi; else printf 'POUF_KMOD_%s\n' ERROR; fi; printf 'POUF_KMOD_%s\n' DONE` + "\r"},
					{Trigger: "POUF_KMOD_DONE", Input: `c="$(config -x /netbsd 2>/dev/null)"; if printf '%s\n' "$c" | grep -Eq '^[[:space:]]*acpi[0-9*]*[[:space:]]+at[[:space:]]'; then printf '%s\n' "$c" | grep -E '^[[:space:]]*(vmbus|hvn|hvs|hyperv)([0-9*]|[[:space:]])' && printf 'POUF_KCFG_%s\n' PRESENT || printf 'POUF_KCFG_%s\n' ABSENT; else printf 'POUF_KCFG_%s\n' ERROR; fi` + "\r"},
				}
				opts.ExpectSerial = regexp.MustCompile(`POUF_KCFG_(PRESENT|ABSENT|ERROR)`)
			}
			if gvnicProbe {
				opts.SerialSendAfter, opts.SerialSend = "", ""
				opts.SerialSteps = []SerialStep{
					{Trigger: "login:", Input: "root\r"},
					{Trigger: "# ", Input: `c="$(config -x /netbsd 2>/dev/null)"; if ! printf '%s\n' "$c" | grep -Eq '^[[:space:]]*pci[0-9*]*[[:space:]]+at[[:space:]]'; then printf 'POUF_GV_%s\n' ERROR; elif dmesg | grep -E 'vendor 1ae0 product 0042 .*not configured'; then if printf '%s\n' "$c" | grep -Eq '^[[:space:]]*gve[0-9*]*[[:space:]]+at[[:space:]]'; then printf 'POUF_GV_%s\n' CONFIGURED; else printf 'POUF_GV_%s\n' UNBOUND; fi; else printf 'POUF_GV_%s\n' OTHER; fi` + "\r"},
				}
				opts.ExpectSerial = regexp.MustCompile(`POUF_GV_(ERROR|CONFIGURED|UNBOUND|OTHER)`)
			}
			if vmbusProbe {
				// Advance NetBSD's debugger pager so the fault registers appear.
				opts.SerialSendAfter, opts.SerialSend = "--db_more--", " "
				opts.ExpectSerial = regexp.MustCompile(`db\{0\}>`)
			}
			if discovery {
				// Split the marker in the echoed command, so it can only match
				// after the shell actually executes the sysctl check.
				opts.SerialSend += `printf 'POUF_HV_%s\n' BEGIN; if sysctl -n machdep.hyperv.version; then printf 'POUF_HV_%s\n' FOUND; else printf 'POUF_HV_%s\n' MISSING; fi; modstat | grep -iE 'hyperv|vmbus'; drvctl -l cpu0 2>&1; dmesg | grep -iE 'hyper.v|vmbus|vmt0'; cpuctl identify 0 2>&1 | grep -iE 'hypervisor|hyper.v|vmware'; printf 'POUF_HV_%s\n' END` + "\r"
				opts.ExpectSerial = regexp.MustCompile(`POUF_HV_END`)
			}
			if vmbusDisk && vmbusNet {
				// Keep the combined input below the emulated UART's small
				// input FIFO; the separate network probe covers cycling.
				opts.SerialSend = "root\r" + `printf 'POUF_HV_%s\n' BEGIN; sysctl -n machdep.hyperv.version && printf 'POUF_HV_%s\n' FOUND; drvctl -l cpu0; printf 'POUF_HV_%s\n' END` + "\r"
			}
			if vmbusNet && !vmbusRoot {
				if vmbusDisk {
					opts.SerialSend += `if ping -c 1 -s 1400 10.0.2.2 && ftp -q 10 -H 'Metadata: true' -o /tmp/v 'http://169.254.169.254/metadata/instance/compute/vmId?api-version=2021-08-01&format=text'; then printf 'POUF_HVN_%s\n' OK; else printf 'POUF_HVN_%s\n' FAIL; fi` + "\r"
				} else {
					opts.SerialSend += `if ifconfig hvn0 && ping -c 2 -s 1400 10.0.2.2 && ftp -q 10 -H 'Metadata: true' -o /tmp/pouf-vmid 'http://169.254.169.254/metadata/instance/compute/vmId?api-version=2021-08-01&format=text' && grep -Eq '^[0-9a-fA-F-]{36}$' /tmp/pouf-vmid && ifconfig hvn0 down && ifconfig hvn0 inet 10.0.2.15 netmask 255.255.255.0 up && sleep 8 && ifconfig hvn0 && ping -c 2 -s 1400 10.0.2.2; then printf 'POUF_HVN_%s\n' OK; else printf 'POUF_HVN_%s\n' FAIL; fi` + "\r"
				}
				opts.ExpectSerial = regexp.MustCompile(`POUF_HVN_(OK|FAIL)`)
			}
			if vmbusDisk {
				zeroDigest := sha256.Sum256(make([]byte, 512))
				opts.SerialSend += fmt.Sprintf(`if dd if=/dev/rsd0d of=/tmp/pouf-stor-before bs=512 skip=16 count=1 2>/dev/null && [ "$(sha256 -q /tmp/pouf-stor-before)" = %x ] && dd if=/dev/zero of=/dev/rsd0d bs=512 seek=16 count=1 conv=notrunc 2>/dev/null && sync && dd if=/dev/rsd0d of=/tmp/pouf-stor-after bs=512 skip=16 count=1 2>/dev/null && [ "$(sha256 -q /tmp/pouf-stor-after)" = %x ]; then printf 'POUF_STOR_%%s\n' OK; else printf 'POUF_STOR_%%s\n' FAIL; fi`, diskDigest, zeroDigest) + "\r"
				opts.ExpectSerial = regexp.MustCompile(`POUF_STOR_(OK|FAIL)`)
			}
			r, err := Run(ctx, opts)
			if path := os.Getenv("POUF_ARM64_HVC_BOOT_SERIAL"); path != "" && r != nil {
				serial, readErr := os.ReadFile(filepath.Join(r.Directory, "serial.log"))
				if readErr != nil {
					t.Fatalf("read ARM64 HVC guest serial: %v", readErr)
				}
				if writeErr := os.WriteFile(path, serial, 0600); writeErr != nil {
					t.Fatalf("save ARM64 HVC guest serial: %v", writeErr)
				}
			}
			if r != nil && cfg.DiskSizeMiB != 0 && r.GuestDiskSizeBytes != int64(cfg.DiskSizeMiB)<<20 {
				t.Fatalf("incorrect guest disk capacity: %d", r.GuestDiskSizeBytes)
			}
			wantStatus := report.Passed
			if cfg.Profile == "azure" && cfg.RootDevice == "nvme" && cfg.Boot == "bios" {
				wantStatus = report.Inconclusive
			}
			if err != nil || r == nil || r.Status != wantStatus {
				if r != nil {
					for _, name := range []string{"serial.log", "qemu.log"} {
						if data, readErr := os.ReadFile(filepath.Join(r.Directory, name)); readErr == nil && len(data) > 0 {
							if len(data) > 6000 {
								data = data[len(data)-6000:]
							}
							t.Logf("%s tail: %s", name, data)
						}
					}
				}
				t.Fatalf("%s boot failed: %v", profile.profile, err)
			}
			if wantStatus == report.Inconclusive {
				found := false
				for _, check := range r.Checks {
					if check.Name == "azure-nvme-firmware" && check.Required && check.Status == report.Unsupported {
						found = true
					}
				}
				if !found {
					t.Fatal("Azure BIOS NVMe report did not flag the unsupported firmware")
				}
			}
			if cfg.VerifyGuestNetwork {
				found := false
				for _, check := range r.Checks {
					if check.Name == "guest-network" && check.Required && check.Status == report.Passed {
						found = true
					}
				}
				if !found {
					t.Fatal("post-serial guest network verification missing")
				}
			}
			if uefi {
				args := strings.Join(r.Command, " ")
				privateVars := filepath.Join(r.Directory, "vars.fd")
				if r.Boot != "uefi" || !strings.Contains(args, "unit=0,readonly=on,file="+escape(cfg.FirmwareCode)) || !strings.Contains(args, "unit=1,file="+escape(privateVars)) {
					t.Fatalf("UEFI code or private variable-store arguments missing: %s", args)
				}
				if info, err := os.Stat(privateVars); err != nil || !info.Mode().IsRegular() {
					t.Fatalf("UEFI private variable store missing: %v", err)
				}
			}
			if cfg.Network == "none" {
				found := false
				for _, check := range r.Checks {
					if check.Name == "cloud-hardware" && strings.Contains(check.Detail, "Networking disabled; provider network compatibility is untested") {
						found = true
					}
				}
				if !found || r.Network.DHCPACKs != 0 || r.Network.MetadataRequests != 0 {
					t.Fatalf("offline report or network counters incorrect: %+v", r)
				}
			}
			if cfg.ProviderHardware && cfg.Profile == "gce" && cfg.NetworkDevice == "virtio" {
				found := false
				for _, check := range r.Checks {
					if check.Name == "cloud-hardware" && strings.Contains(check.Detail, "Virtio networking models the legacy GCE interface") && strings.Contains(check.Detail, "gVNIC compatibility is untested") {
						found = true
					}
				}
				if !found {
					t.Fatal("legacy GCE report did not distinguish virtio from gVNIC")
				}
			}
			if os.Getenv("POUF_BOOT_NITRO_HANDOFF") == "1" {
				qemuLog, err := os.ReadFile(filepath.Join(r.Directory, "qemu.log"))
				if err != nil || !bytes.Contains(qemuLog, []byte("pouf-test: Nitro BIOS handoff applied and state restored")) {
					t.Fatalf("Nitro handoff was not verified: %v, %s", err, qemuLog)
				}
			}
			serial, err := os.ReadFile(filepath.Join(r.Directory, "serial.log"))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(bytes.ToLower(serial), []byte(strings.ToLower(guest))) {
				t.Fatalf("login appeared without %s identification in serial output", guest)
			}
			if os.Getenv("POUF_ARM64_HVC_BOOT_ACPI") == "1" {
				for _, marker := range []string{"POUF_ARM64_ACPI_INSTALLED", "POUF_ARM64_EFI_CHAINED", "POUF   VMBUS"} {
					if !bytes.Contains(serial, []byte(marker)) {
						t.Fatalf("ARM64 VMBus ACPI diagnostic missing %q", marker)
					}
				}
				if os.Getenv("POUF_ARM64_HVC_FADT") == "1" && !bytes.Contains(serial, []byte("POUF_ARM64_FADT_HYPERV")) {
					t.Fatal("ARM64 VMBus diagnostic did not set the FADT hypervisor identity")
				}
			}
			if arm64VMBusRoot || arm64EFIOnlyRoot {
				if !bytes.Contains(bytes.ToLower(serial), []byte("root=partuuid="+linuxRootPartUUID)) || !bytes.Contains(serial, []byte("hv_vmbus: Vmbus version:3.0")) || !bytes.Contains(serial, []byte("EXT4-fs (sda1): mounted filesystem")) {
					t.Fatal("ARM64 Linux did not mount the synthetic disk partition as root")
				}
				if arm64KVPGuestDiag {
					if !bytes.Contains(serial, []byte("POUF_KVP_DIAG_BEGIN")) || !bytes.Contains(serial, []byte("POUF_KVP_DIAG_DONE")) {
						t.Fatal("ARM64 KVP guest diagnostic did not complete")
					}
					if arm64MicrosoftIdentity && (!bytes.Contains(serial, []byte("POUF_KVP_VIRT=microsoft")) || !bytes.Contains(serial, []byte("ActiveState=active")) || !bytes.Contains(serial, []byte("ConditionResult=yes")) || bytes.Contains(serial, []byte("POUF_KVP_MANUAL_RUNNING"))) {
						t.Fatal("guest did not detect Microsoft virtualization and start the KVP service normally")
					}
					if arm64KVPExchange && (!bytes.Contains(serial, []byte("POUF_KVP_SET_OK")) || bytes.Contains(serial, []byte("POUF_KVP_SET_FAIL"))) {
						t.Fatal("guest did not read back the host's KVP value")
					}
					t.Log("ARM64 Linux mounted the disposable StorVSP root and completed the KVP diagnostic")
				} else {
					t.Log("ARM64 Linux mounted the disposable StorVSP partition as root and reached login")
				}
			}
			if arm64VMBusNet && (!bytes.Contains(serial, []byte("hv_vmbus: registering driver hv_netvsc")) || r.Network.DHCPACKs == 0 || r.Network.MetadataRequests == 0) {
				t.Fatalf("ARM64 synthetic network did not initialize and exchange DHCP and metadata traffic: %+v", r.Network)
			}
			if arm64AsyncNet {
				trace, err := os.ReadFile(os.Getenv("POUF_ARM64_HVC_BOOT_LOG"))
				if err != nil {
					t.Fatal(err)
				}
				markers := []string{"arm64 NetVSP qtest wake requested", "arm64 NetVSP vCPU wake tick"}
				if arm64KVP {
					markers = append(markers, "arm64 KVP configured", "arm64 KVP channel opened")
				}
				if arm64KVPNegotiated {
					markers = append(markers, "arm64 KVP negotiated")
				}
				if arm64KVPExchange {
					markers = append(markers, "arm64 KVP set requested", "arm64 KVP set acknowledged")
				}
				if arm64DelayedNet {
					markers = append(markers, "arm64 NetVSP delayed probe wake requested", "arm64 NetVSP delayed probe delivered", "arm64 NetVSP delayed probe ARP reply")
				}
				for _, marker := range markers {
					if !bytes.Contains(trace, []byte(marker)) {
						t.Fatalf("ARM64 asynchronous network diagnostic missing %q", marker)
					}
				}
			}
			if disk := os.Getenv("POUF_ARM64_HVC_TEST_DISK"); disk != "" && os.Getenv("POUF_ARM64_HVC_DRIVER_DIAG") == "1" {
				for _, marker := range []string{"hv_vmbus: Vmbus version:3.0", "POUF_ARM64_MODPROBE_RC=0", "POUF_ARM64_STOR_READ_OK", "POUF_ARM64_STOR_WRITE_OK"} {
					if !bytes.Contains(serial, []byte(marker)) {
						t.Fatalf("ARM64 StorVSP diagnostic missing %q", marker)
					}
				}
				f, err := os.Open(disk)
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				got := make([]byte, len("POUF_STOR_WRITE"))
				if _, err := f.ReadAt(got, 17*512); err != nil || string(got) != "POUF_STOR_WRITE" {
					t.Fatalf("ARM64 StorVSP host readback: %q, %v", got, err)
				}
				t.Log("ARM64 guest read and wrote the disposable StorVSP disk; host readback matched")
			}
			if os.Getenv("POUF_BOOT_NETBSD_NVME_ROOT") == "1" {
				verified := netbsdNVMERootEvidence(serial)
				if cfg.RootDevice == "gce-nvme-vfio" {
					verified = netbsdGCENVMeRootEvidence(serial)
				}
				if !verified {
					t.Fatal("NetBSD did not identify the selected NVMe controller as its boot and root disk")
				}
			}
			if gvnicProbe {
				foundDiagnostic := false
				for _, check := range r.Checks {
					if check.Name == "gce-gvnic-binding" && check.Status == report.Unsupported && !check.Required {
						foundDiagnostic = true
					}
				}
				if !foundDiagnostic {
					t.Fatalf("missing unconfigured gVNIC diagnostic: %+v", r.Checks)
				}
				reportData, err := os.ReadFile(filepath.Join(r.Directory, "report.json"))
				if err != nil {
					t.Fatal(err)
				}
				var saved report.Report
				if err := json.Unmarshal(reportData, &saved); err != nil {
					t.Fatal(err)
				}
				foundSaved := false
				for _, check := range saved.Checks {
					if check.Name == "gce-gvnic-binding" && check.Status == report.Unsupported && !check.Required {
						foundSaved = true
					}
				}
				if !foundSaved {
					t.Fatalf("missing saved gVNIC diagnostic: %+v", saved.Checks)
				}
				if !bytes.Contains(serial, []byte("POUF_GV_UNBOUND")) {
					t.Fatalf("NetBSD did not report the expected unbound gVNIC and kernel configuration:\n%s", serial[max(0, len(serial)-6000):])
				}
				t.Log("NetBSD enumerated the gVNIC PCI device without binding a driver; its embedded configuration has no gve attachment")
			}
			if want := os.Getenv("POUF_BOOT_SERIAL_CONTAINS"); want != "" {
				if !bytes.Contains(serial, []byte(want)) {
					t.Fatalf("serial output did not contain %q", want)
				}
				t.Logf("serial output contained %q", want)
			}
			if resizeReboot {
				qmp, err := os.ReadFile(filepath.Join(r.Directory, "qmp.jsonl"))
				if err != nil || !guestResetObserved(qmp) || !bytes.Contains(serial, []byte("Resizing / (NAME=netbsd-root)")) || bytes.Count(serial, []byte("boot device:")) < 2 {
					t.Fatalf("missing filesystem resize, guest reset or second boot evidence: qmp error=%v\n%s", err, serial[max(0, len(serial)-6000):])
				}
				if cfg.DiskSizeMiB != 0 && r.GuestDiskSizeBytes > info.VirtualSize {
					match := regexp.MustCompile(`Partition [0-9]+ resized: ([0-9]+) ([0-9]+)`).FindSubmatch(serial)
					if len(match) != 3 {
						t.Fatal("missing resized partition size")
					}
					start, startErr := strconv.ParseUint(string(match[1]), 10, 64)
					sectors, sizeErr := strconv.ParseUint(string(match[2]), 10, 64)
					capacity := uint64(r.GuestDiskSizeBytes / 512)
					if startErr != nil || sizeErr != nil || start > capacity || sectors > capacity-start || start+sectors <= uint64(info.VirtualSize/512) {
						t.Fatalf("partition did not grow into added capacity: start=%s sectors=%s errors=%v, %v", match[1], match[2], startErr, sizeErr)
					}
				}
				t.Log("NetBSD expanded the filesystem, reset, and reached the next boot")
			}
			if forbidden := os.Getenv("POUF_BOOT_SERIAL_EXCLUDES"); forbidden != "" {
				if at := bytes.Index(serial, []byte(forbidden)); at >= 0 {
					end := min(len(serial), at+512)
					t.Fatalf("serial output contained forbidden text %q: %s", forbidden, serial[at:end])
				}
			}
			if enaCycle {
				if nitroSMP && (!bytes.Contains(serial, []byte("POUF_SMP_OK")) || bytes.Contains(serial, []byte("POUF_SMP_FAIL"))) {
					t.Fatalf("NetBSD did not bring both vCPUs online:\n%s", serial[max(0, len(serial)-6000):])
				}
				if nitroSMP {
					t.Log("NetBSD reported both vCPUs online")
				}
				if !bytes.Contains(serial, []byte("POUF_ENA_OK")) || bytes.Contains(serial, []byte("POUF_ENA_FAIL")) {
					t.Fatalf("NetBSD ENA packet or restart failed: network=%+v\n%s", r.Network, serial[max(0, len(serial)-6000):])
				}
				if !bytes.Contains(serial, []byte("ena0 at pci")) || r.Network.DHCPACKs == 0 {
					t.Fatalf("NetBSD ENA attachment or DHCP evidence missing: %+v", r.Network)
				}
				t.Log("NetBSD exchanged 1400-byte ICMP payloads before and after restarting ena0")
			}
			if enaJumbo {
				if !bytes.Contains(serial, []byte("POUF_JUMBO_OK")) || bytes.Contains(serial, []byte("POUF_JUMBO_FAIL")) {
					t.Fatalf("NetBSD ENA jumbo packet failed:\n%s", serial[max(0, len(serial)-6000):])
				}
				if !bytes.Contains(serial, []byte("ena0 at pci")) || r.Network.MTU != 9000 || r.Network.JumboFramesReceived == 0 || r.Network.JumboFramesSent == 0 {
					t.Fatalf("NetBSD ENA jumbo attachment or packet evidence missing: %+v", r.Network)
				}
				t.Logf("NetBSD ENA exchanged jumbo frames: RX=%d TX=%d", r.Network.JumboFramesReceived, r.Network.JumboFramesSent)
			}
			if enaTCP {
				if !bytes.Contains(serial, []byte("POUF_TCP_OK")) || bytes.Contains(serial, []byte("POUF_TCP_FAIL")) {
					t.Fatalf("NetBSD ENA TCP transfer failed:\n%s", serial[max(0, len(serial)-6000):])
				}
				if !bytes.Contains(serial, []byte("ena0 at pci")) || r.Network.DHCPACKs == 0 {
					t.Fatalf("NetBSD ENA attachment or DHCP evidence missing: %+v", r.Network)
				}
				t.Logf("NetBSD ENA verified %d bytes of EC2 user data over TCP", len(opts.Metadata.UserData))
			}
			if enaKeepAlive {
				if !bytes.Contains(serial, []byte("POUF_KEEPALIVE_OK")) || bytes.Contains(serial, []byte("POUF_KEEPALIVE_FAIL")) || !bytes.Contains(serial, []byte("ena0 at pci")) || r.Network.DHCPACKs == 0 || r.Network.MetadataRequests < 6 {
					t.Fatalf("NetBSD ENA long-running connectivity failed: network=%+v\n%s", r.Network, serial[max(0, len(serial)-6000):])
				}
				qemuLog, err := os.ReadFile(filepath.Join(r.Directory, "qemu.log"))
				if err != nil {
					t.Fatal(err)
				}
				count, first, last := enaKeepAliveEvidence(t, qemuLog)
				verifyMetadataSpan(t, r.Directory, "/latest/user-data")
				t.Logf("NetBSD maintained ENA connectivity over at least 65 seconds: %d published keepalives, AENQ head %d to %d, %d metadata requests", count, first, last, r.Network.MetadataRequests)
			}
			if gceMetadata {
				if !bytes.Contains(serial, []byte("POUF_GCE_OK")) || bytes.Contains(serial, []byte("POUF_GCE_FAIL")) || !bytes.Contains(serial, []byte("vioif0 at virtio")) || r.Network.DHCPACKs == 0 || r.Network.MetadataRequests == 0 {
					t.Fatalf("NetBSD GCE network or metadata check failed: network=%+v\n%s", r.Network, serial[max(0, len(serial)-6000):])
				}
				t.Log("NetBSD fetched the GCE instance hostname over virtio-net")
				if gceReset {
					if r.Network.MetadataRequests < 2 {
						t.Fatalf("missing metadata requests on both sides of the reboot: %+v", r.Network)
					}
					qmp, readErr := os.ReadFile(filepath.Join(r.Directory, "qmp.jsonl"))
					if readErr != nil || !guestResetObserved(qmp) || bytes.Count(serial, []byte("boot device:")) < 2 {
						t.Fatalf("NetBSD did not complete a same-disk GCE reboot: %v", readErr)
					}
					if cfg.RootDevice == "gce-nvme-vfio" && !netbsdGCENVMeBothBoots(serial) {
						t.Fatal("both NetBSD boots did not use the GCE NVMe root")
					}
				}
				if gceSustained {
					verifyMetadataSpan(t, r.Directory, "/computeMetadata/v1/instance/hostname")
				}
			}
			if azureMetadata {
				if !bytes.Contains(serial, []byte("POUF_AZURE_ID="+r.InstanceID)) || bytes.Contains(serial, []byte("POUF_AZURE_FAIL")) || r.Network.DHCPACKs == 0 || r.Network.MetadataRequests == 0 {
					t.Fatalf("NetBSD Azure network or metadata check failed: network=%+v\n%s", r.Network, serial[max(0, len(serial)-6000):])
				}
				t.Log("NetBSD retrieved the matching Azure VM ID over virtio-net")
			}
			if kernelConfig {
				if bytes.Contains(serial, []byte("POUF_KCFG_ERROR")) || (!bytes.Contains(serial, []byte("POUF_KCFG_ABSENT")) && !bytes.Contains(serial, []byte("POUF_KCFG_PRESENT"))) {
					t.Fatalf("kernel configuration probe did not complete:\n%s", serial[max(0, len(serial)-6000):])
				}
				if bytes.Contains(serial, []byte("POUF_KMOD_ERROR")) || (!bytes.Contains(serial, []byte("POUF_KMOD_ABSENT")) && !bytes.Contains(serial, []byte("POUF_KMOD_PRESENT"))) {
					t.Fatal("NetBSD module directory probe did not complete")
				}
				if bytes.Contains(serial, []byte("POUF_KMOD_PRESENT")) {
					modules := regexp.MustCompile(`(?m)^/stand/[^\r\n]+\.kmod\r?$`).FindAll(serial, -1)
					t.Logf("NetBSD ARM64 image has matching modules %q; loadability and boot support are not established", modules)
				} else {
					t.Log("NetBSD ARM64 image contains no /stand module matching *vmbus*, *hvn*, *hvs*, or *hyperv*")
				}
				if bytes.Contains(serial, []byte("POUF_KCFG_PRESENT")) {
					t.Log("NetBSD ARM64 kernel configuration has Hyper-V/VMBus attachment lines; runtime attachment and boot support are not established")
				} else {
					t.Log("NetBSD ARM64 extracted kernel configuration contains ACPI but no active Hyper-V/VMBus attachment lines")
				}
			}
			if vmbusProbe {
				if !bytes.Contains(serial, []byte("vmbus0 at acpi0")) || !bytes.Contains(serial, []byte("vmbus_init_synic_md")) || !bytes.Contains(serial, []byte("fatal protection fault")) {
					t.Fatal("did not observe the expected VMBus initialization fault")
				}
				readReg := func(name string) uint64 {
					t.Helper()
					re := regexp.MustCompile(`(?m)^` + name + `[ \t]+([0-9a-f]+)`)
					match := re.FindSubmatch(serial)
					if len(match) != 2 {
						t.Fatalf("missing %s register", name)
					}
					value, err := strconv.ParseUint(string(match[1]), 16, 64)
					if err != nil {
						t.Fatal(err)
					}
					return value
				}
				msr, value := readReg("rcx"), readReg("rax")
				if msr != 0x40000092 || value&(1<<17) == 0 {
					t.Fatalf("unexpected faulting MSR write: %#x = %#x", msr, value)
				}
				t.Logf("NetBSD VMBus initialization faulted on AutoEOI SINT write: %#x = %#x", msr, value)
			}
			if discovery {
				begin := bytes.Index(serial, []byte("POUF_HV_BEGIN"))
				end := bytes.Index(serial, []byte("POUF_HV_END"))
				if begin < 0 || end <= begin || !bytes.Contains(serial[begin:end], []byte("POUF_HV_FOUND")) && !bytes.Contains(serial[begin:end], []byte("POUF_HV_MISSING")) {
					t.Fatal("missing executed NetBSD discovery result")
				}
				evidence := serial[begin:end]
				t.Logf("NetBSD discovery output:\n%s", evidence)
				if !bytes.Contains(evidence, []byte("POUF_HV_FOUND")) || !bytes.Contains(evidence, []byte("cpu0 hyperv0")) {
					t.Fatal("NetBSD did not attach the Hyper-V CPU driver")
				}
			}
			if linuxVMBus {
				if linuxVMBusRoot {
					if !bytes.Contains(serial, []byte("POUF_LINUX_ROOT_OK")) || bytes.Contains(serial, []byte("POUF_LINUX_ROOT_FAIL")) || !bytes.Contains(bytes.ToLower(serial), []byte("root=partuuid="+linuxRootPartUUID)) || !bytes.Contains(serial, []byte("EXT4-fs (sda1): mounted filesystem")) {
						t.Fatalf("Linux did not select the StorVSP root by its original PARTUUID:\n%s", serial[max(0, len(serial)-6000):])
					}
					t.Log("Linux mounted the disposable StorVSP partition as its root filesystem")
				}
				if linuxVMBusIO {
					if !bytes.Contains(serial, []byte("POUF_LINUX_STOR_OK")) || bytes.Contains(serial, []byte("POUF_LINUX_STOR_FAIL")) {
						t.Fatalf("Linux StorVSP read/write probe failed:\n%s", serial[max(0, len(serial)-6000):])
					}
					f, err := os.Open(linuxScratch)
					if err != nil {
						t.Fatal(err)
					}
					sector := make([]byte, 512)
					_, readErr := f.ReadAt(sector, 16*512)
					closeErr := f.Close()
					if readErr != nil || closeErr != nil || !bytes.Equal(sector, make([]byte, 512)) {
						t.Fatalf("host verification of StorVSP write failed: read=%v close=%v", readErr, closeErr)
					}
					t.Log("Linux read and wrote the disposable StorVSP disk; the host verified the write")
				}
				for _, evidence := range []string{"Hyper-V", "Vmbus", "hv_netvsc", "hv_storvsc"} {
					if !bytes.Contains(bytes.ToLower(serial), bytes.ToLower([]byte(evidence))) {
						t.Fatalf("Linux missing %q:\n%s", evidence, serial[max(0, len(serial)-6000):])
					}
				}
				qemuLog, err := os.ReadFile(filepath.Join(r.Directory, "qemu.log"))
				if err != nil {
					t.Fatal(err)
				}
				for _, evidence := range []string{"pouf StorVSP disk opened", "pouf StorVSP disk read", "pouf NetVSP network opened", "pouf NetVSP transmitted frame", "pouf NetVSP received frame", "pouf guest heartbeat replies=3"} {
					if !bytes.Contains(qemuLog, []byte(evidence)) {
						t.Fatalf("Linux VMBus plugin missing %q:\n%s", evidence, qemuLog[max(0, len(qemuLog)-12000):])
					}
				}
				if (linuxVMBusIO || linuxVMBusRoot) && !bytes.Contains(qemuLog, []byte("pouf StorVSP disk written")) {
					t.Fatal("Linux did not write through the StorVSP backend")
				}
				if x2apic && bytes.Count(qemuLog, []byte("pouf x2 VMBus auto EOI delivered")) < 2 {
					t.Fatal("x2APIC trampoline did not acknowledge repeated VMBus interrupts")
				}
				if idlePump {
					for _, evidence := range []string{"pouf delayed idle ARP request queued", "pouf idle pump delivered VMBus MSI", "pouf idle ARP reply received"} {
						if !bytes.Contains(qemuLog, []byte(evidence)) {
							t.Fatalf("missing idle network evidence %q", evidence)
						}
					}
				}
				if bytes.Contains(qemuLog, []byte("pouf VMBus probe failed:")) {
					t.Fatalf("VMBus plugin failure:\n%s", qemuLog[max(0, len(qemuLog)-12000):])
				}
				if r.Network.DHCPACKs == 0 || r.Network.MetadataRequests == 0 {
					t.Fatalf("Linux NetVSP missing DHCP or metadata: %+v", r.Network)
				}
				faults := regexp.MustCompile(`(?i)segfault at|kernel panic|BUG: unable to handle|Oops:`)
				if faults.Match(serial) {
					t.Fatalf("Linux guest reported a fault:\n%s", serial[max(0, len(serial)-6000):])
				}
				t.Log("Linux booted with independent VMBus storage and networking")
			}
			if vmbusPlugin {
				for _, evidence := range []string{"vmbus0 at acpi0", "vmbus0: protocol 3.0", "hvheartbeat0 at vmbus0"} {
					if !bytes.Contains(serial, []byte(evidence)) {
						t.Fatalf("NetBSD missing %q:\n%s", evidence, serial)
					}
				}
				qemuLog, err := os.ReadFile(filepath.Join(r.Directory, "qemu.log"))
				if err != nil {
					t.Fatal(err)
				}
				for _, evidence := range []string{"pouf guest CPUID leaf=40000000", "pouf guest WRMSR reg=40000092 value=20090", "pouf guest hypercall control=5c", "pouf guest hypercall control=5d", "pouf VMBus auto EOI delivered", "pouf guest heartbeat reply verified", "pouf guest heartbeat replies=3"} {
					if !bytes.Contains(qemuLog, []byte(evidence)) {
						t.Fatalf("plugin missing %q:\n%s", evidence, qemuLog)
					}
				}
				if bytes.Contains(qemuLog, []byte("pouf VMBus probe failed:")) {
					t.Fatalf("VMBus probe reported a failure:\n%s", qemuLog)
				}
				t.Log("NetBSD attached VMBus and replied to at least three independent heartbeat requests")
			}
			if vmbusNet {
				networkEvidence := []string{"hvn0 at vmbus0"}
				if vmbusRoot {
					networkEvidence = append(networkEvidence, "POUF_ROOT_HVN_OK")
					if bytes.Contains(serial, []byte("POUF_ROOT_HVN_FAIL")) {
						t.Fatalf("NetBSD root network check failed:\n%s", serial[max(0, len(serial)-6000):])
					}
				} else {
					networkEvidence = append(networkEvidence, "POUF_HVN_OK")
				}
				for _, evidence := range networkEvidence {
					if !bytes.Contains(serial, []byte(evidence)) {
						qemuLog, _ := os.ReadFile(filepath.Join(r.Directory, "qemu.log"))
						t.Fatalf("native network missing %q:\nserial: %s\nplugin: %s", evidence, serial[max(0, len(serial)-6000):], qemuLog[max(0, len(qemuLog)-12000):])
					}
				}
				if r.Network.DHCPACKs == 0 || r.Network.MetadataRequests == 0 {
					t.Fatalf("native network missing DHCP or metadata: %+v", r.Network)
				}
				if bytes.Contains(serial, []byte("vioif0 at")) {
					t.Fatal("unexpected virtio NIC in NetVSP-only test")
				}
				qemuLog, err := os.ReadFile(filepath.Join(r.Directory, "qemu.log"))
				if err != nil {
					t.Fatal(err)
				}
				for _, evidence := range []string{"pouf NetVSP network opened", "pouf NetVSP transmitted frame", "pouf NetVSP received frame"} {
					if !bytes.Contains(qemuLog, []byte(evidence)) {
						t.Fatalf("native network missing %q:\n%s", evidence, qemuLog)
					}
				}
				if vmbusRoot {
					t.Log("NetBSD used NetVSP for DHCP, ping and Azure metadata with a StorVSP root")
				} else if vmbusDisk {
					t.Log("NetBSD used native VMBus networking for DHCP, ping and Azure metadata alongside StorVSP")
				} else {
					t.Log("NetBSD used native VMBus networking for DHCP, ping, interface restart and Azure metadata")
				}
			}
			if vmbusRoot {
				for _, evidence := range []string{"hvs0 at vmbus0", "sd0 at scsibus", "boot device: ld0", "root on " + storRoot, "root file system type: ffs"} {
					if !bytes.Contains(serial, []byte(evidence)) {
						t.Fatalf("VMBus root missing %q:\n%s", evidence, serial[max(0, len(serial)-6000):])
					}
				}
				if strings.HasPrefix(storRoot, "dk") && !regexp.MustCompile(`(?m)(?:^|\] )`+regexp.QuoteMeta(storRoot)+` at sd0:`).Match(serial) {
					t.Fatalf("VMBus root wedge is not on the StorVSP disk:\n%s", serial[max(0, len(serial)-6000):])
				}
				if !regexp.MustCompile(`(?m)sd0 at scsibus[^\r\n]*<Msft, Virtual Disk, 1\.0>`).Match(serial) {
					t.Fatalf("NetBSD did not identify the Azure-style StorVSP disk:\n%s", serial[max(0, len(serial)-6000):])
				}
				qemuLog, err := os.ReadFile(filepath.Join(r.Directory, "qemu.log"))
				if err != nil || !bytes.Contains(qemuLog, []byte("pouf StorVSP disk read")) {
					t.Fatalf("VMBus root disk read missing: %v", err)
				}
				t.Log("NetBSD reached login after mounting the disposable image copy via StorVSP")
			}
			if vmbusDisk {
				for _, evidence := range []string{"hvs0 at vmbus0", "sd0 at scsibus", "POUF_STOR_OK"} {
					if !bytes.Contains(serial, []byte(evidence)) {
						t.Fatalf("native storage missing %q:\n%s", evidence, serial[max(0, len(serial)-6000):])
					}
				}
				qemuLog, err := os.ReadFile(filepath.Join(r.Directory, "qemu.log"))
				if err != nil {
					t.Fatal(err)
				}
				for _, evidence := range []string{"pouf StorVSP disk opened", "pouf StorVSP disk read", "pouf StorVSP disk written"} {
					if !bytes.Contains(qemuLog, []byte(evidence)) {
						t.Fatalf("native storage missing %q:\n%s", evidence, qemuLog[max(0, len(qemuLog)-12000):])
					}
				}
				disk, err := os.Open(diskPath)
				if err != nil {
					t.Fatal(err)
				}
				written := make([]byte, 512)
				_, readErr := disk.ReadAt(written, 16*512)
				closeErr := disk.Close()
				if readErr != nil || closeErr != nil || !bytes.Equal(written, make([]byte, 512)) {
					t.Fatalf("guest disk write not verified: read=%v close=%v", readErr, closeErr)
				}
				t.Log("NetBSD read and wrote the disposable StorVSP disk, confirmed from the host")
			}
			if rootShell && cfg.RootDevice == "gce-pd" {
				if !netbsdGCERootEvidence(serial) {
					t.Fatalf("NetBSD did not identify and boot the GCE SCSI disk:\n%s", serial)
				}
			}
			if os.Getenv("POUF_BOOT_REQUIRE_DHCP") == "1" && r.Network.DHCPACKs == 0 {
				t.Fatalf("no DHCP acknowledgement sent; network: %+v\nserial: %s", r.Network, serial)
			}
			if os.Getenv("POUF_BOOT_REQUIRE_METADATA") == "1" && r.Network.MetadataRequests == 0 {
				t.Fatalf("no guest metadata request received; network: %+v\nserial: %s", r.Network, serial)
			}
			t.Logf("network: DHCP acknowledgements=%d metadata requests=%d", r.Network.DHCPACKs, r.Network.MetadataRequests)
			networkDevice := cfg.NetworkDevice
			if arm64VMBusNet {
				networkDevice = "NetVSP"
			}
			if cfg.Network == "none" {
				networkDevice = "none"
			}
			if arm64KVPGuestDiag {
				t.Logf("Linux completed the KVP diagnostic with a StorVSP root, virtio firmware boot disk and %s networking", networkDevice)
			} else if arm64VMBusRoot || arm64EFIOnlyRoot {
				t.Logf("Linux reached login with a StorVSP root, virtio firmware boot disk and %s networking", networkDevice)
			} else if os.Getenv("POUF_ARM64_HVC_DRIVER_DIAG") == "1" {
				t.Logf("Linux completed the VMBus driver diagnostic with root=%s network=%s", cfg.RootDevice, networkDevice)
			} else if vmbusProbe {
				t.Log("diagnostic captured expected guest fault; this is not a successful boot")
			} else if linuxVMBus {
				t.Logf("%s booted with virtio boot disk and experimental VMBus devices", guest)
			} else if vmbusRoot {
				t.Logf("%s reached login with a StorVSP root and NetVSP networking", guest)
			} else if vmbusNet {
				t.Logf("%s reached an interactive root shell with root=%s and NetVSP networking", guest, cfg.RootDevice)
			} else if rootShell {
				t.Logf("%s reached an interactive root shell with root=%s network=%s", guest, cfg.RootDevice, networkDevice)
			} else {
				t.Logf("%s reached a serial login with root=%s network=%s", guest, cfg.RootDevice, networkDevice)
			}
		})
	}
}

func enaKeepAliveEvidence(t *testing.T, log []byte) (int, int, int) {
	t.Helper()
	matches := regexp.MustCompile(`pouf ena keepalive head=(\d+) tail=(\d+) depth=(\d+)`).FindAllSubmatch(log, -1)
	if len(matches) < 16 {
		t.Fatalf("not enough published ENA keepalives: %d", len(matches))
	}
	first, _ := strconv.Atoi(string(matches[0][1]))
	last, _ := strconv.Atoi(string(matches[len(matches)-1][1]))
	if last <= first {
		t.Fatalf("guest did not return AENQ slots: first=%d last=%d", first, last)
	}
	return len(matches), first, last
}

func verifyMetadataSpan(t *testing.T, dir, path string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "metadata.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var first, last time.Time
	count := 0
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		var event struct {
			Time   time.Time `json:"time"`
			Path   string    `json:"path"`
			Status int       `json:"status"`
		}
		if err := json.Unmarshal(line, &event); err != nil {
			t.Fatalf("invalid metadata trace: %v", err)
		}
		if event.Path != path || event.Status != 200 {
			continue
		}
		if count == 0 {
			first = event.Time
		}
		last = event.Time
		count++
	}
	if count < 6 || last.Sub(first) < 60*time.Second {
		t.Fatalf("metadata workload too short: %d successful requests over %s", count, last.Sub(first))
	}
	t.Logf("six or more successful metadata requests spanned %s host time", last.Sub(first))
}

func guestResetObserved(trace []byte) bool {
	for _, line := range bytes.Split(trace, []byte("\n")) {
		var event struct {
			Event string `json:"event"`
			Data  struct {
				Guest bool `json:"guest"`
			} `json:"data"`
		}
		if json.Unmarshal(line, &event) == nil && event.Event == "RESET" && event.Data.Guest {
			return true
		}
	}
	return false
}

func TestGuestResetObserved(t *testing.T) {
	if !guestResetObserved([]byte("{\"event\":\"RESET\",\"data\":{\"guest\":true}}\n")) ||
		guestResetObserved([]byte("{\"event\":\"RESET\",\"data\":{\"guest\":false}}\n")) {
		t.Fatal("guest reset event was not distinguished from a host reset")
	}
}

// netbsdGCERootEvidence accepts either a direct disk root or a GPT wedge on
// the same Google-identified disk. Newer kernels prefix messages with times.
func netbsdGCERootEvidence(serial []byte) bool {
	id := regexp.MustCompile(`(?m)(?:^|\] )(sd[0-9]+) at scsibus[0-9]+[^\r\n]*<Google, PersistentDisk,`).FindSubmatch(serial)
	if len(id) != 2 {
		return false
	}
	disk := regexp.QuoteMeta(string(id[1]))
	boot := regexp.MustCompile(`(?m)(?:^|\] )boot device: (sd[0-9]+|dk[0-9]+)(?:[ \r\n]|$)`).FindSubmatch(serial)
	root := regexp.MustCompile(`(?m)(?:^|\] )root on (sd[0-9]+|dk[0-9]+)(?:[a-p])?(?:[ \r\n]|$)`).FindSubmatch(serial)
	if len(boot) != 2 || len(root) != 2 {
		return false
	}
	onDisk := func(device []byte) bool {
		if string(device) == string(id[1]) {
			return true
		}
		wedge := regexp.QuoteMeta(string(device))
		return regexp.MustCompile(`(?m)(?:^|\] )` + wedge + ` at ` + disk + `:`).Match(serial)
	}
	return onDisk(boot[1]) && onDisk(root[1])
}

func TestNetBSDGCERootEvidence(t *testing.T) {
	for _, tc := range []struct {
		serial string
		want   bool
	}{
		{"sd0 at scsibus0: <Google, PersistentDisk, 2.5+>\nboot device: sd0\nroot on sd0a\n", true},
		{"[ 2.1] sd0 at scsibus0 target 0: <Google, PersistentDisk, 2.5+>\n[ 2.2] dk1 at sd0: root\n[ 4.4] boot device: sd0\n[ 4.4] root on dk1\n", true},
		{"sd0 at scsibus0: <Google, PersistentDisk, 2.5+>\ndk1 at sd0: root\nboot device: dk1\nroot on dk1\n", true},
		{"sd0 at scsibus0: <Google, PersistentDisk, 2.5+>\ndk1 at sd0: root\ndk2 at sd1: other\nboot device: dk2\nroot on dk1\n", false},
		{"sd0 at scsibus0: <Google, PersistentDisk, 2.5+>\ndk1 at sd1: root\nboot device: sd0\nroot on dk1\n", false},
		{"sd0 at scsibus0: <Other, PersistentDisk, 2.5+>\nboot device: sd0\nroot on sd0a\n", false},
	} {
		if got := netbsdGCERootEvidence([]byte(tc.serial)); got != tc.want {
			t.Errorf("evidence=%q got %v want %v", tc.serial, got, tc.want)
		}
	}
}

// netbsdNVMERootEvidence ties the serial-selected controller to the namespace,
// then verifies that both the boot device and root are on that namespace.
func netbsdNVMERootEvidence(serial []byte) bool {
	return netbsdNVMERootEvidenceFor(serial, `[^\r\n]*serial pouf-root`, "")
}

func netbsdGCENVMeRootEvidence(serial []byte) bool {
	controller := regexp.MustCompile(`(?m)(?:^|\] )(nvme[0-9]+) at pci[0-9]+[^\r\n]*vendor 1ae0 product 001f`).FindSubmatch(serial)
	if len(controller) != 2 {
		return false
	}
	identity := regexp.MustCompile(`(?m)(?:^|\] )` + regexp.QuoteMeta(string(controller[1])) + `: nvme_card-pd, firmware 2, serial nvme_card-pd(?:[ \r\n]|$)`)
	return identity.Match(serial) && netbsdNVMERootEvidenceFor(serial, `nvme_card-pd, firmware 2, serial nvme_card-pd`, string(controller[1]))
}

func netbsdGCENVMeBothBoots(serial []byte) bool {
	attachments := regexp.MustCompile(`(?m)(?:^|\] )nvme[0-9]+ at pci[0-9]+[^\r\n]*vendor 1ae0 product 001f`).FindAllIndex(serial, -1)
	if len(attachments) < 2 {
		return false
	}
	return netbsdGCENVMeRootEvidence(serial[attachments[0][0]:attachments[1][0]]) && netbsdGCENVMeRootEvidence(serial[attachments[1][0]:])
}

func netbsdNVMERootEvidenceFor(serial []byte, identity, expectedController string) bool {
	controller := regexp.MustCompile(`(?m)(?:^|\] )(nvme[0-9]+): ` + identity + `(?:[ \r\n]|$)`).FindSubmatch(serial)
	if len(controller) != 2 || (expectedController != "" && string(controller[1]) != expectedController) {
		return false
	}
	namespace := regexp.MustCompile(`(?m)(?:^|\] )(ld[0-9]+) at ` + regexp.QuoteMeta(string(controller[1])) + ` nsid 1(?:[ \r\n]|$)`).FindSubmatch(serial)
	if len(namespace) != 2 {
		return false
	}
	boot := regexp.MustCompile(`(?m)(?:^|\] )boot device: (ld[0-9]+|dk[0-9]+)(?:[ \r\n]|$)`).FindSubmatch(serial)
	root := regexp.MustCompile(`(?m)(?:^|\] )root on (ld[0-9]+|dk[0-9]+)(?:[a-p])?(?:[ \r\n]|$)`).FindSubmatch(serial)
	if len(boot) != 2 || len(root) != 2 {
		return false
	}
	onDisk := func(device []byte) bool {
		return bytes.Equal(device, namespace[1]) || regexp.MustCompile(`(?m)(?:^|\] )`+regexp.QuoteMeta(string(device))+` at `+regexp.QuoteMeta(string(namespace[1]))+`:`).Match(serial)
	}
	return onDisk(boot[1]) && onDisk(root[1])
}

func TestNetBSDNVMERootEvidence(t *testing.T) {
	for _, tc := range []struct {
		serial string
		want   bool
	}{
		{"nvme0: QEMU NVMe Ctrl, serial pouf-root\nld4 at nvme0 nsid 1\ndk1 at ld4: root\nboot device: dk1\nroot on dk1\n", true},
		{"nvme1: Ctrl, serial pouf-root\nld2 at nvme1 nsid 1\nboot device: ld2\nroot on ld2a\n", true},
		{"nvme0: Ctrl, serial pouf-root\nld4 at nvme0 nsid 1\ndk1 at ld5: root\nboot device: dk1\nroot on dk1\n", false},
		{"nvme0: Ctrl, serial other\nld4 at nvme0 nsid 1\nboot device: ld4\nroot on ld4a\n", false},
		{"nvme0: Ctrl, serial pouf-root\nld4 at nvme0 nsid 2\nboot device: ld4\nroot on ld4a\n", false},
	} {
		if got := netbsdNVMERootEvidence([]byte(tc.serial)); got != tc.want {
			t.Errorf("evidence=%q got %v want %v", tc.serial, got, tc.want)
		}
	}
}

func TestNetBSDGCENVMeRootEvidence(t *testing.T) {
	serial := "nvme0 at pci0 dev 2 function 0: vendor 1ae0 product 001f (rev. 0x01)\nnvme0: nvme_card-pd, firmware 2, serial nvme_card-pd\nld4 at nvme0 nsid 1\ndk1 at ld4: root\nboot device: dk1\nroot on dk1\n"
	if !netbsdGCENVMeRootEvidence([]byte(serial)) {
		t.Fatal("did not recognize Google NVMe boot and root")
	}
	if !netbsdGCENVMeBothBoots([]byte(serial+serial)) || netbsdGCENVMeBothBoots([]byte(serial)) || netbsdGCENVMeBothBoots([]byte(serial+strings.Replace(serial, "dk1 at ld4", "dk1 at ld5", 1))) {
		t.Fatal("two-boot GCE NVMe root evidence validation failed")
	}
	for _, bad := range []string{strings.Replace(serial, "product 001f", "product 0001", 1), strings.Replace(serial, "dk1 at ld4", "dk1 at ld5", 1), strings.Replace(serial, "nsid 1", "nsid 2", 1)} {
		if netbsdGCENVMeRootEvidence([]byte(bad)) {
			t.Fatalf("accepted incorrect identity or root: %s", bad)
		}
	}
}
