// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"pouf/internal/image"
	"pouf/internal/provider/azure"
	"pouf/internal/report"
	"pouf/internal/testutil/efidisk"
)

func TestAzureARM64TCGArgs(t *testing.T) {
	c := Config{Arch: "arm64", Boot: "uefi", Accel: "tcg", CPUs: 1, MemoryMiB: 1024, Network: "isolated", RootDevice: "virtio", NetworkDevice: "virtio"}
	args, err := azureARM64TCGArgs(c.Args("/tmp/boot", "/tmp/vars"), "/tmp/plugin", "/tmp/disk", "/tmp/install,er", c.nicMAC())
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, "\n")
	for _, s := range []string{"gic-version=3", "virtio-blk-pci,drive=root,bootindex=1", "guest=on,smccc11=on,kvp=on,disk=/tmp/disk,net=on,async-net=on", `"filename":"/tmp/install,er"`} {
		if !strings.Contains(joined, s) {
			t.Errorf("missing %q", s)
		}
	}
	if strings.Contains(joined, "virtio-net-pci,netdev=pouf-net") || strings.Contains(joined, "stream,id=pouf-net") {
		t.Fatal("generic network was not removed")
	}
	if _, err := azureARM64TCGArgs(c.Args("/tmp/boot", "/tmp/vars"), "/tmp/plugin", "/tmp/disk,bad", "/tmp/install", c.nicMAC()); err == nil {
		t.Fatal("accepted plugin option injection")
	}
	if _, err := azureARM64TCGArgs(nil, "/tmp/plugin", "/tmp/disk", "/tmp/install", c.nicMAC()); err == nil {
		t.Fatal("accepted unexpected frontend")
	}
}

func TestAzureWakeWatcher(t *testing.T) {
	w := &azureWakeWatcher{matched: make(chan struct{})}
	_, _ = w.Write([]byte(strings.Repeat("x", 1000) + "arm64 NetVSP asynchronous "))
	select {
	case <-w.matched:
		t.Fatal("matched partial message")
	default:
	}
	_, _ = w.Write([]byte("wake unavailable\n"))
	select {
	case <-w.matched:
	default:
		t.Fatal("missed split message")
	}
}

func TestAzureARM64TCGConfig(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "arm64" {
		t.Skip("runner requires Linux ARM64")
	}
	f := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(f, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	base := Config{Profile: "azure", Arch: "arm64", Boot: "uefi", Accel: "tcg", CPUs: 1, MemoryMiB: 1024, QEMUBinary: f, FirmwareCode: f, FirmwareVars: f, AzureARM64TCGPlugin: f, AzureARM64TCGEFIBoot: f}
	if _, err := base.Normalize(); err != nil {
		t.Fatal(err)
	}
	provider := base
	provider.ProviderHardware = true
	if cfg, err := provider.Normalize(); err != nil || cfg.RootDevice != "virtio" || cfg.NetworkDevice != "virtio" {
		t.Fatalf("Azure provider hardware: config=%+v error=%v", cfg, err)
	} else if _, err := cfg.Normalize(); err != nil {
		t.Fatalf("normalized Azure provider hardware: %v", err)
	}
	auto := base
	auto.ProviderHardware, auto.AzureARM64TCGAutoEFI, auto.AzureARM64TCGEFIBoot = true, true, ""
	if _, err := auto.Normalize(); err != nil {
		t.Fatalf("automatic EFI configuration: %v", err)
	}
	provision := base
	provision.VerifyProvisioning, provision.SSHUser = true, "debian"
	if _, err := provision.Normalize(); err != nil {
		t.Fatalf("provisioning configuration: %v", err)
	}
	for name, change := range map[string]func(*Config){
		"missing boot volume":          func(c *Config) { c.AzureARM64TCGEFIBoot = "" },
		"two CPUs":                     func(c *Config) { c.CPUs = 2 },
		"different memory":             func(c *Config) { c.MemoryMiB = 2048 },
		"reboot":                       func(c *Config) { c.AllowGuestReboot = true },
		"other accelerator":            func(c *Config) { c.Accel = "kvm" },
		"other network":                func(c *Config) { c.Network = "none" },
		"oversize MTU":                 func(c *Config) { c.NetworkMTU = 1501 },
		"automatic and supplied EFI":   func(c *Config) { c.AzureARM64TCGAutoEFI = true },
		"kernel without automatic EFI": func(c *Config) { c.AzureARM64TCGKernel = "6.1" },
		"root without automatic EFI":   func(c *Config) { c.AzureARM64TCGRootPartition = 2 },
		"invalid root partition": func(c *Config) {
			c.AzureARM64TCGAutoEFI = true
			c.AzureARM64TCGEFIBoot = ""
			c.AzureARM64TCGRootPartition = 4097
		},
		"arguments without auto EFI": func(c *Config) { c.AzureARM64TCGArgs = "quiet" },
		"invalid kernel arguments": func(c *Config) {
			c.AzureARM64TCGAutoEFI = true
			c.AzureARM64TCGEFIBoot = ""
			c.AzureARM64TCGArgs = "quiet; reboot"
		},
		"invalid vendor": func(c *Config) {
			c.AzureARM64TCGAutoEFI = true
			c.AzureARM64TCGEFIBoot = ""
			c.AzureARM64TCGVendor = "../bad"
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := base
			change(&c)
			if _, err := c.Normalize(); err == nil {
				t.Fatal("accepted unsupported configuration")
			}
		})
	}
}

func TestAzureARM64InstallerMatchesSource(t *testing.T) {
	if runtime.GOARCH != "arm64" {
		t.Skip("native ARM64 assembler required")
	}
	for _, name := range []string{"as", "objcopy"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skipf("%s unavailable", name)
		}
	}
	dir := t.TempDir()
	object, binary, disk := filepath.Join(dir, "installer.o"), filepath.Join(dir, "installer.bin"), filepath.Join(dir, "installer.raw")
	for _, cmd := range []*exec.Cmd{exec.Command("as", "--defsym", "POUF_FADT_HV=1", "-o", object, "testdata/arm64_install_vmbus_acpi.S"), exec.Command("objcopy", "-O", "binary", "-j", ".text", object, binary)} {
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build installer: %v: %s", err, out)
		}
	}
	app, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeAzureARM64Installer(disk); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(disk)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, efidisk.BootDiskARM64(app)) {
		t.Fatal("embedded installer differs from its source")
	}
}

func azureTCGStartupSnapshot(ctx context.Context, client *ssh.Client) ([]byte, error) {
	diagCtx, stop := context.WithTimeout(ctx, 45*time.Second)
	defer stop()
	stopClient := context.AfterFunc(diagCtx, func() { _ = client.Close() })
	defer stopClient()
	session, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	defer session.Close()
	stopClose := context.AfterFunc(diagCtx, func() { _ = session.Close() })
	defer stopClose()
	return session.CombinedOutput(`timeout 35s sh -c 'systemctl show snapd.service snapd.seeded.service snapd.apparmor.service cloud-final.service -p Id -p ActiveState -p SubState -p Result; systemctl list-jobs --no-pager; ps -eo pid,ppid,pcpu,stat,wchan:24,comm --sort=-pcpu | head -20; sudo -n journalctl -u snapd.service -n 30 --no-pager'`)
}

// Opt-in: these are prepared artifacts, including a boot volume generated
// for the selected guest disk. No caller-provided image is written. Optional
// POUF_AZURE_TCG_PROVISION=1 enables authenticated checks, USER selects the
// guest login, REQUIRE_KVP checks the guest daemon and host negotiation, and
// TIMEOUT overrides the deadline. ROOT_PARTITION selects the automatic EFI
// root partition, and TEST_KERNEL_ARGS checks the extra argument in the guest.
// DIAG_ONLY stops after collecting a service
// snapshot and does not verify a complete guest boot or provisioning.
func TestAzureARM64TCGRunnerBoot(t *testing.T) {
	source, boot, plugin, binary := os.Getenv("POUF_AZURE_TCG_ROOT"), os.Getenv("POUF_AZURE_TCG_BOOT"), os.Getenv("POUF_AZURE_TCG_PLUGIN"), os.Getenv("POUF_AZURE_TCG_QEMU")
	code, vars := os.Getenv("POUF_AZURE_TCG_CODE"), os.Getenv("POUF_AZURE_TCG_VARS")
	autoEFI := os.Getenv("POUF_AZURE_TCG_AUTO_EFI") == "1"
	if source == "" || (!autoEFI && boot == "") || plugin == "" || binary == "" || code == "" || vars == "" {
		t.Skip("set POUF_AZURE_TCG_ROOT, BOOT, PLUGIN, QEMU, CODE and VARS")
	}
	tmp := t.TempDir()
	timeout := 8 * time.Minute
	if value := os.Getenv("POUF_AZURE_TCG_TIMEOUT"); value != "" {
		var err error
		timeout, err = time.ParseDuration(value)
		if err != nil || timeout <= 0 || timeout > 30*time.Minute {
			t.Fatal("POUF_AZURE_TCG_TIMEOUT must be a positive duration of at most 30 minutes")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	info, err := image.Inspect(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	var bootHash string
	if !autoEFI {
		bootHash, err = image.Digest(ctx, boot)
		if err != nil {
			t.Fatal(err)
		}
	}
	cfg := Config{Profile: "azure", ProviderHardware: true, Arch: "arm64", Boot: "uefi", Accel: "tcg", CPUs: 1, MemoryMiB: 1024, QEMUBinary: binary, FirmwareCode: code, FirmwareVars: vars, AzureARM64TCGPlugin: plugin, AzureARM64TCGEFIBoot: boot, VerifyGuestNetwork: true}
	if autoEFI {
		cfg.AzureARM64TCGAutoEFI = true
		cfg.AzureARM64TCGEFIBoot = ""
		cfg.AzureARM64TCGKernel = os.Getenv("POUF_AZURE_TCG_KERNEL")
		cfg.AzureARM64TCGVendor = os.Getenv("POUF_AZURE_TCG_VENDOR")
		if part := os.Getenv("POUF_AZURE_TCG_ROOT_PARTITION"); part != "" {
			var err error
			cfg.AzureARM64TCGRootPartition, err = strconv.Atoi(part)
			if err != nil || cfg.AzureARM64TCGRootPartition < 1 || cfg.AzureARM64TCGRootPartition > 4096 {
				t.Fatal("invalid POUF_AZURE_TCG_ROOT_PARTITION")
			}
		}
	}
	rootPartition := cfg.AzureARM64TCGRootPartition
	if expected := os.Getenv("POUF_AZURE_TCG_EXPECT_ROOT_PARTITION"); expected != "" {
		var err error
		rootPartition, err = strconv.Atoi(expected)
		if err != nil || rootPartition < 1 || rootPartition > 4096 {
			t.Fatal("invalid POUF_AZURE_TCG_EXPECT_ROOT_PARTITION")
		}
	}
	if rootPartition == 0 {
		rootPartition = 1
	}
	rootDevice := "/dev/sda" + strconv.Itoa(rootPartition)
	testKernelArgs := os.Getenv("POUF_AZURE_TCG_TEST_KERNEL_ARGS") == "1"
	if testKernelArgs {
		if !autoEFI || os.Getenv("POUF_AZURE_TCG_PROVISION") != "1" {
			t.Fatal("kernel argument assertion requires automatic EFI and provisioning")
		}
		cfg.AzureARM64TCGArgs = "pouf_test_arg=arm64-efi"
	}
	opts := RunOptions{Config: cfg, Image: info, OutputRoot: tmp, ExpectSerial: regexp.MustCompile(`(?m)login:`)}
	requireKVP := os.Getenv("POUF_AZURE_TCG_REQUIRE_KVP") == "1"
	if requireKVP && os.Getenv("POUF_AZURE_TCG_PROVISION") != "1" {
		t.Fatal("KVP guest assertion requires provisioning verification")
	}
	if os.Getenv("POUF_AZURE_TCG_PROVISION") == "1" {
		user := os.Getenv("POUF_AZURE_TCG_USER")
		if user == "" {
			user = "debian"
		}
		opts.Config.VerifyProvisioning, opts.Config.SSHUser = true, user
		opts.ExpectSerial = regexp.MustCompile(`POUF_AZURE_ARM64_USERDATA_READY`)
		opts.AzureMetadata = azure.Config{UserData: []byte("#cloud-config\npackage_update: false\npackage_upgrade: false\nruncmd:\n  - [sh, -c, 'echo ready > /var/tmp/pouf-arm64-provisioned; echo POUF_AZURE_ARM64_USERDATA_READY > /dev/console']\n")}
		opts.AssertCommands = []string{`test "$(cat /var/tmp/pouf-arm64-provisioned)" = ready`, `test "$(findmnt -n -o SOURCE /)" = ` + rootDevice, `test -e /sys/bus/vmbus/drivers/hv_netvsc`}
		if testKernelArgs {
			opts.AssertCommands = append(opts.AssertCommands, `grep -qw 'pouf_test_arg=arm64-efi' /proc/cmdline`)
		}
		if requireKVP {
			opts.AssertCommands = append(opts.AssertCommands, `test "$(systemd-detect-virt)" = microsoft && systemctl is-active --quiet hv-kvp-daemon.service`)
		}
	}
	var diagnostic []byte
	var diagnosticErr error
	diagOnly := os.Getenv("POUF_AZURE_TCG_DIAG_ONLY") == "1"
	if diagOnly {
		if !opts.Config.VerifyProvisioning {
			t.Fatal("guest diagnostic requires provisioning verification")
		}
		delay := time.Duration(0)
		if value := os.Getenv("POUF_AZURE_TCG_DIAG_DELAY"); value != "" {
			var err error
			delay, err = time.ParseDuration(value)
			if err != nil || delay < 0 || delay > 5*time.Minute {
				t.Fatal("diagnostic delay must be between zero and five minutes")
			}
		}
		opts.onVerifiedSSH = func(ctx context.Context, client *ssh.Client) {
			if delay != 0 {
				timer := time.NewTimer(delay)
				defer timer.Stop()
				select {
				case <-ctx.Done():
					diagnosticErr = ctx.Err()
					return
				case <-timer.C:
				}
			}
			diagnostic, diagnosticErr = azureTCGStartupSnapshot(ctx, client)
			cancel()
		}
	}
	r, err := Run(ctx, opts)
	if diagOnly {
		t.Logf("guest startup diagnostic:\n%s\nerror: %v", diagnostic, diagnosticErr)
		if diagnosticErr != nil || !bytes.Contains(diagnostic, []byte("snapd.service")) {
			t.Fatal("guest startup diagnostic did not complete")
		}
		if r == nil {
			t.Fatalf("missing report: %v", err)
		}
		for _, c := range r.Checks {
			if c.Name == "source-unchanged" && c.Status == report.Passed {
				return
			}
		}
		t.Fatal("source image integrity was not verified")
	}
	if err != nil {
		if r != nil {
			t.Logf("artifacts: %s", r.Directory)
			for _, name := range []string{"serial.log", "qemu.log"} {
				b, _ := os.ReadFile(filepath.Join(r.Directory, name))
				t.Logf("%s: %s", name, b[max(0, len(b)-8000):])
			}
		}
		t.Fatal(err)
	}
	serial, err := os.ReadFile(filepath.Join(r.Directory, "serial.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"POUF_ARM64_FADT_HYPERV", "POUF_ARM64_ACPI_INSTALLED", "hv_vmbus: Vmbus version:3.0", "EXT4-fs (sda" + strconv.Itoa(rootPartition) + "): mounted filesystem", "hv_vmbus: registering driver hv_netvsc"} {
		if !bytes.Contains(serial, []byte(marker)) {
			t.Errorf("serial missing %q", marker)
		}
	}
	if r.Network.DHCPACKs == 0 {
		t.Error("no synthetic network DHCP acknowledgement")
	}
	if opts.Config.VerifyProvisioning {
		checks := make(map[string]report.Status)
		for _, check := range r.Checks {
			checks[check.Name] = check.Status
		}
		for _, name := range []string{"ssh-key-delivery", "cloud-init", "datasource-selected", "machine-identity", "instance-identity", "azure-fabric-ready", "azure-provisioning-media", "azure-detection", "workload-1", "workload-2", "workload-3", "source-unchanged"} {
			if checks[name] != report.Passed {
				t.Errorf("%s: %s", name, checks[name])
			}
		}
		if testKernelArgs && checks["workload-4"] != report.Passed {
			t.Errorf("kernel argument guest check: %s", checks["workload-4"])
		}
		kvpWorkload := "workload-4"
		if testKernelArgs {
			kvpWorkload = "workload-5"
		}
		if requireKVP && checks[kvpWorkload] != report.Passed {
			t.Errorf("KVP guest service check: %s", checks[kvpWorkload])
		}
	}
	if requireKVP {
		trace, err := os.ReadFile(filepath.Join(r.Directory, "qemu.log"))
		if err != nil || !bytes.Contains(trace, []byte("arm64 KVP negotiated")) {
			t.Errorf("KVP host negotiation not observed: %v", err)
		}
	}
	if !autoEFI {
		if after, err := image.Digest(ctx, boot); err != nil || after != bootHash {
			t.Fatalf("EFI boot volume changed: %v", err)
		}
	}
}

// This control boots the same source image directly from generic virtio. It
// compares TCG first-boot behavior; it does not verify Azure device emulation.
func TestAzureARM64TCGGenericProvisioningControl(t *testing.T) {
	source, binary := os.Getenv("POUF_AZURE_TCG_ROOT"), os.Getenv("POUF_AZURE_TCG_QEMU")
	code, vars := os.Getenv("POUF_AZURE_TCG_CODE"), os.Getenv("POUF_AZURE_TCG_VARS")
	if os.Getenv("POUF_AZURE_TCG_GENERIC_CONTROL") != "1" || source == "" || binary == "" || code == "" || vars == "" {
		t.Skip("set POUF_AZURE_TCG_GENERIC_CONTROL and image, QEMU and firmware paths")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	info, err := image.Inspect(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	rootDevice := "/dev/vda1"
	if os.Getenv("POUF_AZURE_TCG_GENERIC_EFI") == "1" {
		boot := os.Getenv("POUF_AZURE_TCG_BOOT")
		if boot == "" {
			t.Fatal("EFI control requires POUF_AZURE_TCG_BOOT")
		}
		bootInfo, err := image.Inspect(ctx, boot)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			checkCtx, stop := context.WithTimeout(context.Background(), 30*time.Second)
			defer stop()
			digest, err := image.Digest(checkCtx, bootInfo.Path)
			if err != nil || digest != bootInfo.SHA256 {
				t.Errorf("EFI boot volume changed: %v", err)
			}
		})
		dir := t.TempDir()
		bootOverlay := filepath.Join(dir, "efi.qcow2")
		if err := image.Overlay(ctx, bootInfo, bootOverlay); err != nil {
			t.Fatal(err)
		}
		realBinary, err := filepath.Abs(binary)
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("POUF_AZURE_CONTROL_QEMU", realBinary)
		t.Setenv("POUF_AZURE_CONTROL_EFI", bootOverlay)
		wrapper := filepath.Join(dir, "qemu-control.py")
		const program = `#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
for i in range(len(args)-1):
    if args[i] != '-blockdev':
        continue
    try:
        node = json.loads(args[i+1])
    except json.JSONDecodeError:
        continue
    if node.get('node-name') != 'root-file':
        continue
    guest = node['filename']
    node['filename'] = os.environ['POUF_AZURE_CONTROL_EFI']
    args[i+1] = json.dumps(node)
    args += ['-blockdev', json.dumps({'driver':'file','node-name':'control-file','filename':guest}),
             '-blockdev', json.dumps({'driver':'qcow2','node-name':'control-disk','file':'control-file'}),
             '-device', 'virtio-blk-pci,drive=control-disk']
    break
qemu = os.environ['POUF_AZURE_CONTROL_QEMU']
os.execv(qemu, [qemu, *args])
`
		if err := os.WriteFile(wrapper, []byte(program), 0700); err != nil {
			t.Fatal(err)
		}
		binary = wrapper
		rootDevice = "/dev/vdb1"
	}
	var diagnostic []byte
	var diagnosticErr error
	cfg := Config{Profile: "azure", Arch: "arm64", Boot: "uefi", Accel: "tcg", CPUs: 1, MemoryMiB: 1024, QEMUBinary: binary, FirmwareCode: code, FirmwareVars: vars, VerifyProvisioning: true, SSHUser: "ubuntu"}
	opts := RunOptions{Config: cfg, Image: info, OutputRoot: t.TempDir(), AzureMetadata: azure.Config{UserData: []byte("#cloud-config\npackage_update: false\npackage_upgrade: false\n")}, AssertCommands: []string{`test "$(findmnt -n -o SOURCE /)" = ` + rootDevice}}
	opts.onVerifiedSSH = func(ctx context.Context, client *ssh.Client) {
		diagnostic, diagnosticErr = azureTCGStartupSnapshot(ctx, client)
	}
	r, err := Run(ctx, opts)
	t.Logf("generic TCG guest startup diagnostic:\n%s\nerror: %v", diagnostic, diagnosticErr)
	if err != nil {
		if r != nil {
			t.Logf("checks: %+v", r.Checks)
		}
		t.Fatal(err)
	}
	if diagnosticErr != nil || !bytes.Contains(diagnostic, []byte("snapd.service")) {
		t.Fatal("generic guest diagnostic did not complete")
	}
}
