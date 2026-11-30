// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"pouf/internal/image"
	"pouf/internal/report"
)

// This optional regression uses the user's independently supplied diagnostic
// image. The handoff case documents QEMU's current APIC behavior; it does not
// implement Nitro's observed dropped-IPI policy.
func TestSmokedeggNitroENA(t *testing.T) {
	path, binary := os.Getenv("POUF_TEST_SMOKEDEGG_IMAGE"), os.Getenv("POUF_TEST_SMOKEDEGG_QEMU")
	if path == "" || binary == "" {
		t.Skip("set POUF_TEST_SMOKEDEGG_IMAGE and POUF_TEST_SMOKEDEGG_QEMU")
	}
	binary, err := filepath.Abs(binary)
	if err != nil {
		t.Fatal(err)
	}
	inspectCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	info, err := image.Inspect(inspectCtx, path)
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	const userData = "config: |\n  port: 4750\n  allow_missing_role: true\nacl: |\n  version: v2\n  services: []\n  default:\n    project: default\n    action: enforce\n"
	for _, handoff := range []bool{false, true} {
		if handoff && os.Getenv("POUF_TEST_SMOKEDEGG_HANDOFF") != "1" {
			continue
		}
		name := "normal"
		if handoff {
			name = "disabled-lapic-diagnostic"
		}
		t.Run(name, func(t *testing.T) {
			selected := binary
			if handoff {
				t.Setenv("POUF_BOOT_NITRO_QEMU", binary)
				selected, err = filepath.Abs("testdata/nitro_handoff_qemu.py")
				if err != nil {
					t.Fatal(err)
				}
			}
			ctx, stop := context.WithTimeout(context.Background(), 2*time.Minute)
			defer stop()
			opts := RunOptions{
				Image: info, OutputRoot: t.TempDir(), ExpectSerial: regexp.MustCompile(`listening on`),
				Config: Config{Profile: "ec2", ProviderHardware: true, Arch: "amd64", Boot: "bios", Accel: "tcg", CPUs: 2, MemoryMiB: 2048, QEMUBinary: selected},
			}
			opts.Metadata.UserData = []byte(userData)
			r, err := Run(ctx, opts)
			if r == nil {
				t.Fatalf("missing run report: %v", err)
			}
			serial, readErr := os.ReadFile(filepath.Join(r.Directory, "serial.log"))
			if err != nil || readErr != nil || r.Status != report.Passed {
				t.Fatalf("guest boot: %v, serial read: %v, status: %s\n%s", err, readErr, r.Status, serial[max(0, len(serial)-6000):])
			}
			for _, evidence := range []string{"cpus=2", "nic=ena", "dhcp lease", "platform=aws", "listening on"} {
				if !bytes.Contains(serial, []byte(evidence)) {
					t.Fatalf("guest missing %q:\n%s", evidence, serial)
				}
			}
			if r.Network.DHCPACKs == 0 || r.Network.MetadataRequests < 2 {
				t.Fatalf("missing DHCP or IMDSv2 traffic: %+v", r.Network)
			}
			if handoff {
				log, err := os.ReadFile(filepath.Join(r.Directory, "qemu.log"))
				if err != nil || !bytes.Contains(log, []byte("Nitro BIOS handoff applied and state restored")) {
					t.Fatalf("handoff was not verified: %v\n%s", err, log)
				}
				t.Log("QEMU still started the AP with the test handoff; Nitro IPI suppression is not implemented")
			}
		})
	}
}

// This read-only trace records completed APIC writes. It does not intercept
// them or claim the test handoff models Nitro's interrupt delivery policy.
func TestSmokedeggNitroAPICTrace(t *testing.T) {
	path := os.Getenv("POUF_TEST_SMOKEDEGG_IMAGE")
	binary, firmware := os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE")
	if os.Getenv("POUF_TEST_SMOKEDEGG_APIC_TRACE") != "1" || path == "" || binary == "" || firmware == "" {
		t.Skip("set POUF_TEST_SMOKEDEGG_APIC_TRACE, POUF_TEST_SMOKEDEGG_IMAGE, POUF_PLUGIN_QEMU and POUF_PLUGIN_FIRMWARE")
	}
	cc := os.Getenv("CC")
	if cc == "" {
		cc = "cc"
	}
	plugin := filepath.Join(t.TempDir(), "apic-trace.so")
	build := exec.Command(cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-pthread", "-o", plugin, "testdata/tcg_plugin_nitro_trace.c")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("compile APIC trace: %v\n%s", err, output)
	}
	binary, err := filepath.Abs(binary)
	if err != nil {
		t.Fatal(err)
	}
	firmware, err = filepath.Abs(firmware)
	if err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(t.TempDir(), "qemu-trace")
	script := `#!/bin/sh
case "$1" in
  --version|-device) exec "$POUF_TRACE_REAL_QEMU" "$@" ;;
  *) exec "$POUF_TRACE_REAL_QEMU" "$@" -L "$POUF_TRACE_FIRMWARE" -plugin "$POUF_TRACE_PLUGIN" -d plugin ;;
esac
`
	if err := os.WriteFile(wrapper, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("POUF_TRACE_REAL_QEMU", binary)
	t.Setenv("POUF_TRACE_FIRMWARE", firmware)
	t.Setenv("POUF_TRACE_PLUGIN", plugin)
	t.Setenv("POUF_BOOT_NITRO_QEMU", wrapper)
	handoff, err := filepath.Abs("testdata/nitro_handoff_qemu.py")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	info, err := image.Inspect(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Run(ctx, RunOptions{
		Image: info, OutputRoot: t.TempDir(), ExpectSerial: regexp.MustCompile(`cpus=2`),
		Config: Config{Profile: "ec2", RootDevice: "nvme", Network: "none", Metadata: "none", Arch: "amd64", Boot: "bios", Accel: "tcg", CPUs: 2, MemoryMiB: 2048, QEMUBinary: handoff},
	})
	if r == nil {
		t.Fatalf("missing run report: %v", err)
	}
	log, readErr := os.ReadFile(filepath.Join(r.Directory, "qemu.log"))
	if err != nil || readErr != nil || r.Status != report.Passed {
		t.Fatalf("trace boot: %v, log read: %v, status: %s\n%s", err, readErr, r.Status, log[max(0, len(log)-6000):])
	}
	if !bytes.Contains(log, []byte("Nitro BIOS handoff applied and state restored")) || bytes.Contains(log, []byte("pouf APIC trace site limit reached")) {
		t.Fatalf("handoff failed or APIC trace incomplete:\n%s", log)
	}
	svrWrite, ipiWrites := -1, 0
	for i, line := range strings.Split(string(log), "\n") {
		if strings.Contains(line, "vp=0") && strings.Contains(line, "addr=fee000f0 value=000001ff read=0") {
			svrWrite = i
		}
		if strings.Contains(line, "vp=0") && strings.Contains(line, "addr=fee00300") {
			if svrWrite < 0 || i <= svrWrite || !strings.Contains(line, "svr=000001ff svr_read=0") {
				t.Fatalf("unexpected BSP state at IPI write: %s", line)
			}
			ipiWrites++
		}
	}
	if svrWrite < 0 || ipiWrites < 2 {
		t.Fatalf("missing BSP re-enable or startup IPI evidence:\n%s", log)
	}
	t.Logf("guest re-enabled the BSP LAPIC before %d traced ICR writes", ipiWrites)
}
