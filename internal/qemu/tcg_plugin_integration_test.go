// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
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
	"testing"
	"time"

	"pouf/internal/hyperv/synic"
	"pouf/internal/network"
	"pouf/internal/provider/azure"
	"pouf/internal/testutil/efidisk"
)

// netbsdMenuCapture supplies RETURN only after the installation menu appears.
// exec.Cmd serializes writes when stdout and stderr share this writer.
type netbsdMenuCapture struct {
	buffer      bytes.Buffer
	input       io.Writer
	sent        bool
	inputResult chan error
}

func (w *netbsdMenuCapture) Write(p []byte) (int, error) {
	n, err := w.buffer.Write(p)
	if !w.sent && bytes.Contains(w.buffer.Bytes(), []byte("RETURN for default")) {
		w.sent = true
		go func() {
			time.Sleep(500 * time.Millisecond)
			_, err := w.input.Write([]byte("\r"))
			w.inputResult <- err
		}()
	}
	return n, err
}

func (w *netbsdMenuCapture) Bytes() []byte { return w.buffer.Bytes() }

// netbsdLiveCapture drives a single root login and checks guest output. The
// marker is split in the echoed command so only the resulting output matches.
type netbsdLiveCapture struct {
	buffer bytes.Buffer
	input  io.Writer
	mirror io.Writer
	cancel context.CancelFunc
	sent   int
	result chan error
}

func (w *netbsdLiveCapture) Write(p []byte) (int, error) {
	if w.mirror != nil {
		if _, err := w.mirror.Write(p); err != nil {
			return 0, err
		}
	}
	n, err := w.buffer.Write(p)
	data := w.buffer.Bytes()
	if w.sent == 0 && bytes.Contains(data, []byte("login:")) {
		w.sent = 1
		go func() { _, err := io.WriteString(w.input, "root\r"); w.result <- err }()
	}
	if w.sent == 1 && regexp.MustCompile(`(?m)[a-zA-Z0-9._-]+# `).Match(data) {
		w.sent = 2
		go func() {
			_, err := io.WriteString(w.input, `if printf 'pouf-storvsp-check\n' > /pouf-storvsp-check && sync && [ "$(cat /pouf-storvsp-check)" = pouf-storvsp-check ] && ping -c 1 -s 1400 10.0.2.2 && ftp -q 10 -H 'Metadata: true' -o /tmp/pouf-vmid 'http://169.254.169.254/metadata/instance/compute/vmId?api-version=2021-08-01&format=text' && [ "$(cat /tmp/pouf-vmid)" = '01234567-89ab-cdef-0123-456789abcdef' ]; then printf 'POUF_FW_NET_%s\n' OK; else printf 'POUF_FW_NET_%s\n' FAIL; fi`+"\r")
			w.result <- err
		}()
	}
	if bytes.Contains(data, []byte("POUF_FW_NET_OK")) || bytes.Contains(data, []byte("POUF_FW_NET_FAIL")) {
		w.cancel()
	}
	return n, err
}

func (w *netbsdLiveCapture) Bytes() []byte { return w.buffer.Bytes() }

// TestTCGPluginInstructionRedirect is a diagnostic, not VMBus emulation. It
// needs a plugin-enabled QEMU implementing public plugin API version 7.
func TestTCGPluginInstructionRedirect(t *testing.T) {
	qemu := os.Getenv("POUF_PLUGIN_QEMU")
	firmware := os.Getenv("POUF_PLUGIN_FIRMWARE")
	if qemu == "" || firmware == "" {
		t.Skip("set POUF_PLUGIN_QEMU and POUF_PLUGIN_FIRMWARE")
	}
	cc := os.Getenv("CC")
	if cc == "" {
		cc = "cc"
	}
	dir := t.TempDir()
	plugin := filepath.Join(dir, "pc-probe.so")
	build := exec.Command(cc, "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-o", plugin, "testdata/tcg_plugin_pc_probe.c")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("compile plugin: %v\n%s", err, output)
	}
	// Write SINT2 with AutoEOI, then execute UD2 as a guard before exiting.
	// The plugin skips both; QEMU's treatment of the MSR alone may vary.
	boot := make([]byte, 512)
	program, err := hex.DecodeString("66b99200004066b8900002006631d20f300f0bbaf400b02aeefaf4")
	if err != nil {
		t.Fatal(err)
	}
	copy(boot, program)
	boot[510], boot[511] = 0x55, 0xaa
	disk := filepath.Join(dir, "probe.raw")
	if err := os.WriteFile(disk, boot, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"-machine", "pc,accel=tcg", "-m", "64", "-L", firmware,
		"-display", "none", "-serial", "none", "-monitor", "none", "-no-reboot",
		"-drive", "file=" + disk + ",if=floppy,format=raw", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"}
	run := func(ctx context.Context, extra ...string) ([]byte, error) {
		return exec.CommandContext(ctx, qemu, append(append([]string(nil), args...), extra...)...).CombinedOutput()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	output, runErr := run(ctx)
	timedOut := ctx.Err() != nil
	cancel()
	var exit *exec.ExitError
	if !timedOut && (!errors.As(runErr, &exit) || exit.ExitCode() == 85) {
		t.Fatalf("unintercepted guest reached the exit or did not start: %v\n%s", runErr, output)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	output, runErr = run(ctx, "-plugin", plugin, "-d", "plugin")
	if !errors.As(runErr, &exit) || exit.ExitCode() != 85 || !bytes.Contains(output, []byte("pouf plugin intercepted WRMSR")) {
		t.Fatalf("intercepted guest did not reach the expected exit: %v\n%s", runErr, output)
	}
}

// This exercises an indexed ICR store in the controlled 32-bit test guest. It
// is not an implementation of Nitro LAPIC behavior for arbitrary guest code.
func TestTCGPluginNitroICRPolicy(t *testing.T) {
	qemu, firmware := os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE")
	archive, header := os.Getenv("POUF_ENA_ARCHIVE"), os.Getenv("POUF_ENA_HEADER_DIR")
	if qemu == "" || firmware == "" || archive == "" || header == "" {
		t.Skip("set POUF_PLUGIN_QEMU, POUF_PLUGIN_FIRMWARE, POUF_ENA_ARCHIVE and POUF_ENA_HEADER_DIR")
	}
	cc := os.Getenv("CC")
	if cc == "" {
		cc = "cc"
	}
	dir := t.TempDir()
	plugin := filepath.Join(dir, "nitro-icr.so")
	build := exec.Command(cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
		"-I"+header, "-I../../cmd/pouf-ena-qemu", "-o", plugin, "testdata/tcg_plugin_nitro_icr_probe.c",
		"-Wl,--whole-archive", archive, "-Wl,--no-whole-archive", "-pthread", "-ldl", "-lm")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("compile Nitro ICR probe: %v\n%s", err, output)
	}
	wrapper := filepath.Join(dir, "qemu")
	script := "#!/bin/sh\nif [ \"$POUF_NITRO_PROBE\" = 1 ]; then\n" +
		"  exec \"$POUF_NITRO_QEMU\" \"$@\" -L \"$POUF_NITRO_FIRMWARE\" -plugin \"$POUF_NITRO_PLUGIN\" -d plugin\nfi\n" +
		"exec \"$POUF_NITRO_QEMU\" \"$@\" -L \"$POUF_NITRO_FIRMWARE\"\n"
	if err := os.WriteFile(wrapper, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		probe, expected, icr, fixed, reenabled string
		wantMismatch                           string
	}{
		{"0", "1", "0x609", "0", "1", ""},
		{"1", "0", "0x609", "0", "0", ""},
		{"1", "0", "0xdead", "0", "0", "disabled bsp icr"},
		{"1", "0", "0x609", "0", "1", "reenabled"},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
		cmd := exec.CommandContext(ctx, "python3", "../../contrib/qemu/test-nitro-ipi.py", wrapper, "--expect-disabled-start", tc.expected, "--expect-disabled-icr", tc.icr, "--expect-disabled-fixed", tc.fixed, "--expect-reenabled-fixed", tc.reenabled)
		cmd.Env = append(os.Environ(), "POUF_NITRO_QEMU="+qemu, "POUF_NITRO_FIRMWARE="+firmware,
			"POUF_NITRO_PLUGIN="+plugin, "POUF_NITRO_PROBE="+tc.probe)
		output, err := cmd.CombinedOutput()
		cancel()
		if tc.wantMismatch != "" {
			if err == nil || !bytes.Contains(bytes.ToLower(output), []byte(tc.wantMismatch)) {
				t.Fatalf("Nitro negative control did not reject incorrect expectation: %v\n%s", err, output)
			}
			continue
		}
		if err != nil {
			t.Fatalf("Nitro ICR probe=%s: %v\n%s", tc.probe, err, output)
		}
		t.Logf("probe=%s: %s", tc.probe, output)
	}
}

// The project-owned wrapper must apply the policy only after a successful
// firmware exit, including after a failed map-key attempt and a system reset.
func TestNitroUEFIExitHook(t *testing.T) {
	qemu, firmware := os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE")
	code, vars := os.Getenv("POUF_PLUGIN_UEFI_CODE"), os.Getenv("POUF_PLUGIN_UEFI_VARS")
	if qemu == "" || firmware == "" || code == "" || vars == "" {
		t.Skip("set POUF_PLUGIN_QEMU, POUF_PLUGIN_FIRMWARE, POUF_PLUGIN_UEFI_CODE and POUF_PLUGIN_UEFI_VARS")
	}
	wrapper := filepath.Join(t.TempDir(), "qemu")
	script := "#!/bin/sh\nexec \"$POUF_NITRO_QEMU\" \"$@\" -L \"$POUF_NITRO_FIRMWARE\"\n"
	if err := os.WriteFile(wrapper, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"--handoff-hook", "--chainloader", "--chainloader-return"} {
		t.Run(strings.TrimPrefix(mode, "--"), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
			defer cancel()
			args := []string{"../../contrib/qemu/test-nitro-uefi-lapic.py", wrapper, "--code", code, "--vars", vars, mode}
			if mode != "--chainloader-return" {
				args = append(args, "--expect-exit", "0xff", "--expect-handoff-masked", "--expect-disabled-start", "1", "--verify-reset")
			}
			cmd := exec.CommandContext(ctx, "python3", args...)
			cmd.Env = append(os.Environ(), "POUF_NITRO_QEMU="+qemu, "POUF_NITRO_FIRMWARE="+firmware)
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("UEFI exit hook: %v\n%s", err, output)
			} else {
				t.Logf("UEFI exit hook: %s", output)
			}
		})
	}
}

func TestNitroUEFIConfigurableBackupBoot(t *testing.T) {
	qemu, firmware := os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE")
	code, vars := os.Getenv("POUF_PLUGIN_UEFI_CODE"), os.Getenv("POUF_PLUGIN_UEFI_VARS")
	if qemu == "" || firmware == "" || code == "" || vars == "" {
		t.Skip("set QEMU and UEFI fixture paths")
	}
	dir := t.TempDir()
	chain := filepath.Join(dir, "chain.efi")
	cmd := exec.Command("python3", "../../contrib/qemu/build-nitro-uefi-chain.py", "--trace", chain)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build chainloader: %v\n%s", err, out)
	}
	contents, err := os.ReadFile(chain)
	if err != nil {
		t.Fatal(err)
	}
	contents, err = patchNitroChainPath(contents, "/EFI/vendor/POUFORG.EFI")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(chain, contents, 0600); err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(dir, "qemu")
	if err := os.WriteFile(wrapper, []byte("#!/bin/sh\nexec \"$POUF_NITRO_QEMU\" \"$@\" -L \"$POUF_NITRO_FIRMWARE\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	cmd = exec.CommandContext(ctx, "python3", "../../contrib/qemu/test-nitro-uefi-lapic.py", wrapper, "--code", code, "--vars", vars, "--chainloader", "--expect-exit", "0xff", "--expect-handoff-masked", "--expect-disabled-start", "1", "--verify-reset")
	cmd.Env = append(os.Environ(), "POUF_NITRO_QEMU="+qemu, "POUF_NITRO_FIRMWARE="+firmware, "POUF_TEST_NITRO_CHAIN_BINARY="+chain, "POUF_TEST_NITRO_VENDOR_CHILD=1")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("configured chainloader: %v\n%s", err, output)
	}
}

// This is a bounded experiment for our 64-bit UEFI fixture, not a general
// interceptor for arbitrary guests or a complete Nitro LAPIC implementation.
func TestTCGPluginNitroUEFIICRPolicy(t *testing.T) {
	qemu, firmware := os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE")
	archive, header := os.Getenv("POUF_ENA_ARCHIVE"), os.Getenv("POUF_ENA_HEADER_DIR")
	code, vars := os.Getenv("POUF_PLUGIN_UEFI_CODE"), os.Getenv("POUF_PLUGIN_UEFI_VARS")
	if qemu == "" || firmware == "" || archive == "" || header == "" || code == "" || vars == "" {
		t.Skip("set POUF_PLUGIN_QEMU, POUF_PLUGIN_FIRMWARE, POUF_ENA_ARCHIVE, POUF_ENA_HEADER_DIR, POUF_PLUGIN_UEFI_CODE and POUF_PLUGIN_UEFI_VARS")
	}
	cc := os.Getenv("CC")
	if cc == "" {
		cc = "cc"
	}
	dir := t.TempDir()
	plugin := filepath.Join(dir, "nitro-icr.so")
	build := exec.Command(cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
		"-I"+header, "-I../../cmd/pouf-ena-qemu", "-o", plugin, "testdata/tcg_plugin_nitro_icr_probe.c",
		"-Wl,--whole-archive", archive, "-Wl,--no-whole-archive", "-pthread", "-ldl", "-lm")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("compile Nitro UEFI ICR probe: %v\n%s", err, output)
	}
	wrapper := filepath.Join(dir, "qemu")
	script := "#!/bin/sh\nif [ \"$POUF_NITRO_PROBE\" = 1 ]; then\n" +
		"  options=\"$POUF_NITRO_PLUGIN,uefi=on\"\n" +
		"  if [ \"$POUF_NITRO_HANDOFF\" = 1 ]; then options=\"$options,handoff=on\"; fi\n" +
		"  if [ \"$POUF_NITRO_CHAIN\" = 1 ]; then options=\"$options,chain=on\"; fi\n" +
		"  exec \"$POUF_NITRO_QEMU\" \"$@\" -L \"$POUF_NITRO_FIRMWARE\" -plugin \"$options\" -d plugin\nfi\n" +
		"exec \"$POUF_NITRO_QEMU\" \"$@\" -L \"$POUF_NITRO_FIRMWARE\"\n"
	if err := os.WriteFile(wrapper, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name                     string
		probe, expected, handoff string
		reset, chain             bool
	}{{"baseline", "0", "1", "0", false, false}, {"interceptor", "1", "0", "0", false, false}, {"handoff", "1", "0", "1", false, false}, {"handoff_reset", "1", "0", "1", true, false}, {"chainloader", "1", "0", "0", false, true}, {"chainloader_moffs", "1", "0", "0", false, true}, {"chainloader_fresh_icr", "1", "0", "0", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
			args := []string{"../../contrib/qemu/test-nitro-uefi-lapic.py", wrapper, "--code", code, "--vars", vars, "--expect-disabled-start", tc.expected, "--expect-matching-icr"}
			if tc.handoff == "1" {
				args = append(args, "--expect-exit", "0xff", "--expect-handoff-masked")
			}
			if tc.chain {
				args = append(args, "--chainloader", "--expect-exit", "0xff", "--expect-handoff-masked", "--expect-disabled-lint-masked", "--expect-chain-interceptor")
			}
			if tc.name == "chainloader_moffs" {
				args = append(args, "--chain-moffs")
			}
			if tc.name == "chainloader_fresh_icr" {
				args = append(args, "--chain-fresh-icr")
			}
			if tc.reset {
				args = append(args, "--verify-reset")
			}
			cmd := exec.CommandContext(ctx, "python3", args...)
			chain := "0"
			if tc.chain {
				chain = "1"
			}
			cmd.Env = append(os.Environ(), "POUF_NITRO_QEMU="+qemu, "POUF_NITRO_FIRMWARE="+firmware,
				"POUF_NITRO_PLUGIN="+plugin, "POUF_NITRO_PROBE="+tc.probe, "POUF_NITRO_HANDOFF="+tc.handoff, "POUF_NITRO_CHAIN="+chain)
			output, err := cmd.CombinedOutput()
			cancel()
			if err != nil {
				t.Fatalf("Nitro UEFI ICR probe=%s handoff=%s reset=%t chain=%t: %v\n%s", tc.probe, tc.handoff, tc.reset, tc.chain, err, output)
			}
			t.Logf("probe=%s handoff=%s reset=%t: %s", tc.probe, tc.handoff, tc.reset, output)
		})
	}
}

// The boot-sector bytes below are assembled from testdata/tcg_plugin_irq_probe.S
// with self_ipi set to 1 and 0, respectively. This keeps the test runnable on
// an ARM host without requiring an x86 cross assembler.
func TestTCGPluginAPICInterrupt(t *testing.T) {
	qemu, firmware := os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE")
	if qemu == "" || firmware == "" {
		t.Skip("set POUF_PLUGIN_QEMU and POUF_PLUGIN_FIRMWARE")
	}
	cc := os.Getenv("CC")
	if cc == "" {
		cc = "cc"
	}
	dir := t.TempDir()
	plugin := filepath.Join(dir, "irq-probe.so")
	build := exec.Command(cc, "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-o", plugin, "testdata/tcg_plugin_irq_probe.c")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("compile plugin: %v\n%s", err, output)
	}
	const control = "fa31c08ed88ec08ed0bc007bb0ffe621e6a1c7064401787cc70646010000c70684019a7cc70686010000c60600050066b8ff01000066bff000e0fe676689076631c066bf8000e0fe67668907fb9066b85100040066bf0003e0fe67668907803e00050172f966b85100040066bf0003e0fe67668907f4ebfdfe0600056631c066bfb000e0fe67668907803e0005027401cfbaf400b02beef4ebfd6650665766bf3001e0fe67668b0766a90200000074126631c066bfb000e0fe67668907665f6658cfbaf400b02ceef4ebfd"
	const injected = "fa31c08ed88ec08ed0bc007bb0ffe621e6a1c7064401607cc70646010000c7068401757cc70686010000c60600050066b8ff01000066bff000e0fe676689076631c066bf8000e0fe67668907fb900f1f465a803e00050172f90f1f465af4ebfdfe060005803e0005027401cfbaf400b02beef4ebfd6650665766bf3001e0fe67668b0766a90200000074126631c066bfb000e0fe67668907665f6658cfbaf400b02ceef4ebfd"
	writeDisk := func(name, code string) string {
		t.Helper()
		program, err := hex.DecodeString(code)
		if err != nil || len(program) > 510 {
			t.Fatalf("invalid test guest: %v", err)
		}
		boot := make([]byte, 512)
		copy(boot, program)
		boot[510], boot[511] = 0x55, 0xaa
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, boot, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	controlDisk, injectedDisk := writeDisk("control.raw", control), writeDisk("injected.raw", injected)
	run := func(disk, pluginArg string, timeout time.Duration) ([]byte, error, bool) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		args := []string{"-machine", "pc,accel=tcg", "-m", "64", "-L", firmware,
			"-display", "none", "-serial", "none", "-monitor", "none", "-no-reboot",
			"-drive", "file=" + disk + ",if=floppy,format=raw", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"}
		if pluginArg != "" {
			args = append(args, "-plugin", pluginArg, "-d", "plugin")
		}
		output, err := exec.CommandContext(ctx, qemu, args...).CombinedOutput()
		return output, err, ctx.Err() != nil
	}
	wantExit := func(output []byte, err error) {
		t.Helper()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 87 {
			t.Fatalf("guest did not receive both interrupts: %v\n%s", err, output)
		}
	}
	output, err, _ := run(controlDisk, "", 30*time.Second)
	wantExit(output, err)
	trace := filepath.Join(dir, "nitro-trace.so")
	traceBuild := exec.Command(cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-pthread", "-o", trace, "testdata/tcg_plugin_nitro_trace.c")
	if output, err := traceBuild.CombinedOutput(); err != nil {
		t.Fatalf("compile APIC trace: %v\n%s", err, output)
	}
	output, err, _ = run(controlDisk, trace+",from=0x7c00,to=0x7e00", 30*time.Second)
	wantExit(output, err)
	for _, evidence := range []string{"addr=fee000f0", "addr=fee00300", "svr=000001ff"} {
		if !bytes.Contains(output, []byte(evidence)) {
			t.Fatalf("missing APIC trace %q:\n%s", evidence, output)
		}
	}
	if bytes.Contains(output, []byte("pouf APIC trace site limit reached")) {
		t.Fatalf("APIC trace was incomplete:\n%s", output)
	}
	output, err, timedOut := run(injectedDisk, plugin, 3*time.Second)
	if !timedOut || bytes.Count(output, []byte("pouf msi write result=0")) != 2 {
		t.Fatalf("without EOI, expected the second interrupt to remain pending: %v\n%s", err, output)
	}
	output, err, _ = run(injectedDisk, plugin+",auto-eoi=on", 30*time.Second)
	wantExit(output, err)
	if bytes.Count(output, []byte("pouf msi write result=0")) != 2 || bytes.Count(output, []byte("pouf interrupt entry vector=0x51")) != 2 || bytes.Count(output, []byte("pouf eoi write result=0")) != 2 {
		t.Fatalf("missing interrupt or EOI evidence:\n%s", output)
	}
	output, err, _ = run(injectedDisk, plugin+",auto-eoi=on,priority-test=on", 30*time.Second)
	wantExit(output, err)
	if bytes.Count(output, []byte("pouf higher MSI write result=0")) != 2 || bytes.Count(output, []byte("pouf auto-eoi deferred for higher vector")) != 2 || bytes.Count(output, []byte("pouf interrupt entry vector=0x51")) != 2 || bytes.Count(output, []byte("pouf eoi write result=0")) != 2 {
		t.Fatalf("interrupt priority evidence missing:\n%s", output)
	}
}

// The guest provides a known executable trampoline and scratch address. This
// tests the pinned plugin runtime, not arbitrary guest interrupt redirection.
func TestTCGPluginX2APICInterrupt(t *testing.T) {
	qemu, firmware := os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE")
	if qemu == "" || firmware == "" {
		t.Skip("set POUF_PLUGIN_QEMU and POUF_PLUGIN_FIRMWARE")
	}
	cc := os.Getenv("CC")
	if cc == "" {
		cc = "cc"
	}
	plugin := filepath.Join(t.TempDir(), "x2apic.so")
	build := exec.Command(cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-o", plugin, "testdata/tcg_plugin_x2apic_probe.c")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("compile x2APIC plugin: %v\n%s", err, output)
	}
	run := func(options string, timeout time.Duration) ([]byte, error, bool) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		args := []string{"-machine", "pc,accel=tcg", "-cpu", "max", "-smp", "1", "-m", "64", "-L", firmware,
			"-display", "none", "-serial", "none", "-monitor", "none", "-no-reboot",
			"-drive", "file=testdata/tcg_plugin_x2apic.raw,if=floppy,format=raw,readonly=on",
			"-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-plugin", plugin + options, "-d", "plugin"}
		output, err := exec.CommandContext(ctx, qemu, args...).CombinedOutput()
		return output, err, ctx.Err() != nil
	}
	output, err, timedOut := run("", 3*time.Second)
	if !timedOut || bytes.Count(output, []byte("pouf x2 MSI injected")) != 2 {
		t.Fatalf("second interrupt should remain pending without EOI: %v\n%s", err, output)
	}
	for _, priority := range []bool{false, true} {
		options := ",redirect=on"
		if priority {
			options += ",priority=on"
		}
		output, err, timedOut = run(options, 30*time.Second)
		var exit *exec.ExitError
		if timedOut || !errors.As(err, &exit) || exit.ExitCode() != 101 ||
			bytes.Count(output, []byte("pouf x2 MSI injected")) != 2 ||
			bytes.Count(output, []byte("pouf x2 guest trampoline acknowledged")) != 2 {
			t.Fatalf("x2APIC guest failed (priority=%v): %v\n%s", priority, err, output)
		}
		if priority && (bytes.Count(output, []byte("pouf x2 higher MSI injected")) != 2 || bytes.Count(output, []byte("pouf x2 higher vector remains in service")) != 2) {
			t.Fatalf("higher priority vector was not preserved:\n%s", output)
		}
	}
	output, err, timedOut = run(",redirect=on,priority=on,nmi=on", 30*time.Second)
	var exit *exec.ExitError
	if timedOut || !errors.As(err, &exit) || exit.ExitCode() != 101 ||
		bytes.Count(output, []byte("pouf x2 nested NMI injected")) != 2 ||
		bytes.Count(output, []byte("pouf x2 nested interrupt not redirected")) != 2 ||
		bytes.Count(output, []byte("pouf x2 nested NMI handler entered")) != 2 ||
		bytes.Count(output, []byte("pouf x2 higher vector remains in service")) != 2 ||
		bytes.Count(output, []byte("pouf x2 guest trampoline acknowledged")) != 2 {
		t.Fatalf("nested NMI corrupted the pending interrupt: %v\n%s", err, output)
	}
	output, err, timedOut = run(",redirect=on,priority=on,nmi=on,unsafe=on", 3*time.Second)
	if !timedOut || !bytes.Contains(output, []byte("pouf x2 nested NMI handler entered")) {
		t.Fatalf("unprotected nested redirection should not complete: %v\n%s", err, output)
	}
}

// The synthetic boot sector is assembled from testdata/tcg_plugin_smp_irq_probe.S.
// It starts APIC ID 1, which halts between interrupts and never issues EOI.
func TestTCGPluginIdleVCPUInterrupt(t *testing.T) {
	qemu, firmware := os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE")
	if qemu == "" || firmware == "" {
		t.Skip("set POUF_PLUGIN_QEMU and POUF_PLUGIN_FIRMWARE")
	}
	cc := os.Getenv("CC")
	if cc == "" {
		cc = "cc"
	}
	dir := t.TempDir()
	plugin := filepath.Join(dir, "smp-irq-probe.so")
	build := exec.Command(cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-o", plugin, "testdata/tcg_plugin_smp_irq_probe.c")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("compile plugin: %v\n%s", err, output)
	}
	const code = "fafc31c08ed88ec08ed0bc007bb0ffe621e6a1c7064401a37cc70646010000c606000500c606010500beb87cbf0090b93200f3a466b8ff01000066bff000e0fe6766890766bf1003e0fe66b8000000016766890766bf0003e0fe66b800c5000067668907e8310066b80085000067668907e8240066b80906000067668907e8170066b80906000067668907803e00050175f90f1f465aebfa66b900000200f390e2fcc3fe060105803e0105027401cfbaf400b02deef4ebfdfa31c08ed88ec08ed0bc007866b8ff01000066bff000e0fe676689076631c066bf8000e0fe67668907fbc606000501f4ebfd"
	program, err := hex.DecodeString(code)
	if err != nil || len(program) > 510 {
		t.Fatalf("invalid test guest: %v", err)
	}
	boot := make([]byte, 512)
	copy(boot, program)
	boot[510], boot[511] = 0x55, 0xaa
	disk := filepath.Join(dir, "smp.raw")
	if err := os.WriteFile(disk, boot, 0600); err != nil {
		t.Fatal(err)
	}
	run := func(pluginArg string, timeout time.Duration) ([]byte, error, bool) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		args := []string{"-machine", "pc", "-accel", "tcg,thread=multi", "-smp", "2", "-m", "64", "-L", firmware,
			"-display", "none", "-serial", "none", "-monitor", "none", "-no-reboot",
			"-drive", "file=" + disk + ",if=floppy,format=raw", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
			"-plugin", pluginArg, "-d", "plugin"}
		output, err := exec.CommandContext(ctx, qemu, args...).CombinedOutput()
		return output, err, ctx.Err() != nil
	}
	output, err, timedOut := run(plugin, 4*time.Second)
	if !timedOut || bytes.Count(output, []byte("pouf AP1 MSI result=0")) != 2 || bytes.Count(output, []byte("pouf AP1 interrupt vector=0x51")) != 1 {
		t.Fatalf("without EOI the AP must handle only the first MSI: %v\n%s", err, output)
	}
	output, err, _ = run(plugin+",auto-eoi=on", 30*time.Second)
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 91 || bytes.Count(output, []byte("pouf AP1 MSI result=0")) != 2 || bytes.Count(output, []byte("pouf AP1 interrupt vector=0x51")) != 2 || bytes.Count(output, []byte("pouf AP1 EOI result=0")) != 2 || bytes.Count(output, []byte("pouf AP1 resumed with MSI pending")) < 2 {
		t.Fatalf("idle AP did not wake for both MSIs: %v\n%s", err, output)
	}
}

// This bounded experiment issues an MSI in the single vCPU's idle callback.
// It does not provide an asynchronous timer or a production VMBus frontend.
func TestTCGPluginIdleCallbackInterrupt(t *testing.T) {
	qemu, firmware := os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE")
	if qemu == "" || firmware == "" {
		t.Skip("set POUF_PLUGIN_QEMU and POUF_PLUGIN_FIRMWARE")
	}
	cc := os.Getenv("CC")
	if cc == "" {
		cc = "cc"
	}
	plugin := filepath.Join(t.TempDir(), "idle-timer.so")
	build := exec.Command(cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-o", plugin, "testdata/tcg_plugin_idle_timer_probe.c")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("compile idle plugin: %v\n%s", err, output)
	}
	run := func(inject, late bool, timeout time.Duration) ([]byte, error, bool) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		arg := plugin
		if inject {
			arg += ",inject=on"
		}
		if late {
			arg += ",late=on"
		}
		args := []string{"-machine", "pc,accel=tcg", "-smp", "1", "-m", "64", "-L", firmware,
			"-display", "none", "-serial", "none", "-monitor", "none", "-no-reboot",
			"-drive", "file=testdata/tcg_plugin_idle_timer.raw,if=floppy,format=raw,readonly=on",
			"-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-plugin", arg, "-d", "plugin"}
		output, err := exec.CommandContext(ctx, qemu, args...).CombinedOutput()
		return output, err, ctx.Err() != nil
	}
	output, err, timedOut := run(false, false, 3*time.Second)
	if !timedOut || !bytes.Contains(output, []byte("pouf idle callback entered")) || bytes.Count(output, []byte("pouf guest executed HLT")) != 1 {
		t.Fatalf("guest should remain halted without injection: %v\n%s", err, output)
	}
	output, err, timedOut = run(true, false, 30*time.Second)
	var exit *exec.ExitError
	if timedOut || !errors.As(err, &exit) || exit.ExitCode() != 93 ||
		bytes.Count(output, []byte("pouf idle callback entered")) != 2 ||
		bytes.Count(output, []byte("pouf idle MSI accepted")) != 2 {
		t.Fatalf("guest did not wake twice from the idle callback: %v\n%s", err, output)
	}
	output, err, timedOut = run(true, true, 30*time.Second)
	beforeReady, _, found := bytes.Cut(output, []byte("pouf late idle event ready"))
	if timedOut || !errors.As(err, &exit) || exit.ExitCode() != 93 ||
		bytes.Count(output, []byte("pouf idle callback entered")) < 3 ||
		!found || bytes.Count(beforeReady, []byte("pouf guest executed HLT")) != 1 ||
		bytes.Count(output, []byte("pouf idle MSI accepted")) != 2 {
		t.Fatalf("guest did not wake after the delayed idle event: %v\n%s", err, output)
	}
}

// This single-vCPU diagnostic forwards guest WRMSRs and VMCALLs to the Go
// partition. Its bounded RAM callbacks and instruction scope are not a backend.
func TestTCGPluginVMBusContactAndOffer(t *testing.T) {
	qemu, firmware := os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE")
	archive, header := os.Getenv("POUF_PLUGIN_VMBUS_ARCHIVE"), os.Getenv("POUF_PLUGIN_VMBUS_HEADER")
	if qemu == "" || firmware == "" || archive == "" || header == "" {
		t.Skip("set POUF_PLUGIN_QEMU, POUF_PLUGIN_FIRMWARE, POUF_PLUGIN_VMBUS_ARCHIVE and POUF_PLUGIN_VMBUS_HEADER")
	}
	cc := os.Getenv("CC")
	if cc == "" {
		cc = "cc"
	}
	dir := t.TempDir()
	plugin := filepath.Join(dir, "vmbus-probe.so")
	build := exec.Command(cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
		"-I"+filepath.Dir(header), "-I../../cmd/pouf-vmbus-qemu", "-o", plugin,
		"testdata/tcg_plugin_vmbus_probe.c", "-Wl,--whole-archive", archive,
		"-Wl,--no-whole-archive", "-pthread", "-ldl", "-lm")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("compile plugin: %v\n%s", err, output)
	}
	// Assembled from testdata/tcg_plugin_vmbus_probe.S; no x86 cross-compiler
	// is required to run this test on an ARM build host.
	const code = "fafc31c08ed88ec08ed0bc007bb0ffe621e6a1c7064002097dc70642020000c60600070066b8ff01000066bff000e0fe676689076631c066bf8000e0fe67668907bf0010b90052f3aa66c7060010efbeadde66b98300004066b8011000006631d20f3066b98200004066b8012000006631d20f3066b99200004066b8900002006631d20f3066b98000004066b8010000006631d20f3066833e0010000f85350166c70600600100000066c70608600100000066c7060c602800000066c70610600e00000066c70618600000030066c70620600030000066c70628600040000066c70630600050000066b95c00000066ba0060000066b8efbeaddefb900f01c16685c00f85cf00f4ebfd803e000700756f66833e10120f0f85bb00c60600070166c70600120000000066b9840000406631c06631d20f30bf0061b9000131c0f3aa66c70600610100000066c70608610100000066c7060c610800000066c70610610300000066b95c00000066ba0061000066b8efbeadde0f01c16685c07557cf66833e101201754e66813e1812394f1657754366813e1c121591784e753866813e2012ab55382f752d66813e24123bd5422d752266b9830000406631c06631d20f3066813e0010efbeadde7509baf400b02eeef4ebfdbaf400b02feef4ebfd"
	program, err := hex.DecodeString(code)
	if err != nil || len(program) > 510 {
		t.Fatalf("invalid test guest: %v", err)
	}
	boot := make([]byte, 512)
	copy(boot, program)
	boot[510], boot[511] = 0x55, 0xaa
	disk := filepath.Join(dir, "vmbus.raw")
	if err := os.WriteFile(disk, boot, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"-machine", "pc,accel=tcg", "-smp", "1", "-m", "64", "-L", firmware,
		"-display", "none", "-serial", "none", "-monitor", "none", "-no-reboot",
		"-drive", "file=" + disk + ",if=floppy,format=raw", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"}
	run := func(pluginArg string, timeout time.Duration) ([]byte, error, bool) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		command := append([]string(nil), args...)
		if pluginArg != "" {
			command = append(command, "-plugin", pluginArg, "-d", "plugin")
		}
		output, err := exec.CommandContext(ctx, qemu, command...).CombinedOutput()
		return output, err, ctx.Err() != nil
	}
	output, err, timedOut := run("", 3*time.Second)
	var exit *exec.ExitError
	if !timedOut && (!errors.As(err, &exit) || exit.ExitCode() == 93) {
		t.Fatalf("guest reached the VMBus exit without the plugin: %v\n%s", err, output)
	}
	output, err, timedOut = run(plugin+",no-eoi=on", 3*time.Second)
	if !timedOut || bytes.Count(output, []byte("pouf VMBus MSI delivered")) != 1 || !bytes.Contains(output, []byte("pouf guest hypercall control=5c input=6100 status=0")) {
		t.Fatalf("guest did not block after the first AutoEOI interrupt without EOI: %v\n%s", err, output)
	}
	output, err, _ = run(plugin, 30*time.Second)
	if !errors.As(err, &exit) || exit.ExitCode() != 93 || bytes.Count(output, []byte("pouf VMBus MSI delivered")) != 2 || bytes.Count(output, []byte("pouf VMBus auto EOI delivered")) != 2 || bytes.Count(output, []byte("pouf SynIC page overlay updated")) != 3 || !bytes.Contains(output, []byte("pouf guest registers discovered")) || !bytes.Contains(output, []byte("pouf guest WRMSR reg=40000092 value=20090")) || !bytes.Contains(output, []byte("pouf guest WRMSR reg=40000084 value=0")) || !bytes.Contains(output, []byte("pouf guest hypercall control=5c input=6000 status=0")) || !bytes.Contains(output, []byte("pouf guest hypercall control=5c input=6100 status=0")) {
		t.Fatalf("guest did not receive contact and offer: %v\n%s", err, output)
	}
}

// The small disk fixtures are built from tcg_plugin_hypercall_page_probe.S
// (usercheck=0/1), tcg_plugin_hypercall_real_probe.S, and
// tcg_plugin_hypercall_long_probe.S.
func TestTCGPluginHypercallPage(t *testing.T) {
	qemu, firmware := os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE")
	archive, header := os.Getenv("POUF_PLUGIN_VMBUS_ARCHIVE"), os.Getenv("POUF_PLUGIN_VMBUS_HEADER")
	if qemu == "" || firmware == "" || archive == "" || header == "" {
		t.Skip("set POUF_PLUGIN_QEMU, POUF_PLUGIN_FIRMWARE, POUF_PLUGIN_VMBUS_ARCHIVE and POUF_PLUGIN_VMBUS_HEADER")
	}
	cc := os.Getenv("CC")
	if cc == "" {
		cc = "cc"
	}
	dir := t.TempDir()
	plugin := filepath.Join(dir, "hypercall-probe.so")
	build := exec.Command(cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
		"-I"+filepath.Dir(header), "-I../../cmd/pouf-vmbus-qemu", "-o", plugin,
		"testdata/tcg_plugin_vmbus_probe.c", "-Wl,--whole-archive", archive,
		"-Wl,--no-whole-archive", "-pthread", "-ldl", "-lm")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("compile plugin: %v\n%s", err, output)
	}
	for _, tc := range []struct {
		name, file, evidence string
		code                 int
	}{
		{"kernel", "testdata/tcg_plugin_hypercall_kernel.raw", "pouf hypercall accepted protected=1 cpl=0", 97},
		{"user", "testdata/tcg_plugin_hypercall_user.raw", "pouf hypercall rejected protected=1 cpl=3", 101},
		{"real", "testdata/tcg_plugin_hypercall_real.raw", "pouf hypercall rejected protected=0 cpl=0", 101},
		{"long", "testdata/tcg_plugin_hypercall_long.raw", "pouf hypercall accepted protected=1 cpl=0", 97},
		{"long_alt", "testdata/tcg_plugin_hypercall_long_alt.raw", "pouf hypercall accepted protected=1 cpl=0", 97},
		{"long_wrong_mode", "testdata/tcg_plugin_hypercall_long.raw", "pouf guest hypercall control=1001deadbeef input=fee000000001005d status=3", 99},
	} {
		t.Run(tc.name, func(t *testing.T) {
			image, err := os.ReadFile(tc.file)
			if err != nil || len(image) < 512 || image[510] != 0x55 || image[511] != 0xaa {
				t.Fatalf("invalid guest image: %v", err)
			}
			disk := filepath.Join(t.TempDir(), "guest.raw")
			if err := os.WriteFile(disk, image, 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			pluginArgs := plugin + ",page=on"
			if tc.name == "long_wrong_mode" {
				pluginArgs += ",force32=on"
			}
			args := []string{"-machine", "pc,accel=tcg", "-smp", "1", "-m", "64", "-L", firmware,
				"-display", "none", "-serial", "none", "-monitor", "none", "-no-reboot",
				"-drive", "file=" + disk + ",if=floppy,format=raw", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
				"-plugin", pluginArgs, "-d", "plugin"}
			output, err := exec.CommandContext(ctx, qemu, args...).CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != tc.code || !bytes.Contains(output, []byte(tc.evidence)) {
				t.Fatalf("unexpected guest outcome: %v\n%s", err, output)
			}
			if tc.name == "kernel" || tc.name == "user" {
				for _, evidence := range []string{"pouf guest CPUID leaf=40000000", "pouf guest CPUID leaf=40000001", "pouf guest CPUID leaf=40000003", "pouf guest CPUID leaf=40000005", "pouf guest CPUID leaf=400000ff"} {
					if !bytes.Contains(output, []byte(evidence)) {
						t.Fatalf("missing discovery evidence %q:\n%s", evidence, output)
					}
				}
				for _, reg := range []string{"40000002", "40000081", "40000001"} {
					if !bytes.Contains(output, []byte("pouf guest RDMSR reg="+reg)) {
						t.Fatalf("missing MSR read %s:\n%s", reg, output)
					}
				}
				if bytes.Count(output, []byte("pouf guest RDMSR reg=40000020")) != 2 {
					t.Fatalf("missing counter reads:\n%s", output)
				}
			}
			if tc.name == "kernel" {
				for _, reg := range []string{"40000083", "40000092"} {
					if !bytes.Contains(output, []byte("pouf guest RDMSR reg="+reg)) {
						t.Fatalf("missing SynIC read %s:\n%s", reg, output)
					}
				}
				if bytes.Count(output, []byte(tc.evidence)) != 4 || !bytes.Contains(output, []byte("pouf guest hypercall control=10000005c input=6000 status=3")) || !bytes.Contains(output, []byte("pouf guest hypercall control=1005d input=1000000000000 status=3")) || bytes.Count(output, []byte("pouf VMBus auto EOI delivered")) != 2 || !bytes.Contains(output, []byte("pouf hypercall page enabled")) || !bytes.Contains(output, []byte("pouf hypercall page moved")) || !bytes.Contains(output, []byte("pouf hypercall page restored")) {
					t.Fatalf("missing hypercall-page or VMBus evidence:\n%s", output)
				}
			} else if tc.name == "long_wrong_mode" {
				if bytes.Contains(output, []byte("pouf guest hypercall control=5c input=6000")) {
					t.Fatalf("wrong mode reached contact:\n%s", output)
				}
			} else if tc.name == "long" || tc.name == "long_alt" {
				if tc.name == "long_alt" && !bytes.Contains(output, []byte("pouf guest WRMSR reg=40000092 value=200a1")) {
					t.Fatalf("alternate SynIC vector was not configured:\n%s", output)
				}
				if bytes.Count(output, []byte("pouf VMBus auto EOI delivered")) != 2 || !bytes.Contains(output, []byte("pouf fixture caller mode=64")) || !bytes.Contains(output, []byte("pouf fixture caller mode=32")) || bytes.Count(output, []byte("pouf guest hypercall control=1005d input=1001 status=12")) != 2 {
					t.Fatalf("missing x64 AutoEOI or mode detection:\n%s", output)
				}
				for _, evidence := range []string{"pouf guest hypercall control=1005d input=1001 status=12", "pouf guest hypercall control=5c input=6000 status=0", "pouf guest hypercall control=5c input=6100 status=0", "pouf hypercall page restored"} {
					if !bytes.Contains(output, []byte(evidence)) {
						t.Fatalf("missing x64 guest evidence %q:\n%s", evidence, output)
					}
				}
			} else if bytes.Contains(output, []byte("pouf hypercall accepted")) || bytes.Contains(output, []byte("pouf VMBus MSI delivered")) {
				t.Fatalf("rejected guest unexpectedly invoked VMBus:\n%s", output)
			}
		})
	}
}

func TestTCGHypercallGuestImagesMatchSources(t *testing.T) {
	assembler, err := exec.LookPath("x86_64-linux-gnu-as")
	if err != nil {
		t.Skip("x86 cross-binutils are not installed")
	}
	linker, err := exec.LookPath("x86_64-linux-gnu-ld")
	if err != nil {
		t.Skip("x86 cross-binutils are not installed")
	}
	objcopy, err := exec.LookPath("x86_64-linux-gnu-objcopy")
	if err != nil {
		t.Skip("x86 cross-binutils are not installed")
	}
	for _, tc := range []struct {
		name, source, image, define string
	}{
		{"kernel", "testdata/tcg_plugin_hypercall_page_probe.S", "testdata/tcg_plugin_hypercall_kernel.raw", "usercheck=0"},
		{"user", "testdata/tcg_plugin_hypercall_page_probe.S", "testdata/tcg_plugin_hypercall_user.raw", "usercheck=1"},
		{"real", "testdata/tcg_plugin_hypercall_real_probe.S", "testdata/tcg_plugin_hypercall_real.raw", ""},
		{"long", "testdata/tcg_plugin_hypercall_long_probe.S", "testdata/tcg_plugin_hypercall_long.raw", ""},
		{"long_alt", "testdata/tcg_plugin_hypercall_long_probe.S", "testdata/tcg_plugin_hypercall_long_alt.raw", "sintvector=0xa1"},
		{"cpuid_alias", "testdata/tcg_plugin_cpuid_alias_probe.S", "testdata/tcg_plugin_cpuid_alias.raw", ""},
		{"cpuid_kernel_alias", "testdata/tcg_plugin_cpuid_kernel_alias_probe.S", "testdata/tcg_plugin_cpuid_kernel_alias.raw", ""},
		{"hypercall_kernel_alias", "testdata/tcg_plugin_hypercall_kernel_alias_probe.S", "testdata/tcg_plugin_hypercall_kernel_alias.raw", ""},
		{"hypercall_markerless", "testdata/tcg_plugin_hypercall_kernel_alias_probe.S", "testdata/tcg_plugin_hypercall_markerless.raw", "markerless=1"},
		{"rdmsr_kernel_alias", "testdata/tcg_plugin_msr_kernel_alias_probe.S", "testdata/tcg_plugin_rdmsr_kernel_alias.raw", "use_write=0"},
		{"wrmsr_kernel_alias", "testdata/tcg_plugin_msr_kernel_alias_probe.S", "testdata/tcg_plugin_wrmsr_kernel_alias.raw", "use_write=1"},
		{"pm_timer_kernel_alias", "testdata/tcg_plugin_pm_kernel_alias_probe.S", "testdata/tcg_plugin_pm_kernel_alias_0.raw", "io_kind=0"},
		{"pm_in8_kernel_alias", "testdata/tcg_plugin_pm_kernel_alias_probe.S", "testdata/tcg_plugin_pm_kernel_alias_1.raw", "io_kind=1"},
		{"pm_out8_kernel_alias", "testdata/tcg_plugin_pm_kernel_alias_probe.S", "testdata/tcg_plugin_pm_kernel_alias_2.raw", "io_kind=2"},
		{"pm_in16_kernel_alias", "testdata/tcg_plugin_pm_kernel_alias_probe.S", "testdata/tcg_plugin_pm_kernel_alias_3.raw", "io_kind=3"},
		{"pm_out16_kernel_alias", "testdata/tcg_plugin_pm_kernel_alias_probe.S", "testdata/tcg_plugin_pm_kernel_alias_4.raw", "io_kind=4"},
		{"idle_timer", "testdata/tcg_plugin_idle_timer_probe.S", "testdata/tcg_plugin_idle_timer.raw", ""},
		{"x2apic", "testdata/tcg_plugin_x2apic_probe.S", "testdata/tcg_plugin_x2apic.raw", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			object, elf, raw := filepath.Join(dir, "guest.o"), filepath.Join(dir, "guest.elf"), filepath.Join(dir, "guest.raw")
			asArgs := []string{"--32", "-I", "testdata"}
			if tc.define != "" {
				asArgs = append(asArgs, "--defsym", tc.define)
			}
			asArgs = append(asArgs, "-o", object, tc.source)
			for _, command := range [][]string{
				append([]string{assembler}, asArgs...),
				{linker, "-m", "elf_i386", "-Ttext", "0x7c00", "-e", "_start", "-o", elf, object},
				{objcopy, "-O", "binary", elf, raw},
			} {
				if output, err := exec.Command(command[0], command[1:]...).CombinedOutput(); err != nil {
					t.Fatalf("assemble guest: %v\n%s", err, output)
				}
			}
			actual, err := os.ReadFile(raw)
			if err != nil {
				t.Fatal(err)
			}
			want, err := os.ReadFile(tc.image)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(actual, want) {
				t.Fatal("guest image differs from its assembly source")
			}
		})
	}
}

func TestTCGX2APICTrampolineMatchesSource(t *testing.T) {
	assembler, err := exec.LookPath("x86_64-linux-gnu-as")
	if err != nil {
		t.Skip("x86 cross-binutils are not installed")
	}
	objcopy, err := exec.LookPath("x86_64-linux-gnu-objcopy")
	if err != nil {
		t.Skip("x86 cross-binutils are not installed")
	}
	linker, err := exec.LookPath("x86_64-linux-gnu-ld")
	if err != nil {
		t.Skip("x86 cross-binutils are not installed")
	}
	dir := t.TempDir()
	object, elf, raw := filepath.Join(dir, "helper.o"), filepath.Join(dir, "helper.elf"), filepath.Join(dir, "helper.bin")
	for _, command := range [][]string{
		{assembler, "--64", "-o", object, "testdata/tcg_plugin_x2apic_trampoline.S"},
		{linker, "-m", "elf_x86_64", "-Ttext", "0", "-e", "_start", "-o", elf, object},
		{objcopy, "-O", "binary", "-j", ".text", elf, raw},
	} {
		if output, err := exec.Command(command[0], command[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("assemble x2APIC helper: %v\n%s", err, output)
		}
	}
	actual, err := os.ReadFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile("testdata/tcg_plugin_x2apic_trampoline.bin")
	if err != nil {
		t.Fatal(err)
	}
	header, err := os.ReadFile("testdata/tcg_plugin_x2apic_trampoline.h")
	if err != nil {
		t.Fatal(err)
	}
	var embedded []byte
	for _, match := range regexp.MustCompile(`0x([0-9a-f]{2})`).FindAllSubmatch(header, -1) {
		b, err := hex.DecodeString(string(match[1]))
		if err != nil {
			t.Fatal(err)
		}
		embedded = append(embedded, b...)
	}
	if !bytes.Equal(actual, binary) || !bytes.Equal(actual, embedded) || len(actual) != 0x89 {
		t.Fatal("x2APIC helper source, binary, and C header differ")
	}
}

// The fixture exercises network framing and storage lease/I/O callbacks using
// a real nonblocking Unix socket and a disposable file, without a guest.
func TestTCGPluginDeviceBackends(t *testing.T) {
	header := os.Getenv("POUF_PLUGIN_VMBUS_HEADER")
	if header == "" {
		t.Skip("set POUF_PLUGIN_VMBUS_HEADER")
	}
	cc := os.Getenv("CC")
	if cc == "" {
		cc = "cc"
	}
	binary := filepath.Join(t.TempDir(), "net-stream-test")
	build := exec.Command(cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-pthread", "-ffunction-sections", "-fdata-sections",
		"-I"+filepath.Dir(header), "-I../../cmd/pouf-vmbus-qemu", "-Wl,--gc-sections", "-o", binary,
		"testdata/tcg_plugin_device_backends_test.c")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("compile stream test: %v\n%s", err, output)
	}
	if output, err := exec.Command(binary).CombinedOutput(); err != nil {
		t.Fatalf("stream test: %v\n%s", err, output)
	}
}

// A user-mode code page is executed through two virtual aliases. The live
// guest PC must be based on the currently executing translation, not the
// virtual address where the shared block was first translated.
func TestTCGPluginCPUIDAlias(t *testing.T) {
	qemu, firmware := os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE")
	archive, header := os.Getenv("POUF_PLUGIN_VMBUS_ARCHIVE"), os.Getenv("POUF_PLUGIN_VMBUS_HEADER")
	if qemu == "" || firmware == "" || archive == "" || header == "" {
		t.Skip("set the POUF_PLUGIN QEMU, firmware, archive and header variables")
	}
	cc := os.Getenv("CC")
	if cc == "" {
		cc = "cc"
	}
	dir := t.TempDir()
	plugin := filepath.Join(dir, "alias-probe.so")
	build := exec.Command(cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-I"+filepath.Dir(header), "-I../../cmd/pouf-vmbus-qemu", "-o", plugin, "testdata/tcg_plugin_vmbus_probe.c", "-Wl,--whole-archive", archive, "-Wl,--no-whole-archive", "-pthread", "-ldl", "-lm")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("compile plugin: %v\n%s", err, output)
	}
	image, err := os.ReadFile("testdata/tcg_plugin_cpuid_alias.raw")
	if err != nil {
		t.Fatal(err)
	}
	disk := filepath.Join(dir, "guest.raw")
	if err := os.WriteFile(disk, image, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	args := []string{"-machine", "pc,accel=tcg", "-smp", "1", "-m", "64", "-L", firmware, "-display", "none", "-serial", "none", "-monitor", "none", "-no-reboot", "-drive", "file=" + disk + ",if=floppy,format=raw", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-plugin", plugin + ",page=on,guest=on", "-d", "plugin"}
	output, err := exec.CommandContext(ctx, qemu, args...).CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 97 || !bytes.Contains(output, []byte("pouf CPUID reused translation")) || bytes.Count(output, []byte("pouf guest CPUID leaf=40000000")) < 2 {
		t.Fatalf("alias guest did not complete both CPUIDs: %v\n%s", err, output)
	}
	// With the old static translation-time PC the second call continues in
	// the first mapping, which the guest detects via RIP-relative addressing.
	for i := range args {
		if args[i] == plugin+",page=on,guest=on" {
			args[i] += ",static-pc=on"
		}
	}
	output, err = exec.CommandContext(ctx, qemu, args...).CombinedOutput()
	exit = nil
	if !errors.As(err, &exit) || exit.ExitCode() != 99 {
		t.Fatalf("static-PC negative control unexpectedly succeeded: %v\n%s", err, output)
	}
	// Repeat through high canonical supervisor aliases. The static-PC control
	// must fail before testing the guarded long-mode continuation.
	image, err = os.ReadFile("testdata/tcg_plugin_cpuid_kernel_alias.raw")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(disk, image, 0600); err != nil {
		t.Fatal(err)
	}
	output, err = exec.CommandContext(ctx, qemu, args...).CombinedOutput()
	exit = nil
	if !errors.As(err, &exit) || exit.ExitCode() != 99 {
		t.Fatalf("supervisor static-PC negative control unexpectedly succeeded: %v\n%s", err, output)
	}
	for i := range args {
		if args[i] == plugin+",page=on,guest=on,static-pc=on" {
			args[i] = plugin + ",page=on,guest=on"
		}
	}
	output, err = exec.CommandContext(ctx, qemu, args...).CombinedOutput()
	exit = nil
	if !errors.As(err, &exit) || exit.ExitCode() != 97 || !bytes.Contains(output, []byte("pouf CPUID reused translation pc=ffff")) {
		t.Fatalf("supervisor alias guest did not complete both CPUIDs: %v\n%s", err, output)
	}
	for _, tc := range []struct{ image, evidence string }{
		{"testdata/tcg_plugin_rdmsr_kernel_alias.raw", "pouf guest RDMSR reg=40000002"},
		{"testdata/tcg_plugin_wrmsr_kernel_alias.raw", "pouf guest WRMSR reg=40000080"},
		{"testdata/tcg_plugin_hypercall_kernel_alias.raw", "pouf guest hypercall control=1005d input=1001 status=12"},
		{"testdata/tcg_plugin_hypercall_markerless.raw", "pouf high-half hypercall mode inferred"},
	} {
		image, err = os.ReadFile(tc.image)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(disk, image, 0600); err != nil {
			t.Fatal(err)
		}
		output, err = exec.CommandContext(ctx, qemu, args...).CombinedOutput()
		exit = nil
		if !errors.As(err, &exit) || exit.ExitCode() != 97 || bytes.Count(output, []byte(tc.evidence)) != 2 {
			t.Fatalf("instruction alias guest %s did not complete both calls: %v\n%s", tc.image, err, output)
		}
		for i := range args {
			if args[i] == plugin+",page=on,guest=on" {
				args[i] += ",static-pc=on"
			}
		}
		output, err = exec.CommandContext(ctx, qemu, args...).CombinedOutput()
		exit = nil
		if !errors.As(err, &exit) || exit.ExitCode() != 99 {
			t.Fatalf("instruction static-PC negative control %s unexpectedly succeeded: %v\n%s", tc.image, err, output)
		}
		for i := range args {
			if args[i] == plugin+",page=on,guest=on,static-pc=on" {
				args[i] = plugin + ",page=on,guest=on"
			}
		}
	}
	pmPlugin := plugin + ",page=on,guest=on,sec-entry=0x100000,sec-fv=0x100000,firmware-hyperv=on,firmware-timer-probe=on,firmware-timer-expire=on,idle-pump=on,firmware-timer-deliver=on,firmware-continue=on,firmware-boot=on,firmware-guest=on"
	for kind := 0; kind < 5; kind++ {
		image, err = os.ReadFile(fmt.Sprintf("testdata/tcg_plugin_pm_kernel_alias_%d.raw", kind))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(disk, image, 0600); err != nil {
			t.Fatal(err)
		}
		for i := range args {
			if args[i] == plugin+",page=on,guest=on" {
				args[i] = pmPlugin
			}
		}
		output, err = exec.CommandContext(ctx, qemu, args...).CombinedOutput()
		exit = nil
		if !errors.As(err, &exit) || exit.ExitCode() != 97 {
			t.Fatalf("PM I/O alias guest %d failed: %v\n%s", kind, err, output)
		}
		for i := range args {
			if args[i] == pmPlugin {
				args[i] += ",static-pc=on"
			}
		}
		output, err = exec.CommandContext(ctx, qemu, args...).CombinedOutput()
		exit = nil
		if !errors.As(err, &exit) || exit.ExitCode() != 99 {
			t.Fatalf("PM I/O static-PC negative control %d unexpectedly succeeded: %v\n%s", kind, err, output)
		}
		for i := range args {
			if args[i] == pmPlugin+",static-pc=on" {
				args[i] = plugin + ",page=on,guest=on"
			}
		}
	}
}

// This bounded guest tests x86 IN/OUT routing, not MSVM firmware execution.
func TestTCGPluginMSVMFirmwarePorts(t *testing.T) {
	qemu, firmware := os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE")
	archive, header := os.Getenv("POUF_PLUGIN_VMBUS_ARCHIVE"), os.Getenv("POUF_PLUGIN_VMBUS_HEADER")
	if qemu == "" || firmware == "" || archive == "" || header == "" {
		t.Skip("set POUF_PLUGIN_QEMU, POUF_PLUGIN_FIRMWARE, POUF_PLUGIN_VMBUS_ARCHIVE and POUF_PLUGIN_VMBUS_HEADER")
	}
	cc := os.Getenv("CC")
	if cc == "" {
		cc = "cc"
	}
	dir := t.TempDir()
	plugin := filepath.Join(dir, "firmware-io.so")
	build := exec.Command(cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-I"+filepath.Dir(header), "-I../../cmd/pouf-vmbus-qemu", "-o", plugin, "testdata/tcg_plugin_vmbus_probe.c", "-Wl,--whole-archive", archive, "-Wl,--no-whole-archive", "-pthread", "-ldl", "-lm")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("compile plugin: %v\n%s", err, output)
	}
	// Built from tcg_plugin_msvm_io_probe.asm; no cross-assembler is needed.
	const code = "fa31c08ed88ed0bc007bba280066b83700000066efba2c0066ed6685c0754dba280066b82800000066efba2c0066ed6683f8017537ba280066b80e00000066efba2c0066b80010000066efba280066b80f00000066efba2c006631c066ef803e0010017507baf400b02eeef4baf400b02feef4"
	program, err := hex.DecodeString(code)
	if err != nil || len(program) > 510 {
		t.Fatalf("invalid test guest: %v", err)
	}
	if assembler := os.Getenv("POUF_TEST_NASM"); assembler != "" {
		path := filepath.Join(dir, "assembled.bin")
		cmd := exec.Command(assembler, "-f", "bin", "testdata/tcg_plugin_msvm_io_probe.asm", "-o", path)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("assemble firmware I/O guest: %v\n%s", err, output)
		}
		assembled, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(assembled, program) {
			t.Fatalf("firmware I/O guest bytes differ from source: %v", err)
		}
	}
	boot := make([]byte, 512)
	copy(boot, program)
	boot[510], boot[511] = 0x55, 0xaa
	disk := filepath.Join(dir, "probe.raw")
	if err := os.WriteFile(disk, boot, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"-machine", "pc,accel=tcg", "-smp", "1", "-m", "64", "-L", firmware, "-display", "none", "-serial", "none", "-monitor", "none", "-no-reboot", "-drive", "file=" + disk + ",if=floppy,format=raw", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"}
	run := func(enabled bool) ([]byte, error, bool) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		command := append([]string(nil), args...)
		if enabled {
			command = append(command, "-plugin", plugin+",firmware-io=on", "-d", "plugin")
		}
		output, err := exec.CommandContext(ctx, qemu, command...).CombinedOutput()
		return output, err, ctx.Err() != nil
	}
	output, err, timedOut := run(false)
	var exit *exec.ExitError
	if timedOut || !errors.As(err, &exit) || exit.ExitCode() != 95 {
		t.Fatalf("real-mode control did not reach the expected failure: %v\n%s", err, output)
	}
	output, err, timedOut = run(true)
	if timedOut || !errors.As(err, &exit) || exit.ExitCode() != 93 || bytes.Count(output, []byte("pouf firmware IN completed")) != 2 || bytes.Count(output, []byte("pouf firmware OUT completed")) != 6 || bytes.Contains(output, []byte("probe failed")) {
		t.Fatalf("firmware I/O guest failed: %v\n%s", err, output)
	}
	longBoot, err := os.ReadFile("testdata/tcg_plugin_msvm_io_long_probe.bin")
	if err != nil || len(longBoot) != 1024 {
		t.Fatalf("long-mode fixture: %v", err)
	}
	if assembler := os.Getenv("POUF_TEST_NASM"); assembler != "" {
		path := filepath.Join(dir, "assembled-long.bin")
		cmd := exec.Command(assembler, "-f", "bin", "testdata/tcg_plugin_msvm_io_long_probe.asm", "-o", path)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("assemble long-mode guest: %v\n%s", err, output)
		}
		assembled, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(assembled, longBoot) {
			t.Fatalf("long-mode guest differs from source: %v", err)
		}
	}
	if err := os.WriteFile(disk, longBoot, 0600); err != nil {
		t.Fatal(err)
	}
	output, err, timedOut = run(false)
	if timedOut || !errors.As(err, &exit) || exit.ExitCode() != 95 {
		t.Fatalf("long-mode control did not reach the expected failure: %v\n%s", err, output)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	longArgs := append(append([]string(nil), args...), "-plugin", plugin+",firmware-io64=on", "-d", "plugin")
	output, err = exec.CommandContext(ctx, qemu, longArgs...).CombinedOutput()
	if ctx.Err() != nil || !errors.As(err, &exit) || exit.ExitCode() != 93 || bytes.Count(output, []byte("pouf firmware IN completed")) != 2 || bytes.Count(output, []byte("pouf firmware OUT completed")) != 6 || bytes.Contains(output, []byte("probe failed")) {
		t.Fatalf("long-mode firmware I/O guest failed: %v\n%s", err, output)
	}
}

// Ensure the packaged programs remain identical to the tested fixtures.
func TestMSVMX64PackagedBootstrapMatchesFixtures(t *testing.T) {
	layout := synic.MSVMX64FirmwareLayout{ImageBase: synic.MSVMX64FirmwareBase, ImageSize: 6 << 20, BootFV: 0x6e0000, SECImageBase: 0x6e1000, SECEntry: 0x6e2000}
	for _, tc := range []struct {
		mib  uint32
		name string
	}{{64, "tcg_plugin_msvm_sec_mtrr_probe.bin"}, {256, "tcg_plugin_msvm_sec_mtrr_256_probe.bin"}, {1024, "tcg_plugin_msvm_sec_mtrr_1024_probe.bin"}, {2048, "tcg_plugin_msvm_sec_mtrr_2048_probe.bin"}, {3072, "tcg_plugin_msvm_sec_mtrr_3072_probe.bin"}, {4096, "tcg_plugin_msvm_sec_mtrr_4096_probe.bin"}} {
		fixture, err := os.ReadFile(filepath.Join("testdata", tc.name))
		if err != nil {
			t.Fatal(err)
		}
		for _, value := range []struct{ marker, address uint64 }{{0x1122334455667788, layout.BootFV}, {0x8877665544332211, layout.SECEntry}} {
			var marker [8]byte
			binary.LittleEndian.PutUint64(marker[:], value.marker)
			if bytes.Count(fixture, marker[:]) != 1 {
				t.Fatalf("%s marker missing or ambiguous", tc.name)
			}
			binary.LittleEndian.PutUint64(fixture[bytes.Index(fixture, marker[:]):], value.address)
		}
		built, err := synic.BuildMSVMX64PCBootstrap(layout, tc.mib)
		if err != nil || !bytes.Equal(built, fixture) {
			t.Fatalf("%s differs from packaged bootstrap: %v", tc.name, err)
		}
	}
}

func TestMSVMX64HighMemoryBootstrapAssembly(t *testing.T) {
	assembler := os.Getenv("POUF_TEST_NASM")
	if assembler == "" {
		t.Skip("set POUF_TEST_NASM to check bootstrap assembly")
	}
	for _, mib := range []int{3072, 4096} {
		output := filepath.Join(t.TempDir(), "bootstrap.bin")
		cmd := exec.Command(assembler, "-f", "bin", fmt.Sprintf("-DPOUF_RAM_%d", mib), "testdata/tcg_plugin_msvm_sec_mtrr_probe.asm", "-o", output)
		if data, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("assemble %d MiB bootstrap: %v\n%s", mib, err, data)
		}
		got, err := os.ReadFile(output)
		if err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(fmt.Sprintf("testdata/tcg_plugin_msvm_sec_mtrr_%d_probe.bin", mib))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("assembled %d MiB bootstrap differs from fixture: %v", mib, err)
		}
	}
}

// The default diagnostic stops at SEC entry; opt-in modes continue into a guest.
func TestTCGPluginMSVMX64SECEntry(t *testing.T) {
	qemu, firmware := os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE")
	archive, header := os.Getenv("POUF_PLUGIN_VMBUS_ARCHIVE"), os.Getenv("POUF_PLUGIN_VMBUS_HEADER")
	packagedPlugin := os.Getenv("POUF_PLUGIN_VMBUS_LIBRARY")
	msvm := os.Getenv("POUF_TEST_MSVM_X64_FIRMWARE")
	if qemu == "" || firmware == "" || msvm == "" || (packagedPlugin == "" && (archive == "" || header == "")) {
		t.Skip("set QEMU, firmware and MSVM firmware paths plus either POUF_PLUGIN_VMBUS_LIBRARY or the VMBus archive and header")
	}
	image, err := os.ReadFile(msvm)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%x", sha256.Sum256(image)) != "31dd43f20d75ad27160e3cf03c4033e151a6ff8ff4dcc6d527e960656502ccd7" {
		t.Skip("SEC diagnostic expects the documented source-built x64 firmware digest")
	}
	layout, err := synic.InspectMSVMX64Firmware(image)
	if err != nil {
		t.Fatal(err)
	}
	preinit := os.Getenv("POUF_TEST_MSVM_X64_PREINIT_MTRRS") == "1"
	hyperv := os.Getenv("POUF_TEST_MSVM_X64_HYPERV") == "1"
	timerProbe := os.Getenv("POUF_TEST_MSVM_X64_TIMER_PROBE") == "1"
	timerExpire := os.Getenv("POUF_TEST_MSVM_X64_TIMER_EXPIRE") == "1"
	noSynIC := os.Getenv("POUF_TEST_MSVM_X64_NO_PREINIT_SYNIC") == "1"
	timerDeliver := os.Getenv("POUF_TEST_MSVM_X64_TIMER_DELIVER") == "1"
	firmwareContinue := os.Getenv("POUF_TEST_MSVM_X64_CONTINUE") == "1"
	bootDisk := os.Getenv("POUF_TEST_MSVM_X64_BOOT_DISK")
	linuxBoot := os.Getenv("POUF_TEST_MSVM_X64_LINUX") == "1"
	linuxNetwork := os.Getenv("POUF_TEST_MSVM_X64_LINUX_NETWORK") == "1"
	genericGuest := os.Getenv("POUF_TEST_MSVM_X64_GENERIC_GUEST") == "1"
	if linuxNetwork && !linuxBoot {
		t.Fatal("Linux network probe requires the Linux boot probe")
	}
	netbsdBoot := os.Getenv("POUF_TEST_MSVM_X64_NETBSD") == "1"
	netbsdInstall := os.Getenv("POUF_TEST_MSVM_X64_NETBSD_INSTALL") == "1"
	netbsdLive := os.Getenv("POUF_TEST_MSVM_X64_NETBSD_LIVE") == "1"
	if netbsdLive && (!netbsdBoot || netbsdInstall) {
		t.Fatal("NetBSD live probe requires the NetBSD probe without the installer probe")
	}
	netbsdNetwork := os.Getenv("POUF_TEST_MSVM_X64_NETBSD_NETWORK") == "1"
	netbsdMetadata := os.Getenv("POUF_TEST_MSVM_X64_NETBSD_METADATA") == "1"
	if netbsdMetadata && (!netbsdLive || !netbsdNetwork) {
		t.Fatal("NetBSD metadata probe requires live and network probes")
	}
	if netbsdNetwork && !netbsdInstall && !netbsdLive {
		t.Fatal("NetBSD network probe requires the installer or live probe")
	}
	if netbsdInstall && !netbsdBoot {
		t.Fatal("NetBSD installer probe requires the NetBSD probe")
	}
	if linuxBoot && (bootDisk == "" || netbsdBoot) {
		t.Fatal("Linux boot requires a disk and cannot be combined with NetBSD")
	}
	if netbsdBoot && bootDisk == "" {
		t.Fatal("NetBSD probe requires a boot disk")
	}
	if genericGuest && !linuxBoot && !netbsdLive {
		t.Fatal("generic guest mode requires a Linux or NetBSD live guest")
	}
	efiProbe := os.Getenv("POUF_TEST_MSVM_X64_EFI_PROBE") == "1"
	efiExit := os.Getenv("POUF_TEST_MSVM_X64_EFI_EXIT") == "1"
	if efiExit && !efiProbe {
		t.Fatal("EFI ExitBootServices probe requires the EFI probe")
	}
	if efiProbe {
		if bootDisk != "" {
			t.Fatal("EFI fixture cannot be combined with a boot disk")
		}
		bootDisk = "generated-efi-probe"
	}
	ram256 := os.Getenv("POUF_TEST_MSVM_X64_RAM256") == "1"
	ram1024 := os.Getenv("POUF_TEST_MSVM_X64_RAM1024") == "1"
	ram2048 := os.Getenv("POUF_TEST_MSVM_X64_RAM2048") == "1"
	if (ram256 && ram1024) || (ram256 && ram2048) || (ram1024 && ram2048) {
		t.Fatal("firmware memory modes are mutually exclusive")
	}
	if (ram256 || ram1024 || ram2048) && bootDisk == "" {
		t.Fatal("expanded firmware memory mode requires a boot disk")
	}
	if (ram256 || ram1024 || ram2048) && !preinit {
		t.Fatal("expanded firmware memory mode requires preinitialized MTRRs")
	}
	if bootDisk != "" && !firmwareContinue {
		t.Fatal("boot disk probe requires continued firmware mode")
	}
	if firmwareContinue && !timerDeliver {
		t.Fatal("continued firmware probe requires timer delivery")
	}
	if noSynIC && (!timerExpire || timerDeliver) {
		t.Fatal("disabled SynIC control requires expiration probe without delivery")
	}
	if timerDeliver && !timerExpire {
		t.Fatal("timer delivery probe requires the expiration probe")
	}
	if timerExpire && !timerProbe {
		t.Fatal("timer expiration probe requires the timer fault probe")
	}
	if timerProbe && !hyperv {
		t.Fatal("timer fault probe requires the Hyper-V diagnostic")
	}
	if hyperv && !preinit {
		t.Fatal("Hyper-V firmware diagnostic requires preinitialized MTRRs")
	}
	if preinit && os.Getenv("POUF_TEST_MSVM_X64_CONFIG") != "1" {
		t.Fatal("preinitialized MTRRs require the diagnostic configuration")
	}
	fixtureName, fixtureSize := "tcg_plugin_msvm_sec_probe", 1024
	if preinit {
		fixtureName, fixtureSize = "tcg_plugin_msvm_sec_mtrr_probe", 1536
		if ram256 {
			fixtureName = "tcg_plugin_msvm_sec_mtrr_256_probe"
		} else if ram1024 {
			fixtureName = "tcg_plugin_msvm_sec_mtrr_1024_probe"
		} else if ram2048 {
			fixtureName = "tcg_plugin_msvm_sec_mtrr_2048_probe"
		}
	}
	fixture, err := os.ReadFile("testdata/" + fixtureName + ".bin")
	if err != nil || len(fixture) != fixtureSize {
		t.Fatalf("bootstrap fixture: %v", err)
	}
	dir := t.TempDir()
	if assembler := os.Getenv("POUF_TEST_NASM"); assembler != "" {
		path := filepath.Join(dir, "assembled.bin")
		source := "testdata/" + fixtureName + ".asm"
		asmArgs := []string{"-f", "bin"}
		if ram256 || ram1024 || ram2048 {
			source = "testdata/tcg_plugin_msvm_sec_mtrr_probe.asm"
			if ram256 {
				asmArgs = append(asmArgs, "-DPOUF_RAM_256")
			} else if ram1024 {
				asmArgs = append(asmArgs, "-DPOUF_RAM_1024")
			} else {
				asmArgs = append(asmArgs, "-DPOUF_RAM_2048")
			}
		}
		asmArgs = append(asmArgs, source, "-o", path)
		cmd := exec.Command(assembler, asmArgs...)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("assemble bootstrap: %v\n%s", err, output)
		}
		assembled, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(assembled, fixture) {
			t.Fatalf("bootstrap differs from source: %v", err)
		}
	}
	patch := func(marker, value uint64) {
		t.Helper()
		var old, next [8]byte
		binary.LittleEndian.PutUint64(old[:], marker)
		binary.LittleEndian.PutUint64(next[:], value)
		if bytes.Count(fixture, old[:]) != 1 {
			t.Fatal("bootstrap marker is missing or ambiguous")
		}
		copy(fixture[bytes.Index(fixture, old[:]):], next[:])
	}
	patch(0x1122334455667788, layout.BootFV)
	patch(0x8877665544332211, layout.SECEntry)
	if preinit {
		memoryMiB := uint32(64)
		if ram256 {
			memoryMiB = 256
		} else if ram1024 {
			memoryMiB = 1024
		} else if ram2048 {
			memoryMiB = 2048
		}
		built, err := synic.BuildMSVMX64PCBootstrap(layout, memoryMiB)
		if err != nil || !bytes.Equal(built, fixture) {
			t.Fatalf("packaged bootstrap differs from the tested fixture: %v", err)
		}
		fixture = built
	}
	disk := filepath.Join(dir, "bootstrap.raw")
	if err := os.WriteFile(disk, fixture, 0600); err != nil {
		t.Fatal(err)
	}
	plugin := packagedPlugin
	if plugin != "" {
		plugin, err = filepath.Abs(plugin)
		if err != nil {
			t.Fatal(err)
		}
	} else {
		cc := os.Getenv("CC")
		if cc == "" {
			cc = "cc"
		}
		plugin = filepath.Join(dir, "firmware-sec.so")
		build := exec.Command(cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-I"+filepath.Dir(header), "-I../../cmd/pouf-vmbus-qemu", "-o", plugin, "testdata/tcg_plugin_vmbus_probe.c", "-Wl,--whole-archive", archive, "-Wl,--no-whole-archive", "-pthread", "-ldl", "-lm")
		if output, err := build.CombinedOutput(); err != nil {
			t.Fatalf("compile plugin: %v\n%s", err, output)
		}
	}
	args := []string{"-machine", "pc,accel=tcg,vmport=off", "-smp", "1", "-m", "64", "-L", firmware, "-display", "none", "-serial", "none", "-monitor", "none", "-no-reboot", "-drive", "file=" + disk + ",if=floppy,format=raw", "-device", "loader,file=" + msvm + ",addr=0x100000,force-raw=on", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-plugin", plugin + ",sec-entry=" + fmt.Sprintf("%#x", layout.SECEntry) + ",sec-fv=" + fmt.Sprintf("%#x", layout.BootFV), "-d", "plugin"}
	serialPath := filepath.Join(dir, "netbsd-serial.log")
	if netbsdNetwork || linuxBoot {
		// No default PCI NIC is needed by these diagnostics.
		args = append(args, "-nic", "none")
	}
	if netbsdBoot || linuxBoot {
		for i := range args {
			if args[i] == "none" && i > 0 && args[i-1] == "-serial" {
				args[i] = "stdio"
				if (netbsdInstall || netbsdLive || linuxBoot) && !netbsdMetadata {
					args[i] = "file:" + serialPath
				}
			}
		}
	}
	if ram256 || ram1024 || ram2048 {
		for i := range args {
			if args[i] == "64" && i > 0 && args[i-1] == "-m" {
				if ram256 {
					args[i] = "256"
				} else if ram1024 {
					args[i] = "1024"
				} else {
					args[i] = "2048"
				}
			}
		}
	}
	if hyperv {
		for i := range args {
			if strings.Contains(args[i], ",sec-entry=") {
				args[i] += ",page=on,guest=on,firmware-hyperv=on"
				if timerProbe {
					args[i] += ",firmware-timer-probe=on"
					if timerExpire {
						args[i] += ",firmware-timer-expire=on,idle-pump=on"
						if noSynIC {
							args[i] += ",firmware-no-synic=on"
						}
						if timerDeliver {
							args[i] += ",firmware-timer-deliver=on"
							if firmwareContinue {
								args[i] += ",firmware-continue=on,disk=on"
								if bootDisk != "" {
									args[i] += ",firmware-boot=on"
									if genericGuest {
										args[i] += ",firmware-guest=on"
										if linuxNetwork || netbsdNetwork {
											args[i] += ",net=on"
										}
									} else if linuxBoot {
										args[i] += ",firmware-linux=on"
										if linuxNetwork {
											args[i] += ",net=on"
										}
									}
									if efiExit {
										args[i] += ",firmware-efi-exit=on"
									}
									if netbsdBoot && !genericGuest {
										args[i] += ",firmware-netbsd=on"
										if netbsdInstall || netbsdLive {
											args[i] += ",firmware-netbsd-install=on"
											if netbsdLive {
												args[i] += ",firmware-netbsd-live=on"
											}
											if netbsdNetwork {
												args[i] += ",net=on"
											}
										}
									}
									if ram256 {
										args[i] += ",firmware-ram256=on"
									} else if ram1024 {
										args[i] += ",firmware-ram1024=on"
									} else if ram2048 {
										args[i] += ",firmware-ram2048=on"
									}
								}
							}
						}
					}
				}
			}
		}
		args = append(args, "-cpu", "max,hypervisor=on,x2apic=off")
	}
	if os.Getenv("POUF_TEST_MSVM_X64_CONFIG") == "1" {
		// Synthetic one-vCPU PC memory map. It is not an
		// Azure VM configuration. The MTRR flag is set only after verified preinit.
		memoryMiB := uint32(64)
		if ram256 {
			memoryMiB = 256
		} else if ram1024 {
			memoryMiB = 1024
		} else if ram2048 {
			memoryMiB = 2048
		}
		config := synic.MSVMX64PCConfig{FirmwareSize: layout.ImageSize, MemoryMiB: memoryMiB,
			BIOSGUID:      [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
			SerialConsole: netbsdBoot, MTRRsInitialized: preinit}
		for i := range config.Entropy {
			config.Entropy[i] = 0x5a // deterministic fixture, never guest credentials
		}
		blob, err := synic.BuildMSVMX64PCConfig(config)
		if err != nil {
			t.Fatal(err)
		}
		configPath := filepath.Join(dir, "config.bin")
		if err := os.WriteFile(configPath, blob, 0600); err != nil {
			t.Fatal(err)
		}
		configBase := layout.ImageBase + layout.ImageSize + 9*4096
		args = append(args, "-device", fmt.Sprintf("loader,file=%s,addr=%#x,force-raw=on", configPath, configBase))
	}
	var exit *exec.ExitError
	if preinit {
		// Force the DEF_TYPE readback comparison to fail. The bootstrap must
		// stop before entering firmware, proving the readback gate matters.
		control := append([]byte(nil), fixture...)
		check := []byte{0x3d, 0x00, 0x0c, 0x00, 0x00}
		if bytes.Count(control, check) != 1 {
			t.Fatal("MTRR readback marker is missing or ambiguous")
		}
		control[bytes.Index(control, check)+1] = 1
		if err := os.WriteFile(disk, control, 0600); err != nil {
			t.Fatal(err)
		}
		controlCtx, controlCancel := context.WithTimeout(context.Background(), 8*time.Second)
		controlOutput, controlErr := exec.CommandContext(controlCtx, qemu, args...).CombinedOutput()
		controlTimedOut := controlCtx.Err() != nil
		controlCancel()
		if controlTimedOut || !errors.As(controlErr, &exit) || exit.ExitCode() != 97 || bytes.Contains(controlOutput, []byte("pouf MSVM SEC entry executed")) {
			t.Fatalf("MTRR negative control failed: %v\n%s", controlErr, controlOutput)
		}
		if err := os.WriteFile(disk, fixture, 0600); err != nil {
			t.Fatal(err)
		}
	}
	var linuxSourceDigest string
	var linuxRootOffset int64
	if firmwareContinue {
		backing := filepath.Join(dir, "storage.raw")
		if bootDisk == "" || efiProbe {
			data := make([]byte, 4<<20)
			if efiProbe {
				program := []byte{0x66, 0xba, 0xf4, 0x00, 0xb0, 0x32, 0xee, 0xf4}
				if efiExit {
					program, err = os.ReadFile("testdata/tcg_plugin_msvm_efi_exit_probe.bin")
					if err != nil {
						t.Fatal(err)
					}
					if assembler := os.Getenv("POUF_TEST_NASM"); assembler != "" {
						out := filepath.Join(dir, "efi-exit.bin")
						if output, err := exec.Command(assembler, "-f", "bin", "testdata/tcg_plugin_msvm_efi_exit_probe.asm", "-o", out).CombinedOutput(); err != nil {
							t.Fatalf("assemble EFI program: %v\n%s", err, output)
						}
						assembled, err := os.ReadFile(out)
						if err != nil || !bytes.Equal(program, assembled) {
							t.Fatalf("EFI program differs from source: %v", err)
						}
					}
				}
				data = efidisk.BootDisk(program)
			}
			if err := os.WriteFile(backing, data, 0600); err != nil {
				t.Fatal(err)
			}
		} else {
			src, err := os.Open(bootDisk)
			if err != nil {
				t.Fatal(err)
			}
			dst, err := os.OpenFile(backing, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
			if err != nil {
				src.Close()
				t.Fatal(err)
			}
			hasher := sha256.New()
			writer := io.Writer(dst)
			if netbsdInstall || netbsdLive || linuxBoot {
				writer = io.MultiWriter(dst, hasher)
			}
			_, copyErr := io.Copy(writer, src)
			if copyErr == nil && linuxBoot {
				linuxSourceDigest = fmt.Sprintf("%x", hasher.Sum(nil))
			}
			if copyErr == nil && (netbsdInstall || netbsdLive) {
				expected := netbsd11RawSHA256
				if netbsdLive {
					expected = netbsd11LiveRawSHA256
				}
				if fmt.Sprintf("%x", hasher.Sum(nil)) != expected {
					copyErr = fmt.Errorf("NetBSD image does not match the pinned 11.1 amd64 release")
				} else if netbsdLive {
					copyErr = applyNetBSDSerialPatch(dst, "testdata/netbsd11_live_serial_efi.patch", 5)
				} else {
					copyErr = applyNetBSD11SerialPatch(dst)
				}
			}
			dstErr := dst.Close()
			srcErr := src.Close()
			if err := errors.Join(copyErr, dstErr, srcErr); err != nil {
				t.Fatal(err)
			}
		}
		if linuxNetwork {
			linuxRootOffset = provisionMSVMLinuxNetwork(t, backing, dir)
		}
		t.Setenv("POUF_BOOT_HYPERV_DISK", backing)
		if efiExit {
			// Deliberately undersize the GetMemoryMap buffer. The probe must
			// take its failure exit instead of reporting a successful handoff.
			program, err := os.ReadFile("testdata/tcg_plugin_msvm_efi_exit_probe.bin")
			if err != nil {
				t.Fatal(err)
			}
			marker := []byte{0x48, 0xc7, 0x44, 0x24, 0x30, 0, 0, 1, 0}
			if bytes.Count(program, marker) != 1 {
				t.Fatal("EFI map-size marker missing or ambiguous")
			}
			program[bytes.Index(program, marker)+7] = 0
			if err := os.WriteFile(backing, efidisk.BootDisk(program), 0600); err != nil {
				t.Fatal(err)
			}
			controlCtx, controlCancel := context.WithTimeout(context.Background(), 12*time.Second)
			controlOutput, controlErr := exec.CommandContext(controlCtx, qemu, args...).CombinedOutput()
			timedOut := controlCtx.Err() != nil
			controlCancel()
			if timedOut || !errors.As(controlErr, &exit) || exit.ExitCode() != 105 {
				t.Fatalf("EFI memory-map negative control failed: %v\n%s", controlErr, controlOutput)
			}
			program, err = os.ReadFile("testdata/tcg_plugin_msvm_efi_exit_probe.bin")
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(backing, efidisk.BootDisk(program), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	var guestNetwork *network.Network
	if netbsdNetwork || linuxNetwork {
		netConfig := network.Config{SocketPath: filepath.Join(dir, "network.sock")}
		if netbsdMetadata || linuxNetwork {
			service, err := azure.New(azure.Config{VMID: "01234567-89ab-cdef-0123-456789abcdef"}, io.Discard, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			netConfig.MetadataProvider, netConfig.Metadata = "azure", service
		}
		guestNetwork, err = network.New(context.Background(), netConfig)
		if err != nil {
			t.Fatal(err)
		}
		defer guestNetwork.Close()
	}
	duration := 8 * time.Second
	if bootDisk != "" {
		duration = 30 * time.Second
	}
	if netbsdBoot {
		duration = 70 * time.Second
	}
	if netbsdLive || linuxBoot {
		duration = 180 * time.Second
	}
	if ram2048 {
		duration = 4 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), duration)
	defer cancel()
	var output []byte
	var runErr error
	var serialOutput []byte
	if netbsdMetadata {
		cmd := exec.CommandContext(ctx, qemu, args...)
		cmd.Dir = dir
		input, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		serialFile, err := os.Create(serialPath)
		if err != nil {
			t.Fatal(err)
		}
		defer serialFile.Close()
		capture := &netbsdLiveCapture{input: input, mirror: serialFile, cancel: cancel, result: make(chan error, 2)}
		var pluginOutput bytes.Buffer
		cmd.Stdout, cmd.Stderr = capture, &pluginOutput
		runErr = cmd.Run()
		serialOutput, output = capture.Bytes(), pluginOutput.Bytes()
		for i := 0; i < capture.sent; i++ {
			if err := <-capture.result; err != nil {
				t.Fatalf("send guest input: %v", err)
			}
		}
	} else if netbsdInstall || netbsdLive || linuxBoot {
		cmd := exec.CommandContext(ctx, qemu, args...)
		if netbsdNetwork || linuxNetwork {
			cmd.Dir = dir
		}
		done := make(chan struct{})
		watchDone := make(chan struct{})
		go func() {
			defer close(watchDone)
			var loginSeen time.Time
			ticker := time.NewTicker(100 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-done:
					return
				case <-ticker.C:
					data, err := os.ReadFile(serialPath)
					marker := []byte("You are using a serial console, we do not know your terminal emulation.")
					if netbsdLive || linuxBoot {
						marker = []byte("login:")
					}
					if err == nil && bytes.Contains(data, marker) {
						if linuxNetwork && (guestNetwork.Snapshot().DHCPACKs == 0 || !bytes.Contains(data, []byte("POUF_LINUX_METADATA_OK")) || !bytes.Contains(data, []byte("POUF_LINUX_STORAGE_OK"))) {
							if loginSeen.IsZero() {
								loginSeen = time.Now()
							}
							limit := 60 * time.Second
							if ram2048 {
								limit = 2 * time.Minute
							}
							if time.Since(loginSeen) < limit {
								continue
							}
						}
						cancel()
						return
					}
				}
			}
		}()
		output, runErr = cmd.CombinedOutput()
		close(done)
		<-watchDone
		serialOutput, _ = os.ReadFile(serialPath)
	} else if netbsdBoot {
		cmd := exec.CommandContext(ctx, qemu, args...)
		input, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		capture := &netbsdMenuCapture{input: input, inputResult: make(chan error, 1)}
		cmd.Stdout, cmd.Stderr = capture, capture
		runErr = cmd.Run()
		output = capture.Bytes()
		if capture.sent {
			if err := <-capture.inputResult; err != nil {
				t.Fatalf("send boot menu selection: %v", err)
			}
		}
	} else {
		output, runErr = exec.CommandContext(ctx, qemu, args...).CombinedOutput()
	}
	if logPath := os.Getenv("POUF_TEST_MSVM_PLUGIN_LOG"); logPath != "" {
		if err := os.WriteFile(logPath, output, 0600); err != nil {
			t.Fatalf("write firmware plugin log: %v", err)
		}
	}
	if genericGuest && !bytes.Contains(output, []byte("pouf generic firmware guest mode enabled")) {
		t.Fatalf("generic guest plugin mode not active: %v\n%s", runErr, output)
	}
	if linuxBoot {
		for _, evidence := range []string{"Hypervisor detected: Microsoft Hyper-V", "hv_vmbus: Vmbus version:", "hv_vmbus: registering driver hv_storvsc", "EXT4-fs (sda1): mounted filesystem"} {
			if !bytes.Contains(serialOutput, []byte(evidence)) {
				t.Fatalf("Linux guest missing %q: %v\nserial:\n%s", evidence, runErr, serialOutput)
			}
		}
		if ram1024 || ram2048 {
			match := regexp.MustCompile(`Memory: [0-9]+K/([0-9]+)K available`).FindSubmatch(serialOutput)
			if len(match) != 2 {
				t.Fatalf("Linux did not report detected RAM: %v\nserial:\n%s", runErr, serialOutput)
			}
			totalKiB, err := strconv.ParseUint(string(match[1]), 10, 64)
			lower, upper := uint64(900*1024), uint64(1024*1024)
			if ram2048 {
				lower, upper = 1900*1024, 2048*1024
			}
			if err != nil || totalKiB < lower || totalKiB > upper {
				t.Fatalf("Linux detected unexpected RAM %q: %v", match[1], err)
			}
			t.Logf("Linux detected %d KiB of RAM", totalKiB)
		}
		if linuxNetwork {
			state := guestNetwork.Snapshot()
			if ram2048 && !bytes.Contains(serialOutput, []byte("POUF_LINUX_HIGHMEM_OK")) {
				t.Fatalf("Linux did not verify a writable page above 1 GiB: %v\nserial:\n%s", runErr, serialOutput)
			}
			if !bytes.Contains(serialOutput, []byte("POUF_LINUX_TIMER_PRIVILEGE_OK")) {
				t.Fatalf("Linux user-mode timer MSR privilege test failed: %v\nserial:\n%s", runErr, serialOutput)
			}
			if !bytes.Contains(serialOutput, []byte("hv_netvsc")) || !bytes.Contains(output, []byte("pouf NetVSP network opened")) || state.DHCPACKs == 0 || state.MetadataRequests == 0 || !bytes.Contains(serialOutput, []byte("POUF_LINUX_METADATA_OK")) {
				t.Fatalf("Linux NetVSP DHCP or metadata check failed (backend opened=%t): %+v\nserial:\n%s\nplugin tail:\n%s", bytes.Contains(output, []byte("pouf NetVSP network opened")), state, serialOutput, output[max(0, len(output)-30000):])
			}
			if !bytes.Contains(serialOutput, []byte("POUF_LINUX_STORAGE_OK")) {
				t.Fatalf("Linux did not complete the StorVSP root write/readback probe: %v\nserial:\n%s", runErr, serialOutput)
			}
			for _, evidence := range []string{"pouf StorVSP disk written", "pouf guest heartbeat replies=3", "pouf synthetic timer host callback dispatched"} {
				if !bytes.Contains(output, []byte(evidence)) {
					t.Fatalf("Linux firmware probe missing %q: %v\nserial:\n%s\nplugin tail:\n%s", evidence, runErr, serialOutput, output[max(0, len(output)-30000):])
				}
			}
			verifyMSVMLinuxRootWrite(t, filepath.Join(dir, "storage.raw"), dir, linuxRootOffset)
			t.Logf("Linux used NetVSP: %+v", state)
		}
		if !bytes.Contains(output, []byte("pouf StorVSP disk read")) || regexp.MustCompile(`(?i)kernel panic|BUG: unable to handle|Oops:`).Match(serialOutput) {
			t.Fatalf("Linux storage evidence missing or guest faulted: %v\nserial:\n%s", runErr, serialOutput)
		}
		if !bytes.Contains(serialOutput, []byte("login:")) || !bytes.Contains(serialOutput, []byte("Linux version")) || bytes.Contains(output, []byte("pouf VMBus probe failed")) {
			t.Fatalf("Linux guest did not reach login: %v\nserial:\n%s\nplugin:\n%s", runErr, serialOutput, output[max(0, len(output)-30000):])
		}
		source, err := os.Open(bootDisk)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.New()
		_, hashErr := io.Copy(digest, source)
		closeErr := source.Close()
		if hashErr != nil || closeErr != nil || fmt.Sprintf("%x", digest.Sum(nil)) != linuxSourceDigest {
			t.Fatalf("Linux source changed: %v %v", hashErr, closeErr)
		}
		t.Log("Linux reached serial login after MSVM firmware boot")
		return
	}
	if netbsdLive {
		if ram1024 || ram2048 {
			match := regexp.MustCompile(`total memory = ([0-9]+) MB`).FindSubmatch(serialOutput)
			if len(match) != 2 {
				t.Fatalf("NetBSD did not report detected RAM: %v\nserial:\n%s", runErr, serialOutput)
			}
			totalMiB, err := strconv.ParseUint(string(match[1]), 10, 64)
			lower, upper := uint64(900), uint64(1024)
			if ram2048 {
				lower, upper = 1900, 2048
			}
			if err != nil || totalMiB < lower || totalMiB > upper {
				t.Fatalf("NetBSD detected unexpected RAM %q: %v", match[1], err)
			}
			t.Logf("NetBSD detected %d MiB of RAM", totalMiB)
		}
		for _, evidence := range []string{"NetBSD 11.1 (GENERIC)", "hvs0 at vmbus0: Hyper-V StorVSC SCSI", "boot device: sd0", "root file system type: ffs", "login:"} {
			if !bytes.Contains(serialOutput, []byte(evidence)) {
				t.Fatalf("live guest missing %q: %v\nserial:\n%s\nplugin:\n%s", evidence, runErr, serialOutput, output)
			}
		}
		if bytes.Contains(output, []byte("pouf VMBus probe failed")) {
			t.Fatalf("live guest VMBus failure: %s", output)
		}
		if netbsdNetwork && (!bytes.Contains(serialOutput, []byte("hvn0 at vmbus0")) || !bytes.Contains(output, []byte("pouf NetVSP network opened"))) {
			t.Fatalf("live guest did not attach NetVSP: %v\nserial:\n%s\nplugin:\n%s", runErr, serialOutput, output)
		}
		if netbsdNetwork && bytes.Contains(serialOutput, []byte("wm0 at pci")) {
			t.Fatal("unexpected default PCI NIC in synthetic-network test")
		}
		if netbsdMetadata && (!bytes.Contains(serialOutput, []byte("POUF_FW_NET_OK")) || bytes.Contains(serialOutput, []byte("POUF_FW_NET_FAIL"))) {
			t.Fatalf("live guest metadata check failed: %v\nserial:\n%s\nplugin:\n%s", runErr, serialOutput, output)
		}
		if netbsdMetadata {
			for _, evidence := range []string{"pouf StorVSP disk written", "pouf guest heartbeat replies=3", "pouf synthetic timer host callback dispatched"} {
				if !bytes.Contains(output, []byte(evidence)) {
					t.Fatalf("live guest missing %q", evidence)
				}
			}
			t.Log("NetBSD verified StorVSP writes, gateway connectivity, Azure VM ID and repeated VMBus heartbeats")
		}
		if netbsdNetwork {
			state := guestNetwork.Snapshot()
			if state.DHCPACKs == 0 || state.FramesReceived == 0 || state.FramesSent == 0 {
				t.Fatalf("live guest did not obtain DHCP over NetVSP: %+v", state)
			}
			if netbsdMetadata && state.MetadataRequests == 0 {
				t.Fatalf("missing Azure metadata request: %+v", state)
			}
			t.Logf("live guest obtained DHCP over NetVSP: %+v", state)
		}
		if !bytes.Contains(serialOutput, []byte("hyperv0 at cpu0: Hyper-V")) || bytes.Contains(serialOutput, []byte("vmt0 at cpu")) {
			t.Fatalf("live guest did not identify Hyper-V cleanly:\n%s", serialOutput)
		}
		source, err := os.Open(bootDisk)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.New()
		_, hashErr := io.Copy(digest, source)
		closeErr := source.Close()
		if hashErr != nil || closeErr != nil || fmt.Sprintf("%x", digest.Sum(nil)) != netbsd11LiveRawSHA256 {
			t.Fatalf("live source image changed: %v %v", hashErr, closeErr)
		}
		t.Log("NetBSD 11.1 reached login from its MSVM StorVSP boot disk")
		return
	}
	if netbsdInstall {
		if !bytes.Contains(serialOutput, []byte("You are using a serial console, we do not know your terminal emulation.")) ||
			!bytes.Contains(serialOutput, []byte("NetBSD 11.1 (GENERIC)")) ||
			!bytes.Contains(serialOutput, []byte("hvs0 at vmbus0: Hyper-V StorVSC SCSI")) ||
			!bytes.Contains(serialOutput, []byte("boot device: sd0")) ||
			!bytes.Contains(serialOutput, []byte("root file system type: ffs")) ||
			!bytes.Contains(output, []byte("pouf guest heartbeat reply verified")) ||
			!bytes.Contains(output, []byte("pouf synthetic timer deadline scheduled")) ||
			!bytes.Contains(output, []byte("pouf synthetic timer host callback dispatched")) ||
			bytes.Contains(output, []byte("pouf VMBus probe failed")) {
			t.Fatalf("NetBSD installer did not reach its serial terminal prompt: %v\nserial:\n%s\nplugin:\n%s", runErr, serialOutput, output)
		}
		if bytes.Contains(serialOutput, []byte("vmt0 at cpu")) {
			t.Fatal("Azure firmware fixture exposed a VMware compatibility device")
		}
		if netbsdNetwork && (!bytes.Contains(serialOutput, []byte("hvn0 at vmbus0")) || !bytes.Contains(output, []byte("pouf NetVSP network opened"))) {
			t.Fatalf("NetBSD installer did not attach NetVSP: %v\nserial:\n%s\nplugin:\n%s", runErr, serialOutput, output)
		}
		if netbsdNetwork {
			t.Log("NetBSD attached NetVSP after MSVM firmware boot")
		}
		t.Log("NetBSD 11.1 mounted its StorVSP root and reached the installer terminal prompt")
		return
	}
	if netbsdBoot {
		if ctx.Err() != nil || !errors.As(runErr, &exit) || exit.ExitCode() != 98 ||
			!bytes.Contains(output, []byte("Welcome to the NetBSD/amd64 11.1 installation image")) ||
			!bytes.Contains(output, []byte("Processing EFI diagnostics event: ExitBootServices")) ||
			!bytes.Contains(output, []byte("pouf guest WRMSR reg=40000092 value=20090")) ||
			!bytes.Contains(output, []byte("pouf guest heartbeat reply verified")) ||
			bytes.Contains(output, []byte("pouf VMBus probe failed")) {
			t.Fatalf("NetBSD 11.1 firmware and VMBus diagnostic did not reach its expected boundary: %v\n%s", runErr, output)
		}
		t.Log("NetBSD 11.1 passed EFI boot services, configured its SynIC, and replied to VMBus heartbeat")
		return
	}
	if efiProbe {
		exitCode := 101
		if efiExit {
			exitCode = 103
		}
		if ctx.Err() != nil || !errors.As(runErr, &exit) || exit.ExitCode() != exitCode || !bytes.Contains(output, []byte("pouf StorVSP disk read")) {
			t.Fatalf("firmware EFI application did not execute: %v\n%s", runErr, output)
		}
		if efiExit {
			t.Log("project-owned EFI application exited boot services")
		} else {
			t.Log("firmware executed the project-owned x86 EFI application from StorVSP")
		}
		return
	}
	if bootDisk != "" {
		if ctx.Err() != nil || !errors.As(runErr, &exit) || exit.ExitCode() != 90 ||
			!bytes.Contains(output, []byte("pouf diagnostic pre-enabled SynIC control")) ||
			!bytes.Contains(output, []byte("pouf firmware consumed synthetic timer message")) ||
			!bytes.Contains(output, []byte("pouf firmware disk read offset=512 size=512")) ||
			!bytes.Contains(output, []byte("[Bds]Booting MsTemp")) ||
			!bytes.Contains(output, []byte(`FSOpen: Open '\EFI\BOOT\BOOTX64.EFI' Success`)) ||
			!bytes.Contains(output, []byte(`FSOpen: Open '\EFI\BOOT\grubx64.efi' Success`)) ||
			bytes.Contains(output, []byte("pouf VMBus probe failed")) {
			t.Fatalf("firmware x86 image probe did not reach its expected boundary: %v\n%s", runErr, output)
		}
		t.Log("firmware booted the x86 EFI shim, which opened grubx64.efi through StorVSP")
		return
	}
	if firmwareContinue {
		if ctx.Err() != nil || !errors.As(runErr, &exit) || exit.ExitCode() != 90 ||
			!bytes.Contains(output, []byte("pouf diagnostic pre-enabled SynIC control")) ||
			!bytes.Contains(output, []byte("pouf firmware consumed synthetic timer message")) ||
			!bytes.Contains(output, []byte("pouf StorVSP disk opened")) ||
			!bytes.Contains(output, []byte("pouf StorVSP disk read")) ||
			!bytes.Contains(output, []byte("pouf firmware bounded progress snapshot")) ||
			bytes.Contains(output, []byte("pouf VMBus probe failed")) {
			t.Fatalf("firmware storage diagnostic did not reach its expected boundary: %v\n%s", runErr, output)
		}
		t.Log("firmware handled timers and read the disposable StorVSP disk")
		return
	}
	if timerDeliver {
		if ctx.Err() != nil || !errors.As(runErr, &exit) || exit.ExitCode() != 95 ||
			!bytes.Contains(output, []byte("pouf diagnostic pre-enabled SynIC control")) ||
			!bytes.Contains(output, []byte("pouf synthetic timer safe write committed reg=400000b1 value=186a0")) ||
			!bytes.Contains(output, []byte("pouf firmware synthetic timer message published to SINT1")) ||
			!bytes.Contains(output, []byte("pouf firmware timer interrupt accepted")) ||
			!bytes.Contains(output, []byte("pouf firmware consumed synthetic timer message")) {
			t.Fatalf("firmware timer delivery probe did not reach the expected boundary: %v\n%s", runErr, output)
		}
		t.Log("firmware accepted the timer interrupt and consumed its message")
		return
	}
	if noSynIC {
		for _, evidence := range []string{"pouf diagnostic SynIC control starts disabled", "pouf synthetic timer safe write committed reg=400000b1 value=186a0", "pouf diagnostic timer due while SynIC disabled"} {
			if !bytes.Contains(output, []byte(evidence)) {
				t.Fatalf("disabled SynIC probe missing %q: %v\n%s", evidence, runErr, output)
			}
		}
		if ctx.Err() != nil || !errors.As(runErr, &exit) || exit.ExitCode() != 106 || bytes.Contains(output, []byte("pouf diagnostic pre-enabled SynIC control")) || bytes.Contains(output, []byte("pouf guest WRMSR reg=40000080 value=1")) || bytes.Contains(output, []byte("pouf firmware synthetic timer message published")) || bytes.Contains(output, []byte("pouf VMBus probe failed")) {
			t.Fatalf("disabled SynIC control produced an unexpected result: %v\n%s", runErr, output)
		}
		t.Log("firmware armed a timer that became due while SynIC remained disabled")
		return
	}
	if timerExpire {
		if ctx.Err() != nil || !errors.As(runErr, &exit) || exit.ExitCode() != 94 ||
			!bytes.Contains(output, []byte("pouf diagnostic pre-enabled SynIC control")) ||
			!bytes.Contains(output, []byte("pouf synthetic timer safe write committed reg=400000b1 value=186a0")) ||
			!bytes.Contains(output, []byte("pouf firmware synthetic timer message published to SINT1")) {
			t.Fatalf("firmware timer did not reach the expected expiration: %v\n%s", runErr, output)
		}
		t.Log("firmware armed its 10 ms timer and the first expiration reached its SynIC message slot")
		return
	}
	if timerProbe {
		if ctx.Err() != nil || !errors.As(runErr, &exit) || exit.ExitCode() != 93 ||
			!bytes.Contains(output, []byte("pouf synthetic timer safe write committed reg=400000b1 value=0")) ||
			!bytes.Contains(output, []byte("pouf synthetic timer safe write committed reg=400000b0 value=1000e")) ||
			!bytes.Contains(output, []byte("pouf synthetic timer WRMSR blocked reg=400000b1 value=186a0")) {
			t.Fatalf("firmware lazy timer probe did not reach the expected arming boundary: %v\n%s", runErr, output)
		}
		t.Log("firmware configured a lazy periodic timer; its 10 ms arming write was blocked")
		return
	}

	if hyperv {
		if ctx.Err() != nil || !errors.As(runErr, &exit) || exit.ExitCode() != 91 || !bytes.Contains(output, []byte("pouf guest CPUID leaf=40000003")) || !bytes.Contains(output, []byte("pouf hypercall page enabled")) || !bytes.Contains(output, []byte("missing hypervisor features - Unsupported")) || !bytes.Contains(output, []byte("Handles with gEfiVmbusProtocolGuid not found")) || !bytes.Contains(output, []byte("UnableToBoot")) {
			t.Fatalf("Hyper-V feature diagnostic did not reach the expected boundary: %v\n%s", runErr, output)
		}
		t.Log("firmware connected its hypercall page but rejected the missing synthetic-timer capability")
		return
	}
	if preinit {
		if ctx.Err() != nil || !errors.As(runErr, &exit) || exit.ExitCode() != 91 || !bytes.Contains(output, []byte("pouf MSVM SEC entry executed with boot volume")) || !bytes.Contains(output, []byte("Loading DXE CORE")) || !bytes.Contains(output, []byte("[Bds] Entry")) || !bytes.Contains(output, []byte("Handles with gEfiVmbusProtocolGuid not found")) || !bytes.Contains(output, []byte("UnableToBoot")) || !bytes.Contains(output, []byte("partition firmware diagnostics callback: -1")) {
			t.Fatalf("preinitialized firmware did not reach the expected boot-device failure: %v\n%s", runErr, output)
		}
		t.Log("firmware reached BDS; VMBus and a boot device were unavailable")
		return
	}
	if ctx.Err() != nil || !errors.As(runErr, &exit) || exit.ExitCode() != 91 || !bytes.Contains(output, []byte("pouf MSVM SEC entry executed")) {
		t.Fatalf("SEC diagnostic did not stop at the expected callback: %v\n%s", runErr, output)
	}
	if os.Getenv("POUF_TEST_MSVM_X64_CONFIG") == "1" {
		if !bytes.Contains(output, []byte("partition boot finalize callback: -1")) {
			t.Fatalf("configured firmware did not reach MTRR finalization: %s", output)
		}
	} else if !bytes.Contains(output, []byte("Malformed Header (Structure count)")) || !bytes.Contains(output, []byte("MsvmPkg FAIL_FAST")) {
		t.Fatalf("missing expected no-configuration diagnostic: %s", output)
	}
	t.Logf("SEC diagnostic stopped as expected; output:\n%s", output)
}

func TestNetBSDLiveCaptureRequiresGuestResult(t *testing.T) {
	if _, ok := any(&netbsdMenuCapture{}).(io.ReaderFrom); ok {
		t.Fatal("menu capture can bypass its Write method")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var input bytes.Buffer
	capture := &netbsdLiveCapture{input: &input, cancel: cancel, result: make(chan error, 2)}
	if _, ok := any(capture).(io.ReaderFrom); ok {
		t.Fatal("capture can bypass its Write method")
	}
	if _, err := capture.Write([]byte("NetBSD login:")); err != nil {
		t.Fatal(err)
	}
	if err := <-capture.result; err != nil {
		t.Fatal(err)
	}
	if input.String() != "root\r" {
		t.Fatalf("unexpected login input %q", input.String())
	}
	if _, err := capture.Write([]byte("\nnetbsd# ")); err != nil {
		t.Fatal(err)
	}
	if err := <-capture.result; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(input.String(), "POUF_FW_NET_%s") {
		t.Fatalf("missing command %q", input.String())
	}
	if _, err := capture.Write(input.Bytes()); err != nil {
		t.Fatal(err)
	}
	if ctx.Err() != nil {
		t.Fatal("echoed command matched the result")
	}
	if _, err := capture.Write([]byte("\r\nPOUF_FW_NET_OK\r\n")); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatal("guest result did not stop capture")
	}
}

// This isolated control sends MSIs through QEMU's qtest interface after the
// BSP is halted. It validates this test interface, not a production wakeup API.
func TestTCGExternalMSIWakesBSP(t *testing.T) {
	qemu, firmware := os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE")
	if qemu == "" || firmware == "" {
		t.Skip("set POUF_PLUGIN_QEMU and POUF_PLUGIN_FIRMWARE")
	}
	dir := t.TempDir()
	image, err := os.ReadFile("testdata/tcg_plugin_smp_bsp_irq_probe.bin")
	if err != nil || len(image) != 512 {
		t.Fatalf("read guest: %v", err)
	}
	disk, socket, monitor := filepath.Join(dir, "boot.raw"), filepath.Join(dir, "qtest.sock"), filepath.Join(dir, "qmp.sock")
	if err := os.WriteFile(disk, image, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, qemu, "-machine", "pc", "-accel", "tcg,thread=multi", "-smp", "2", "-m", "64", "-L", firmware,
		"-display", "none", "-serial", "none", "-monitor", "none", "-no-reboot",
		"-drive", "file="+disk+",if=floppy,format=raw", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
		"-qtest", "unix:"+socket+",server=on,wait=off", "-qmp", "unix:"+monitor+",server=on,wait=off")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() { cancel(); <-done }()
	var conn net.Conn
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		conn, err = net.DialTimeout("unix", socket, time.Second)
		if err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if conn == nil {
		t.Fatalf("connect qtest: %v", err)
	}
	defer conn.Close()
	reader := bufio.NewReader(conn)
	command := func(s string) string {
		t.Helper()
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := fmt.Fprintln(conn, s); err != nil {
			t.Fatalf("qtest %q: %v", s, err)
		}
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				t.Fatalf("qtest %q: %v", s, err)
			}
			if strings.HasPrefix(line, "OK") || strings.HasPrefix(line, "FAIL") {
				return strings.TrimSpace(line)
			}
		}
	}
	awaitByte := func(addr, want string) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if got := command("readb " + addr); got == "OK "+want {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("guest did not set %s to %s", addr, want)
	}
	awaitByte("0x500", "0x0000000000000001")
	qmp, err := net.DialTimeout("unix", monitor, 5*time.Second)
	if err != nil {
		t.Fatalf("connect QMP: %v", err)
	}
	defer qmp.Close()
	if err := qmp.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	qmpReader := bufio.NewReader(qmp)
	if _, err := qmpReader.ReadString('\n'); err != nil {
		t.Fatalf("read QMP greeting: %v", err)
	}
	qmpCommand := func(request string) map[string]json.RawMessage {
		t.Helper()
		if _, err := fmt.Fprintln(qmp, request); err != nil {
			t.Fatalf("send QMP command: %v", err)
		}
		for {
			line, err := qmpReader.ReadBytes('\n')
			if err != nil {
				t.Fatalf("read QMP response: %v", err)
			}
			var response map[string]json.RawMessage
			if err := json.Unmarshal(line, &response); err != nil {
				t.Fatalf("decode QMP response: %v", err)
			}
			if _, ok := response["error"]; ok {
				t.Fatalf("QMP error: %s", line)
			}
			if _, ok := response["return"]; ok {
				return response
			}
		}
	}
	qmpCommand(`{"execute":"qmp_capabilities"}`)
	halted := false
	for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); {
		response := qmpCommand(`{"execute":"human-monitor-command","arguments":{"command-line":"info registers","cpu-index":0}}`)
		var registers string
		if err := json.Unmarshal(response["return"], &registers); err != nil {
			t.Fatalf("decode CPU registers: %v", err)
		}
		if strings.Contains(registers, "HLT=1") {
			halted = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !halted {
		t.Fatal("BSP did not enter HLT before MSI injection")
	}
	if got := command("readb 0x501"); got != "OK 0x0000000000000000" {
		t.Fatalf("unexpected initial interrupt count: %s", got)
	}
	if got := command("writel 0xfee00000 0x51"); got != "OK" {
		t.Fatalf("first MSI: %s", got)
	}
	awaitByte("0x501", "0x0000000000000001")
	if got := command("writel 0xfee00000 0xf3"); got != "OK" {
		t.Fatalf("second MSI: %s", got)
	}
	select {
	case err := <-done:
		// Restore a value for the deferred cleanup to receive.
		done <- err
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 91 {
			t.Fatalf("guest did not receive both MSIs: %v\n%s", err, stderr.String())
		}
	case <-ctx.Done():
		t.Fatalf("guest did not exit after both MSIs: %v", ctx.Err())
	}
}

// The guest requires three local-APIC timer interrupts, and optionally two
// synthetic MSIs, before it exits. This is a controlled interrupt test, not
// evidence that the VMBus frontend is generally SMP-safe.
func TestTCGMixedTimerAndSyntheticInterrupts(t *testing.T) {
	qemu, firmware := os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE")
	if qemu == "" || firmware == "" {
		t.Skip("set POUF_PLUGIN_QEMU and POUF_PLUGIN_FIRMWARE")
	}
	dir := t.TempDir()
	cc := os.Getenv("CC")
	if cc == "" {
		cc = "cc"
	}
	plugin := filepath.Join(dir, "mixed-irq.so")
	if out, err := exec.Command(cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-o", plugin, "testdata/tcg_plugin_smp_bsp_irq_probe.c").CombinedOutput(); err != nil {
		t.Fatalf("compile interrupt plugin: %v\n%s", err, out)
	}
	paths := []string{"testdata/tcg_plugin_smp_timer_irq_probe.bin", "testdata/tcg_plugin_smp_timer_irq_probe_synth.bin",
		"testdata/tcg_plugin_smp_oneshot_irq_probe.bin", "testdata/tcg_plugin_smp_oneshot_irq_probe_synth.bin",
		"testdata/tcg_plugin_smp_long_timer_periodic.bin", "testdata/tcg_plugin_smp_long_timer_periodic_synth.bin",
		"testdata/tcg_plugin_smp_long_timer_oneshot.bin", "testdata/tcg_plugin_smp_long_timer_oneshot_synth.bin"}
	for i, path := range paths {
		image, err := os.ReadFile(path)
		expectedSize := 512
		if i >= 4 {
			expectedSize = 1536
		}
		if err != nil || len(image) != expectedSize || image[510] != 0x55 || image[511] != 0xaa {
			t.Fatalf("invalid timer guest %s: %v", path, err)
		}
		if nasm := os.Getenv("POUF_TEST_NASM"); nasm != "" {
			output := filepath.Join(dir, fmt.Sprintf("assembled-%d.bin", i))
			args := []string{"-f", "bin"}
			if i%2 == 1 {
				args = append(args, "-Dneeded_synth=2")
			}
			if i%4 >= 2 {
				args = append(args, "-Dtimer_oneshot=1")
			}
			source := "testdata/tcg_plugin_smp_timer_irq_probe.asm"
			if i >= 4 {
				source = "testdata/tcg_plugin_smp_long_timer_irq_probe.asm"
			}
			args = append(args, "-o", output, source)
			if out, err := exec.Command(nasm, args...).CombinedOutput(); err != nil {
				t.Fatalf("assemble timer guest: %v\n%s", err, out)
			}
			actual, err := os.ReadFile(output)
			if err != nil || !bytes.Equal(actual, image) {
				t.Fatalf("timer guest differs from source: %v", err)
			}
		}
	}
	run := func(image, options string, timeout time.Duration) ([]byte, error, bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		args := []string{"-machine", "pc", "-accel", "tcg,thread=multi", "-smp", "2", "-m", "64", "-L", firmware,
			"-display", "none", "-serial", "none", "-monitor", "none", "-no-reboot",
			"-drive", "file=" + image + ",if=floppy,format=raw,readonly=on", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"}
		if options != "" {
			args = append(args, "-plugin", plugin+options, "-d", "plugin")
		}
		out, err := exec.CommandContext(ctx, qemu, args...).CombinedOutput()
		return out, err, ctx.Err() != nil
	}
	checkExit := func(out []byte, err error) {
		t.Helper()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 91 {
			t.Fatalf("timer guest did not complete: %v\n%s", err, out)
		}
	}
	for i := 0; i < len(paths); i += 2 {
		out, err, _ := run(paths[i], "", 30*time.Second)
		checkExit(out, err)
		out, err, timedOut := run(paths[i+1], "", 3*time.Second)
		if !timedOut {
			t.Fatalf("guest requiring synthetic MSIs exited without injection: %v\n%s", err, out)
		}
		out, err, _ = run(paths[i+1], ",auto-eoi=on,high-vector=on,self-inject=on,halt-ap=on,hold-idle=on", 30*time.Second)
		checkExit(out, err)
		if !bytes.Contains(out, []byte("pouf AP entered idle")) || bytes.Count(out, []byte("pouf BSP self MSI result=0")) != 2 ||
			bytes.Count(out, []byte("pouf BSP interrupt vector=0xf3")) != 2 || !bytes.Contains(out, []byte("pouf BSP idle hold complete")) {
			t.Fatalf("missing mixed interrupt evidence:\n%s", out)
		}
	}
	// Leave the AP executing its marker loop while the BSP's idle callback
	// injects the synthetic interrupts. Its progress during that callback is
	// scheduler-dependent, so record it without making it a test requirement.
	out, err, _ := run(paths[7], ",auto-eoi=on,high-vector=on,self-inject=on,hold-idle=on", 30*time.Second)
	checkExit(out, err)
	if bytes.Count(out, []byte("pouf BSP self MSI result=0")) != 2 ||
		bytes.Count(out, []byte("pouf BSP interrupt vector=0xf3")) != 2 {
		t.Fatalf("missing active-AP interrupt evidence:\n%s", out)
	}
	if bytes.Contains(out, []byte("pouf AP progressed during BSP injection callback")) {
		t.Log("AP progressed during a BSP injection callback")
	}
	// Exercise sustained interrupt delivery as well as the two-interrupt
	// controls above. This is still a synthetic guest, not a VMBus boot.
	stress := "testdata/tcg_plugin_smp_long_timer_oneshot_200.bin"
	stressImage, err := os.ReadFile(stress)
	if err != nil || len(stressImage) != 1536 || stressImage[510] != 0x55 || stressImage[511] != 0xaa {
		t.Fatalf("invalid sustained interrupt guest: %v", err)
	}
	if nasm := os.Getenv("POUF_TEST_NASM"); nasm != "" {
		output := filepath.Join(dir, "assembled-sustained.bin")
		args := []string{"-f", "bin", "-Dneeded_synth=200", "-Dtimer_oneshot=1", "-o", output, "testdata/tcg_plugin_smp_long_timer_irq_probe.asm"}
		if output, err := exec.Command(nasm, args...).CombinedOutput(); err != nil {
			t.Fatalf("assemble sustained interrupt guest: %v\n%s", err, output)
		}
		actual, err := os.ReadFile(output)
		if err != nil || !bytes.Equal(actual, stressImage) {
			t.Fatalf("sustained interrupt guest differs from source: %v", err)
		}
	}
	for _, opts := range []string{
		",auto-eoi=on,high-vector=on,self-inject=on,halt-ap=on,repeat=200",
		",auto-eoi=on,high-vector=on,self-inject=on,hold-idle=on,short-hold=on,repeat=200",
	} {
		out, err, _ := run(stress, opts, 45*time.Second)
		checkExit(out, err)
		if bytes.Count(out, []byte("pouf BSP self MSI result=0")) != 200 ||
			bytes.Count(out, []byte("pouf BSP interrupt vector=0xf3")) != 200 {
			t.Fatalf("missing sustained interrupt evidence (%s):\n%s", opts, out)
		}
	}
	// The VMBus idle pump may wait for a timer or socket before it writes an
	// MSI. Exercise that order with both a halted and an active AP.
	for _, opts := range []string{
		",auto-eoi=on,high-vector=on,self-inject=on,halt-ap=on,poll-before-inject=on,repeat=200",
		",auto-eoi=on,high-vector=on,self-inject=on,poll-before-inject=on,repeat=200",
	} {
		out, err, _ := run(stress, opts, 45*time.Second)
		checkExit(out, err)
		if bytes.Count(out, []byte("pouf BSP pre-injection poll complete")) != 200 ||
			bytes.Count(out, []byte("pouf BSP self MSI result=0")) != 200 ||
			bytes.Count(out, []byte("pouf BSP interrupt vector=0xf3")) != 200 {
			t.Fatalf("missing poll-before-injection evidence (%s):\n%s", opts, out)
		}
	}
	// Unlike the continuously rearmed timer control, this guest masks its
	// local timer after its third expiration before any synthetic injection.
	stoppedTimer := "testdata/tcg_plugin_smp_long_timer_stopped_200.bin"
	stoppedImage, err := os.ReadFile(stoppedTimer)
	if err != nil || len(stoppedImage) != 1536 || stoppedImage[510] != 0x55 || stoppedImage[511] != 0xaa {
		t.Fatalf("invalid stopped-timer guest: %v", err)
	}
	if nasm := os.Getenv("POUF_TEST_NASM"); nasm != "" {
		output := filepath.Join(dir, "assembled-stopped-timer.bin")
		args := []string{"-f", "bin", "-Dneeded_synth=200", "-Dtimer_oneshot=1", "-Dtimer_stop=1", "-o", output, "testdata/tcg_plugin_smp_long_timer_irq_probe.asm"}
		if out, err := exec.Command(nasm, args...).CombinedOutput(); err != nil {
			t.Fatalf("assemble stopped-timer guest: %v\n%s", err, out)
		}
		actual, err := os.ReadFile(output)
		if err != nil || !bytes.Equal(actual, stoppedImage) {
			t.Fatalf("stopped-timer guest differs from source: %v", err)
		}
	}
	for _, opts := range []string{
		",auto-eoi=on,high-vector=on,self-inject=on,halt-ap=on,wait-timer-mask=on,poll-before-inject=on,repeat=200",
		",auto-eoi=on,high-vector=on,self-inject=on,wait-timer-mask=on,poll-before-inject=on,repeat=200",
	} {
		out, err, _ := run(stoppedTimer, opts, 45*time.Second)
		checkExit(out, err)
		if bytes.Count(out, []byte("pouf BSP pre-injection poll complete")) != 200 ||
			bytes.Count(out, []byte("pouf BSP self MSI result=0")) != 200 ||
			bytes.Count(out, []byte("pouf BSP interrupt vector=0xf3")) != 200 {
			t.Fatalf("missing stopped-timer interrupt evidence (%s):\n%s", opts, out)
		}
	}
	// Exercise simultaneous synthetic interrupts on the AP and BSP while the
	// BSP timer is masked. The guest checks both interrupt counts itself.
	bothIRQs := "testdata/tcg_plugin_smp_long_timer_both_irqs_200.bin"
	bothImage, err := os.ReadFile(bothIRQs)
	if err != nil || len(bothImage) != 1536 || bothImage[510] != 0x55 || bothImage[511] != 0xaa {
		t.Fatalf("invalid dual-interrupt guest: %v", err)
	}
	if nasm := os.Getenv("POUF_TEST_NASM"); nasm != "" {
		output := filepath.Join(dir, "assembled-dual-interrupt.bin")
		args := []string{"-f", "bin", "-Dneeded_synth=200", "-Dtimer_oneshot=1", "-Dtimer_stop=1", "-Dap_irq=1", "-o", output, "testdata/tcg_plugin_smp_long_timer_irq_probe.asm"}
		if out, err := exec.Command(nasm, args...).CombinedOutput(); err != nil {
			t.Fatalf("assemble dual-interrupt guest: %v\n%s", err, out)
		}
		actual, err := os.ReadFile(output)
		if err != nil || !bytes.Equal(actual, bothImage) {
			t.Fatalf("dual-interrupt guest differs from source: %v", err)
		}
	}
	out, err, _ = run(bothIRQs, ",auto-eoi=on,high-vector=on,self-inject=on,wait-timer-mask=on,poll-before-inject=on,ap-irq=on,repeat=200", 45*time.Second)
	checkExit(out, err)
	for _, marker := range []string{"pouf BSP pre-injection poll complete", "pouf BSP self MSI result=0", "pouf BSP interrupt vector=0xf3", "pouf AP self MSI result=0", "pouf AP interrupt vector=0xf3"} {
		if bytes.Count(out, []byte(marker)) != 200 {
			t.Fatalf("missing dual-interrupt evidence %q:\n%s", marker, out)
		}
	}
	if bytes.Contains(out, []byte("pouf AP MSI during BSP idle callback")) {
		t.Log("AP issued an MSI during a BSP idle callback")
	}
	// Inject at the instruction boundary immediately before HLT, preserving
	// the HLT itself. This checks a different boundary from the idle callback.
	out, err, _ = run(stress, ",auto-eoi=on,high-vector=on,self-inject=on,inject-on-hlt=on,repeat=200", 45*time.Second)
	checkExit(out, err)
	if bytes.Count(out, []byte("pouf BSP HLT MSI result=0")) != 200 ||
		bytes.Count(out, []byte("pouf BSP interrupt vector=0xf3")) != 200 {
		t.Fatalf("missing HLT-boundary interrupt evidence:\n%s", out)
	}
	// Repeat with the CPU and file-backed RAM topology used by the private
	// Azure SMP diagnostic. The fixture still does not exercise VMBus.
	ram, err := os.CreateTemp(dir, "shared-ram-*")
	if err != nil {
		t.Fatal(err)
	}
	ramPath := ram.Name()
	if err := ram.Truncate(2048 << 20); err != nil {
		ram.Close()
		t.Fatal(err)
	}
	if err := ram.Close(); err != nil {
		t.Fatal(err)
	}
	azureCtx, azureCancel := context.WithTimeout(context.Background(), 45*time.Second)
	azureArgs := []string{"-machine", "pc,memory-backend=poufshared", "-accel", "tcg,thread=multi",
		"-smp", "2,sockets=1,cores=2,threads=1", "-m", "2048", "-cpu", "max,hypervisor=on,x2apic=off",
		"-object", "memory-backend-file,id=poufshared,mem-path=" + escape(ramPath) + ",size=2048M,share=on",
		"-L", firmware, "-display", "none", "-serial", "none", "-monitor", "none", "-no-reboot",
		"-drive", "file=" + stress + ",if=floppy,format=raw,readonly=on", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
		"-plugin", plugin + ",auto-eoi=on,high-vector=on,self-inject=on,inject-on-hlt=on,repeat=200", "-d", "plugin"}
	out, err = exec.CommandContext(azureCtx, qemu, azureArgs...).CombinedOutput()
	azureCancel()
	checkExit(out, err)
	if bytes.Count(out, []byte("pouf BSP HLT MSI result=0")) != 200 ||
		bytes.Count(out, []byte("pouf BSP interrupt vector=0xf3")) != 200 {
		t.Fatalf("missing Azure-topology HLT interrupt evidence:\n%s", out)
	}
	if os.Getenv("POUF_TEST_CGO_IDLE_BRIDGE") == "1" {
		archive := filepath.Join(dir, "idle-bridge.a")
		build := exec.Command("go", "build", "-buildmode=c-archive", "-o", archive, "testdata/tcg_plugin_idle_bridge.go")
		build.Env = append(os.Environ(), "CGO_ENABLED=1")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build Go idle bridge: %v\n%s", err, out)
		}
		args := []string{"-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-DPOUF_IDLE_CGO_BRIDGE",
			"-o", plugin, "testdata/tcg_plugin_smp_bsp_irq_probe.c", "-Wl,--whole-archive", archive,
			"-Wl,--no-whole-archive", "-pthread", "-ldl", "-lm"}
		if out, err := exec.Command(cc, args...).CombinedOutput(); err != nil {
			t.Fatalf("compile Go idle bridge plugin: %v\n%s", err, out)
		}
		out, err, _ := run(paths[7], ",auto-eoi=on,high-vector=on,self-inject=on,halt-ap=on,hold-idle=on", 30*time.Second)
		checkExit(out, err)
		if !bytes.Contains(out, []byte("pouf AP entered idle")) || bytes.Count(out, []byte("pouf BSP self MSI result=0")) != 2 ||
			bytes.Count(out, []byte("pouf BSP interrupt vector=0xf3")) != 2 {
			t.Fatalf("missing Go-bridged mixed interrupt evidence:\n%s", out)
		}
		// Combine the Go call boundary with the masked-timer, interleaved AP
		// and BSP control. This bridge is independent of the VMBus partition.
		out, err, _ = run(bothIRQs, ",auto-eoi=on,high-vector=on,self-inject=on,wait-timer-mask=on,poll-before-inject=on,ap-irq=on,repeat=200", 60*time.Second)
		checkExit(out, err)
		for _, marker := range []string{"pouf BSP pre-injection poll complete", "pouf BSP self MSI result=0", "pouf BSP interrupt vector=0xf3", "pouf AP self MSI result=0", "pouf AP interrupt vector=0xf3"} {
			if bytes.Count(out, []byte(marker)) != 200 {
				t.Fatalf("missing Go-bridged dual-interrupt evidence %q:\n%s", marker, out)
			}
		}
		if bytes.Contains(out, []byte("pouf AP MSI during BSP idle callback")) {
			t.Log("AP issued an MSI during a Go-bridged BSP idle callback")
		}
	}
}

// This isolated control verifies that an AP can issue an MSI targeted at the
// halted BSP. It does not exercise the VMBus plugin or establish SMP safety.
func TestTCGPluginIdleBSPInterrupt(t *testing.T) {
	qemu, firmware := os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE")
	if qemu == "" || firmware == "" {
		t.Skip("set POUF_PLUGIN_QEMU and POUF_PLUGIN_FIRMWARE")
	}
	dir := t.TempDir()
	boot, err := os.ReadFile("testdata/tcg_plugin_smp_bsp_irq_probe.bin")
	if err != nil || len(boot) != 512 || boot[510] != 0x55 || boot[511] != 0xaa {
		t.Fatalf("invalid boot fixture: %v", err)
	}
	if assembler := os.Getenv("POUF_TEST_NASM"); assembler != "" {
		assembled := filepath.Join(dir, "assembled.bin")
		if out, err := exec.Command(assembler, "-f", "bin", "testdata/tcg_plugin_smp_bsp_irq_probe.asm", "-o", assembled).CombinedOutput(); err != nil {
			t.Fatalf("assemble fixture: %v\n%s", err, out)
		}
		actual, err := os.ReadFile(assembled)
		if err != nil || !bytes.Equal(actual, boot) {
			t.Fatalf("assembled fixture differs: %v", err)
		}
	}
	disk := filepath.Join(dir, "boot.raw")
	if err := os.WriteFile(disk, boot, 0600); err != nil {
		t.Fatal(err)
	}
	cc := os.Getenv("CC")
	if cc == "" {
		cc = "cc"
	}
	plugin := filepath.Join(dir, "bsp-irq.so")
	if out, err := exec.Command(cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-o", plugin, "testdata/tcg_plugin_smp_bsp_irq_probe.c").CombinedOutput(); err != nil {
		t.Fatalf("compile plugin: %v\n%s", err, out)
	}
	run := func(opt string, timeout time.Duration) ([]byte, error, bool) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		args := []string{"-machine", "pc", "-accel", "tcg,thread=multi", "-smp", "2", "-m", "64", "-L", firmware, "-display", "none", "-serial", "none", "-monitor", "none", "-no-reboot", "-drive", "file=" + disk + ",if=floppy,format=raw", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-plugin", plugin + opt, "-d", "plugin"}
		out, err := exec.CommandContext(ctx, qemu, args...).CombinedOutput()
		return out, err, ctx.Err() != nil
	}
	out, err, timeout := run("", 4*time.Second)
	if !timeout || bytes.Count(out, []byte("pouf BSP MSI result=0")) != 2 || bytes.Count(out, []byte("pouf BSP interrupt vector=0x51")) != 1 {
		t.Fatalf("without EOI, BSP should handle one interrupt: %v\n%s", err, out)
	}
	out, err, _ = run(",auto-eoi=on", 30*time.Second)
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 91 || bytes.Count(out, []byte("pouf BSP MSI result=0")) != 2 || bytes.Count(out, []byte("pouf BSP interrupt vector=0x51")) != 2 || bytes.Count(out, []byte("pouf BSP EOI result=0")) != 2 {
		t.Fatalf("BSP did not handle both AP-issued interrupts: %v\n%s", err, out)
	}
	out, err, _ = run(",auto-eoi=on,high-vector=on", 30*time.Second)
	if !errors.As(err, &exit) || exit.ExitCode() != 91 || bytes.Count(out, []byte("pouf BSP interrupt vector=0xf3")) != 2 || bytes.Count(out, []byte("pouf BSP EOI result=0")) != 2 {
		t.Fatalf("BSP did not handle both high-vector AP-issued interrupts: %v\n%s", err, out)
	}
	out, err, _ = run(",auto-eoi=on,high-vector=on,self-inject=on", 30*time.Second)
	if !errors.As(err, &exit) || exit.ExitCode() != 91 || bytes.Count(out, []byte("pouf BSP self MSI result=0")) != 2 || bytes.Count(out, []byte("pouf BSP interrupt vector=0xf3")) != 2 {
		t.Fatalf("BSP did not handle both self-injected idle interrupts: %v\n%s", err, out)
	}
	out, err, _ = run(",auto-eoi=on,high-vector=on,self-inject=on,halt-ap=on", 30*time.Second)
	if !errors.As(err, &exit) || exit.ExitCode() != 91 || !bytes.Contains(out, []byte("pouf AP entered idle")) || bytes.Count(out, []byte("pouf BSP self MSI result=0")) != 2 || bytes.Count(out, []byte("pouf BSP interrupt vector=0xf3")) != 2 {
		t.Fatalf("BSP did not handle self-injected interrupts with the AP idle: %v\n%s", err, out)
	}
	if os.Getenv("POUF_TEST_CGO_IDLE_BRIDGE") == "1" {
		archive := filepath.Join(dir, "idle-bridge.a")
		build := exec.Command("go", "build", "-buildmode=c-archive", "-o", archive, "testdata/tcg_plugin_idle_bridge.go")
		build.Env = append(os.Environ(), "CGO_ENABLED=1")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build Go idle bridge: %v\n%s", err, out)
		}
		args := []string{"-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-DPOUF_IDLE_CGO_BRIDGE", "-o", plugin, "testdata/tcg_plugin_smp_bsp_irq_probe.c", "-Wl,--whole-archive", archive, "-Wl,--no-whole-archive", "-pthread", "-ldl", "-lm"}
		if out, err := exec.Command(cc, args...).CombinedOutput(); err != nil {
			t.Fatalf("compile Go idle bridge plugin: %v\n%s", err, out)
		}
		out, err, _ = run(",auto-eoi=on,high-vector=on,self-inject=on,halt-ap=on", 30*time.Second)
		if !errors.As(err, &exit) || exit.ExitCode() != 91 || !bytes.Contains(out, []byte("pouf AP entered idle")) || bytes.Count(out, []byte("pouf BSP self MSI result=0")) != 2 || bytes.Count(out, []byte("pouf BSP interrupt vector=0xf3")) != 2 {
			t.Fatalf("BSP did not handle Go-bridged idle interrupts: %v\n%s", err, out)
		}
		// Restore the C-only fixture for the remaining controls.
		if out, err := exec.Command(cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-o", plugin, "testdata/tcg_plugin_smp_bsp_irq_probe.c").CombinedOutput(); err != nil {
			t.Fatalf("restore C-only plugin: %v\n%s", err, out)
		}
	}
	out, err, _ = run(",auto-eoi=on,hold-idle=on", 30*time.Second)
	if !errors.As(err, &exit) || exit.ExitCode() != 91 || !bytes.Contains(out, []byte("pouf BSP idle hold complete")) || bytes.Count(out, []byte("pouf BSP interrupt vector=0x51")) != 2 {
		t.Fatalf("BSP did not handle AP-issued interrupts after a held idle callback: %v\n%s", err, out)
	}
	out, err, _ = run(",auto-eoi=on,hold-idle=on,high-vector=on", 30*time.Second)
	if !errors.As(err, &exit) || exit.ExitCode() != 91 || !bytes.Contains(out, []byte("pouf BSP idle hold complete")) || bytes.Count(out, []byte("pouf BSP interrupt vector=0xf3")) != 2 {
		t.Fatalf("BSP did not handle high-vector interrupts after a held idle callback: %v\n%s", err, out)
	}
}
