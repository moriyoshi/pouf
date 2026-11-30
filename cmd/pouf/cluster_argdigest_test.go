// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pouf/internal/clusterspec"
	"pouf/internal/qemu"
	"pouf/internal/report"
)

// argDigestSpec names UEFI firmware in defaults.args and a bare QEMU
// command name in one instance's args.
const argDigestSpec = `
version: 1
overlay: lab
provider: ec2
report_dir: out
defaults:
  image: images/disk.qcow2
  args: [--no-user-config, --arch, amd64, --boot, uefi, --firmware-code, fw/code.fd, --firmware-vars, fw/vars.fd, --accel, tcg, --expect-serial, "login:"]
instances:
  - name: a
  - name: b
    args: [--qemu-binary, qemu-pouf-test]
`

// reportQEMU makes the fake runner report exe as the QEMU binary of the
// instances that ask for the bare command qemu-pouf-test.
func reportQEMU(t *testing.T, f *fakeVMs, exe string) {
	t.Helper()
	clusterRunner.run = func(ctx context.Context, opts qemu.RunOptions) (*report.Report, error) {
		r, err := f.run(ctx, opts)
		if r != nil && opts.Config.QEMUBinary == "qemu-pouf-test" {
			r.QEMUBinaryPath = exe
		}
		return r, err
	}
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func TestClusterLockfilePinsPathValuedArgs(t *testing.T) {
	useNetworkBase(t)
	dir, path := writeV1(t, argDigestSpec)
	code := writeFile(t, dir, "fw/code.fd", "code")
	vars := writeFile(t, dir, "fw/vars.fd", "vars")
	bin := t.TempDir()
	exe := writeFile(t, bin, "qemu-pouf-test", "qemu v1")
	if err := os.Chmod(exe, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	f := useFakeVMs(t)
	reportQEMU(t, f, exe)
	if out, err := runPouf(t, "cluster", path); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if f.opts["a"].Config.FirmwareVars != vars || f.opts["b"].Config.QEMUBinary != "qemu-pouf-test" {
		t.Fatalf("args not applied: %+v", f.opts["b"].Config)
	}
	lockPath := filepath.Join(dir, "out", clusterspec.LockfileName)
	data, _ := os.ReadFile(lockPath)
	for _, want := range []string{
		"arg_digests:\n    " + code + ": " + sha256Hex("code") + "\n    " + vars + ": " + sha256Hex("vars") + "\n",
		"arg_digests:\n      qemu-pouf-test: " + sha256Hex("qemu v1") + "\n",
	} {
		if !strings.Contains(string(data), want) {
			t.Errorf("lockfile lacks %q:\n%s", want, data)
		}
	}
	f2 := useFakeVMs(t)
	reportQEMU(t, f2, exe)
	if out, err := runPouf(t, "cluster", "--report-dir", filepath.Join(t.TempDir(), "r"), lockPath); err != nil || f2.runs != 2 {
		t.Fatalf("rerun: %v\n%s", err, out)
	}
	// A changed file named in args fails the rerun before anything is
	// inspected or boots, names the option and path, and leaves nothing.
	for _, tc := range []struct{ file, body, want string }{
		{vars, "vars v2", "cluster spec: defaults.args: --firmware-vars " + vars + " has SHA-256 " + sha256Hex("vars v2") + ", but arg_digests pins " + sha256Hex("vars") + "; the input changed"},
		{exe, "qemu v2", `cluster spec: instances[1] (b): args: --qemu-binary qemu-pouf-test (` + exe + `) has SHA-256 ` + sha256Hex("qemu v2")},
	} {
		old, _ := os.ReadFile(tc.file)
		writeFile(t, filepath.Dir(tc.file), filepath.Base(tc.file), tc.body)
		f3 := useFakeVMs(t)
		reportDir := filepath.Join(t.TempDir(), "r")
		if _, err := runPouf(t, "cluster", "--report-dir", reportDir, lockPath); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.file, err, tc.want)
		}
		if f3.runs != 0 || len(f3.inspected) != 0 {
			t.Errorf("%s: booted %d, inspected %v", tc.file, f3.runs, f3.inspected)
		}
		if _, err := os.Stat(reportDir); !os.IsNotExist(err) {
			t.Errorf("%s: report dir left behind: %v", tc.file, err)
		}
		writeFile(t, filepath.Dir(tc.file), filepath.Base(tc.file), string(old))
	}
}

// Only version 1 specs digest the files their args name; a legacy spec's
// args still reach the runner verbatim.
func TestClusterLegacySpecArgsNotDigested(t *testing.T) {
	useNetworkBase(t)
	cwd := t.TempDir()
	t.Chdir(cwd)
	args := []string{"--no-user-config", "--arch", "amd64", "--boot", "bios", "--expect-serial", "login:", "--qemu-binary", "./missing/qemu", "a.img"}
	data, _ := json.Marshal(&clusterSpec{Provider: "ec2", ReportDir: "out", Instances: []clusterInstance{{Name: "a", Args: args}}})
	f := useFakeVMs(t)
	if out, err := runPouf(t, "cluster", writeFile(t, t.TempDir(), "legacy.json", string(data))); err != nil || f.runs != 1 {
		t.Fatalf("legacy: %v\n%s", err, out)
	}
	// The same args in a version 1 spec name a file that cannot be pinned.
	_, path := writeV1(t, "version: 1\nprovider: ec2\nreport_dir: out\ninstances:\n  - name: a\n    image: images/disk.qcow2\n    args: [--no-user-config, --arch, amd64, --boot, bios, --expect-serial, \"login:\", --qemu-binary, ./missing/qemu]\n")
	f2 := useFakeVMs(t)
	if _, err := runPouf(t, "cluster", path); err == nil || !strings.Contains(err.Error(), "args: --qemu-binary: open ") || f2.runs != 0 {
		t.Fatalf("v1: %v", err)
	}
}
