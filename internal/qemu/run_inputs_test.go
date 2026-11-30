// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"pouf/internal/image"
	"pouf/internal/report"
)

// The post-run source digest previously had a fixed 30 s limit, so a large
// image that the pre-run digest finished within the run budget could turn a
// passing run into an inconclusive one.
func TestPostRunDigestTimeoutScalesAndStaysBounded(t *testing.T) {
	if got := postRunDigestTimeout(512, 0); got != 30*time.Second {
		t.Fatalf("small image: %v", got)
	}
	if got := postRunDigestTimeout(64<<30, 0); got < 30*time.Second+4096*time.Second {
		t.Fatalf("64 GiB image is not scaled: %v", got)
	}
	if got := postRunDigestTimeout(512, 20*time.Minute); got != 20*time.Minute {
		t.Fatalf("run budget is not used: %v", got)
	}
	if got := postRunDigestTimeout(1<<62, 0); got != 6*time.Hour {
		t.Fatalf("huge image is not capped: %v", got)
	}
}

func writeInput(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func firmwareCheck(t *testing.T, r *report.Report) report.Check {
	t.Helper()
	var found []report.Check
	for _, check := range r.Checks {
		if check.Name == "firmware-unchanged" {
			found = append(found, check)
		}
	}
	if len(found) != 1 || !found[0].Required {
		t.Fatalf("expected one required firmware-unchanged check: %+v", r.Checks)
	}
	return found[0]
}

func TestFirmwareInputDigests(t *testing.T) {
	dir := t.TempDir()
	code := writeInput(t, dir, "code.fd", "code")
	vars := writeInput(t, dir, "vars.fd", "vars")
	plugin := writeInput(t, dir, "plugin.so", "plugin")
	cfg := Config{FirmwareCode: code, FirmwareVars: vars, AzureARM64TCGPlugin: plugin}

	inputs, errs := digestFirmwareInputs(context.Background(), cfg)
	if len(inputs) != 3 || len(errs) != 3 {
		t.Fatalf("absent inputs must be omitted: %+v", inputs)
	}
	for i, want := range []string{"firmware-code", "firmware-vars", "azure-arm64-tcg-plugin"} {
		if inputs[i].Name != want || inputs[i].SHA256 == "" || errs[i] != nil {
			t.Fatalf("input %d: %+v %v", i, inputs[i], errs[i])
		}
	}

	r := &report.Report{FirmwareInputs: append([]report.InputDigest(nil), inputs...)}
	if err := checkFirmwareUnchanged(r, errs, 0); err != nil {
		t.Fatal(err)
	}
	if check := firmwareCheck(t, r); check.Status != report.Passed {
		t.Fatalf("unchanged firmware: %+v", check)
	}
	for _, input := range r.FirmwareInputs {
		if input.PostRunSHA256 != input.SHA256 {
			t.Fatalf("post-run digest not recorded: %+v", input)
		}
	}

	// A changed template fails the run even if another digest is unknown.
	if err := os.WriteFile(vars, []byte("modified"), 0600); err != nil {
		t.Fatal(err)
	}
	r = &report.Report{FirmwareInputs: append([]report.InputDigest(nil), inputs...)}
	r.FirmwareInputs[2].Path = filepath.Join(dir, "missing")
	if err := checkFirmwareUnchanged(r, errs, 0); err == nil || !strings.Contains(err.Error(), "firmware-vars") {
		t.Fatalf("changed firmware returned %v", err)
	}
	if check := firmwareCheck(t, r); check.Status != report.Failed {
		t.Fatalf("changed firmware: %+v", check)
	}

	// A digest that cannot be computed before or after the run is unknown.
	r = &report.Report{FirmwareInputs: []report.InputDigest{inputs[0], {Name: "firmware-vars", Path: vars}}}
	if err := checkFirmwareUnchanged(r, []error{nil, errors.New("synthetic read error")}, 0); err == nil || !strings.Contains(err.Error(), "synthetic read error") {
		t.Fatalf("missing pre-run digest returned %v", err)
	}
	if check := firmwareCheck(t, r); check.Status != report.Inconclusive {
		t.Fatalf("missing pre-run digest: %+v", check)
	}
	r = &report.Report{FirmwareInputs: []report.InputDigest{{Name: "firmware-code", Path: filepath.Join(dir, "missing"), SHA256: inputs[0].SHA256}}}
	if err := checkFirmwareUnchanged(r, nil, 0); err == nil {
		t.Fatal("missing post-run digest returned no error")
	}
	if check := firmwareCheck(t, r); check.Status != report.Inconclusive {
		t.Fatalf("missing post-run digest: %+v", check)
	}

	// Runs without firmware inputs record neither inputs nor a check.
	r = &report.Report{}
	if err := checkFirmwareUnchanged(r, nil, 0); err != nil || len(r.Checks) != 0 {
		t.Fatalf("BIOS run: %v %+v", err, r.Checks)
	}
}

// A user-supplied Nitro UEFI chainloader is staged into the guest's EFI system
// partition, so it is a boot input like the firmware templates. It was
// previously not digested, so a run that modified it passed
// firmware-unchanged.
func TestFirmwareInputDigestsCoverNitroChainloader(t *testing.T) {
	dir := t.TempDir()
	code := writeInput(t, dir, "code.fd", "code")
	vars := writeInput(t, dir, "vars.fd", "vars")
	chain := writeInput(t, dir, "nitro-uefi-chain.efi", "chainloader")
	cfg := Config{FirmwareCode: code, FirmwareVars: vars, NitroUEFIChainloader: chain}

	inputs, errs := digestFirmwareInputs(context.Background(), cfg)
	if len(inputs) != 3 || len(errs) != 3 {
		t.Fatalf("chainloader not digested: %+v", inputs)
	}
	if last := inputs[2]; last.Name != "nitro-uefi-chainloader" || last.Path != chain || last.SHA256 == "" || errs[2] != nil {
		t.Fatalf("chainloader input: %+v %v", last, errs[2])
	}

	r := &report.Report{FirmwareInputs: append([]report.InputDigest(nil), inputs...)}
	if err := checkFirmwareUnchanged(r, errs, 0); err != nil {
		t.Fatal(err)
	}
	if check := firmwareCheck(t, r); check.Status != report.Passed {
		t.Fatalf("unchanged chainloader: %+v", check)
	}

	if err := os.WriteFile(chain, []byte("modified"), 0600); err != nil {
		t.Fatal(err)
	}
	r = &report.Report{FirmwareInputs: append([]report.InputDigest(nil), inputs...)}
	if err := checkFirmwareUnchanged(r, errs, 0); err == nil || !strings.Contains(err.Error(), "nitro-uefi-chainloader") {
		t.Fatalf("changed chainloader returned %v", err)
	}
	if check := firmwareCheck(t, r); check.Status != report.Failed || !strings.Contains(check.Detail, "nitro-uefi-chainloader") {
		t.Fatalf("changed chainloader: %+v", check)
	}

	// A chainloader that disappears during the run is inconclusive.
	if err := os.Remove(chain); err != nil {
		t.Fatal(err)
	}
	r = &report.Report{FirmwareInputs: append([]report.InputDigest(nil), inputs...)}
	if err := checkFirmwareUnchanged(r, errs, 0); err == nil || !strings.Contains(err.Error(), "nitro-uefi-chainloader") {
		t.Fatalf("missing chainloader returned %v", err)
	}
	if check := firmwareCheck(t, r); check.Status != report.Inconclusive {
		t.Fatalf("missing chainloader: %+v", check)
	}
}

// A UEFI run records its firmware digests even when launch fails.
func TestUEFIRunRecordsFirmwareDigests(t *testing.T) {
	dir := t.TempDir()
	base := writeInput(t, dir, "disk.raw", string(make([]byte, 512)))
	digest, err := image.Digest(context.Background(), base)
	if err != nil {
		t.Fatal(err)
	}
	code := writeInput(t, dir, "code.fd", "code")
	vars := writeInput(t, dir, "vars.fd", "vars")
	t.Setenv("PATH", t.TempDir())
	arch := "amd64"
	if runtime.GOARCH == "arm64" {
		arch = "arm64"
	}
	r, err := Run(context.Background(), RunOptions{
		Image:      image.Info{Path: base, Format: "raw", VirtualSize: 512, SHA256: digest},
		Config:     Config{Arch: arch, Boot: "uefi", Accel: "tcg", MemoryMiB: 128, CPUs: 1, FirmwareCode: code, FirmwareVars: vars},
		OutputRoot: filepath.Join(dir, "out"),
	})
	if err == nil || r == nil || r.Status != report.Failed {
		t.Fatalf("expected failed report: %v", err)
	}
	if len(r.FirmwareInputs) != 2 || r.FirmwareInputs[0].Path != code || r.FirmwareInputs[1].Path != vars {
		t.Fatalf("firmware inputs: %+v", r.FirmwareInputs)
	}
	for _, input := range r.FirmwareInputs {
		if input.SHA256 == "" || input.PostRunSHA256 != input.SHA256 {
			t.Fatalf("firmware digest: %+v", input)
		}
	}
	if check := firmwareCheck(t, r); check.Status != report.Passed {
		t.Fatalf("firmware check: %+v", check)
	}
}

func TestGuestNetworkMTUMatchesDevice(t *testing.T) {
	for _, tc := range []struct {
		cfg  Config
		want uint16
	}{
		{Config{NetworkDevice: "virtio"}, 1500},
		{Config{NetworkDevice: "gvnic"}, 9000},
		{Config{NetworkDevice: "gvnic-vfio"}, 9000},
		{Config{NetworkDevice: "ena"}, 9000},
		{Config{NetworkDevice: "gvnic", NetworkMTU: 1460}, 1460},
		{Config{NetworkDevice: "virtio", NetworkMTU: 4000}, 4000},
	} {
		if got := guestNetworkMTU(tc.cfg); got != tc.want {
			t.Errorf("%+v: got %d, want %d", tc.cfg, got, tc.want)
		}
	}
}

// Automatic Azure ARM64 EFI preparation copies the guest root partition. It
// must stage that copy under the run directory instead of the host /tmp.
func TestAzureARM64EFIPreparationUsesRunDirectory(t *testing.T) {
	dir := t.TempDir()
	tools := filepath.Join(dir, "bin")
	if err := os.Mkdir(tools, 0700); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(dir, "dd.log")
	scripts := map[string]string{
		"sfdisk": `#!/bin/sh
printf '{"partitiontable":{"label":"gpt","sectorsize":512,"partitions":[{"node":"%s1","start":2048,"size":2048,"type":"C12A7328-F81F-11D2-BA4B-00A0C93EC93B","uuid":"AAAAAAAA-0000-0000-0000-000000000001"},{"node":"%s2","start":4096,"size":4096,"type":"0FC63DAF-8483-4772-8E79-3D69D8477DE4","uuid":"11111111-2222-3333-4444-555555555555"}]}}' "$2" "$2"
`,
		"dd": "#!/bin/sh\nfor arg; do case \"$arg\" in of=*) echo \"${arg#of=}\" >> \"" + log + "\";; esac; done\nexit 1\n",
	}
	for _, name := range []string{"debugfs", "sgdisk", "mcopy", "mmd"} {
		scripts[name] = "#!/bin/sh\nexit 1\n"
	}
	for name, content := range scripts {
		if err := os.WriteFile(filepath.Join(tools, name), []byte(content), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", tools)
	runDir := filepath.Join(dir, "run")
	if err := os.Mkdir(runDir, 0700); err != nil {
		t.Fatal(err)
	}
	raw := filepath.Join(runDir, "root.raw")
	f, err := os.Create(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(8 << 20); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := prepareAzureARM64EFI(context.Background(), runDir, raw, filepath.Join(runDir, "azure-efi.raw"), "", "", "", 0); err == nil {
		t.Fatal("failing dd did not fail preparation")
	}
	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	target := strings.TrimSpace(string(data))
	if filepath.Dir(filepath.Dir(target)) != runDir || filepath.Base(target) != "root.raw" {
		t.Fatalf("root partition staged at %s, not under %s", target, runDir)
	}
	entries, err := os.ReadDir(runDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("work directory was not removed: %v", entries)
	}
}
