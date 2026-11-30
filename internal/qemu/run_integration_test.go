// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"pouf/internal/image"
	"pouf/internal/report"
)

func TestRunTimeoutIntegration(t *testing.T) {
	if os.Getenv("POUF_INTEGRATION") != "1" {
		t.Skip("set POUF_INTEGRATION=1 to run real QEMU")
	}
	cfg := Config{Arch: runtime.GOARCH, Accel: "tcg", MemoryMiB: 256, CPUs: 1}
	if cfg.Arch == "arm64" {
		cfg.Boot = "uefi"
		cfg.FirmwareCode = "/usr/share/AAVMF/AAVMF_CODE.fd"
		cfg.FirmwareVars = "/usr/share/AAVMF/AAVMF_VARS.fd"
		for _, path := range []string{cfg.FirmwareCode, cfg.FirmwareVars} {
			if _, err := os.Stat(path); err != nil {
				t.Skip("ARM64 integration test requires AAVMF firmware")
			}
		}
	} else if cfg.Arch == "amd64" {
		cfg.Boot = "bios"
	} else {
		t.Skip("unsupported integration host ISA")
	}
	if _, err := exec.LookPath(cfg.Binary()); err != nil {
		t.Skip("system QEMU not installed")
	}
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img not installed")
	}
	base := filepath.Join(t.TempDir(), "blank.raw")
	f, err := os.Create(base)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(8 * 1024 * 1024); err != nil {
		t.Fatal(err)
	}
	f.Close()
	info, err := image.Inspect(context.Background(), base)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	r, err := Run(ctx, RunOptions{Image: info, Config: cfg, OutputRoot: filepath.Join(t.TempDir(), strings.Repeat("artifacts", 20)), ExpectSerial: regexp.MustCompile("POUF_GUEST_READY")})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline, got %v", err)
	}
	if r == nil || r.Status != report.Inconclusive {
		t.Fatalf("report: %+v", r)
	}
	checks := map[string]report.Status{}
	for _, check := range r.Checks {
		checks[check.Name] = check.Status
	}
	if checks["qemu-start"] != report.Passed || checks["source-unchanged"] != report.Passed {
		t.Fatalf("startup or source preservation failed: %+v", checks)
	}
	data, err := os.ReadFile(filepath.Join(r.Directory, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var saved report.Report
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Status != r.Status {
		t.Fatal("saved status mismatch")
	}
}

func TestMissingQEMUProducesFailedReport(t *testing.T) {
	base := filepath.Join(t.TempDir(), "disk.raw")
	if err := os.WriteFile(base, make([]byte, 512), 0600); err != nil {
		t.Fatal(err)
	}
	digest, err := image.Digest(context.Background(), base)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir())
	r, err := Run(context.Background(), RunOptions{
		Image:      image.Info{Path: base, Format: "raw", VirtualSize: 512, SHA256: digest},
		Config:     Config{Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1},
		OutputRoot: t.TempDir(),
	})
	if err == nil || r == nil || r.Status != report.Failed {
		t.Fatalf("expected failed report: %+v %v", r, err)
	}
	if _, err := os.Stat(filepath.Join(r.Directory, "report.json")); err != nil {
		t.Fatal(err)
	}
}

// A monitor disconnect can precede process reaping by a small interval. Keep
// both pieces of evidence so a crash is not reported only as a socket error.
func TestQMPDisconnectPreservesProcessExit(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is required for fake QEMU")
	}
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img is required for the disposable overlay")
	}
	dir := t.TempDir()
	base := filepath.Join(dir, "disk.raw")
	if err := os.WriteFile(base, make([]byte, 4096), 0600); err != nil {
		t.Fatal(err)
	}
	info, err := image.Inspect(context.Background(), base)
	if err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(dir, "fake-qemu")
	script := `#!/usr/bin/env python3
import json, os, socket, sys, time
if '--version' in sys.argv:
    print('QEMU emulator version 11.1.3')
    sys.exit(0)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind('qmp.sock')
s.listen(1)
c, _ = s.accept()
f = c.makefile('rwb', buffering=0)
f.write(b'{"QMP":{"version":{}}}\n')
count = 0
for line in f:
    request = json.loads(line)
    if request['execute'] == 'query-status':
        count += 1
        if count == 2:
            f.close()
            c.close()
            if os.environ.get('POUF_FAKE_QMP_STAY') == '1':
                time.sleep(10)
            time.sleep(0.05)
            print('synthetic QEMU failure', file=sys.stderr, flush=True)
            sys.exit(73)
    f.write((json.dumps({'return': {'status': 'running'}, 'id': request['id']}) + '\n').encode())
`
	if err := os.WriteFile(binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r, err := Run(ctx, RunOptions{Image: info, Config: Config{Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1, Network: "none", QEMUBinary: binary}, OutputRoot: dir, ExpectSerial: regexp.MustCompile("NEVER")})
	if err == nil || !strings.Contains(err.Error(), "QMP status") || !strings.Contains(err.Error(), "exit status 73") {
		t.Fatalf("monitor disconnect lost the process exit: report=%+v error=%v", r, err)
	}
	if r == nil || r.Status != report.Failed {
		t.Fatalf("abnormal QEMU exit was not failed: %+v", r)
	}
	log, readErr := os.ReadFile(filepath.Join(r.Directory, "qemu.log"))
	if readErr != nil || !strings.Contains(string(log), "synthetic QEMU failure") {
		t.Fatalf("missing process diagnostic: %v %s", readErr, log)
	}

	// A monitor can also disappear while the VM stays alive. The runner
	// must report the monitor failure and terminate the process promptly.
	t.Setenv("POUF_FAKE_QMP_STAY", "1")
	ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel2()
	start := time.Now()
	r, err = Run(ctx2, RunOptions{Image: info, Config: Config{Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1, Network: "none", QEMUBinary: binary}, OutputRoot: dir, ExpectSerial: regexp.MustCompile("NEVER")})
	if err == nil || !strings.Contains(err.Error(), "QMP status") || strings.Contains(err.Error(), "exit status 73") || r == nil || r.Status != report.Failed {
		t.Fatalf("live process monitor failure was misreported: report=%+v error=%v", r, err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("runner did not promptly terminate QEMU after monitor failure")
	}
}
