// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && cgo

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestCArchiveABI(t *testing.T) {
	cc, err := exec.LookPath("gcc")
	if err != nil {
		t.Skip("gcc not installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	dir := filepath.Join(t.TempDir(), "archive with spaces")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(dir, "libpouf_vmbus.a")
	buildArgs := []string{"build", "-buildmode=c-archive", "-o", archive}
	// Embedded Go race startup is not usable on this ARM64 host; native
	// amd64 is the QEMU/KVM integration target. The outer Go suite still
	// runs with -race on ARM64.
	if runtime.GOARCH == "amd64" {
		buildArgs = append(buildArgs, "-race")
	}
	buildArgs = append(buildArgs, ".")
	cmd := exec.CommandContext(ctx, "go", buildArgs...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build archive: %v: %s", err, out)
	}
	header, err := os.ReadFile("pouf_vmbus.h")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pouf_vmbus.h"), header, 0600); err != nil {
		t.Fatal(err)
	}
	program := filepath.Join(dir, "abi-test")
	cmd = exec.CommandContext(ctx, cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-I"+dir, "testdata/abi_harness.c", "testdata/stor_harness.c", "testdata/partition_harness.c", archive, "-pthread", "-ldl", "-lm", "-o", program)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("link C harness: %v: %s", err, out)
	}
	if out, err := exec.CommandContext(ctx, program).CombinedOutput(); err != nil {
		t.Fatalf("run C harness: %v: %s", err, out)
	} else {
		t.Log(string(out))
	}
}
