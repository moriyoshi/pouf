// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && cgo

package main

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

func TestQEMUBuildTools(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, "../../contrib/qemu/build_test.py")
	cmd.Env = append(cmd.Environ(), "PYTHONDONTWRITEBYTECODE=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("QEMU build tool tests: %v: %s", err, out)
	} else {
		t.Log(string(out))
	}
}
