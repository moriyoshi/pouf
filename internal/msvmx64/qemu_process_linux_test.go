// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package msvmx64

import (
	"bufio"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// QEMU must not share pouf's process group, so a terminal interrupt does not
// stop it before the runner observes the cancellation.
func TestRunQEMUUsesPrivateProcessGroup(t *testing.T) {
	var out strings.Builder
	cmd := exec.Command("sh", "-c", `read -r pid comm state ppid pgrp rest < /proc/$$/stat; echo "$pid $pgrp"`)
	cmd.Stdout = &out
	if err := runQEMU(cmd); err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(out.String())
	if len(fields) != 2 || fields[0] != fields[1] || fields[1] == strconv.Itoa(syscall.Getpgrp()) {
		t.Fatalf("child pid/pgrp %q, runner pgrp %d", out.String(), syscall.Getpgrp())
	}
	if cmd.SysProcAttr == nil || !cmd.SysProcAttr.Setpgid || cmd.SysProcAttr.Pdeathsig != syscall.SIGKILL {
		t.Fatalf("process attributes: %+v", cmd.SysProcAttr)
	}
}

// Cancelling the run context still stops QEMU promptly, and the context error
// remains observable for the inconclusive classification.
func TestRunQEMUStopsOnContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, "sleep", "60")
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	err := runQEMU(cmd)
	if err == nil || ctx.Err() == nil || time.Since(start) > 10*time.Second {
		t.Fatalf("cancelled QEMU stand-in: err=%v ctx=%v after %v", err, ctx.Err(), time.Since(start))
	}
	if !expectedQEMUExit(err, true) {
		t.Fatalf("runner-initiated stop not recognized: %v", err)
	}
}

const qemuOrphanHelperEnv = "POUF_MSVMX64_QEMU_ORPHAN_HELPER"

// A runner killed without cleanup must not leave QEMU running with its
// private disks and sockets.
func TestRunQEMUChildDiesWithRunner(t *testing.T) {
	if os.Getenv(qemuOrphanHelperEnv) == "1" {
		// Helper process: run a QEMU stand-in that reports its pid and waits.
		cmd := exec.Command("sh", "-c", "echo $$; exec sleep 60")
		cmd.Stdout = os.Stdout
		_ = runQEMU(cmd)
		os.Exit(0)
	}
	helper := exec.Command(os.Args[0], "-test.run=^TestRunQEMUChildDiesWithRunner$", "-test.count=1")
	helper.Env = append(os.Environ(), qemuOrphanHelperEnv+"=1")
	stdout, err := helper.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		_ = helper.Process.Kill()
		_ = helper.Wait()
		t.Fatalf("helper output: %q: %v", line, err)
	}
	child, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil || child <= 1 {
		_ = helper.Process.Kill()
		_ = helper.Wait()
		t.Fatalf("helper child pid %q: %v", line, err)
	}
	t.Cleanup(func() { _ = syscall.Kill(child, syscall.SIGKILL) })
	if err := helper.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	_ = helper.Wait()
	deadline := time.Now().Add(10 * time.Second)
	for {
		alive, state := processAlive(child)
		if !alive {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("QEMU stand-in %d survived its runner (state %s)", child, state)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// processAlive treats a zombie as stopped: the child has exited and only its
// new parent has not reaped it yet.
func processAlive(pid int) (bool, string) {
	if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
		return false, "gone"
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false, "gone"
	}
	fields := strings.Fields(string(data[strings.LastIndexByte(string(data), ')')+1:]))
	if len(fields) > 0 && fields[0] == "Z" {
		return false, "zombie"
	}
	return true, strings.Join(fields[:min(1, len(fields))], "")
}

// On Linux the private plugin copy is a sealed memory file, not a file under
// TMPDIR, so a noexec TMPDIR cannot stop QEMU from loading it and no process
// can change it after it is digested.
func TestPreparePluginUsesSealedMemoryFile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "missing"))
	source, want := fakePlugin(t), fmt.Sprintf("%x", sha256.Sum256([]byte("plugin")))
	dir := t.TempDir()
	copied, err := preparePlugin(ctx, source, dir, want)
	if err != nil {
		t.Fatal(err)
	}
	defer copied.Close()
	if copied.location != pluginCopySealedMemory || copied.path != "/proc/self/fd/4" || copied.digest != want || copied.file == nil {
		t.Fatalf("sealed copy: %+v", copied)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("sealed copy also wrote the run directory: %v %v", entries, err)
	}
	if strings.HasPrefix(copied.path, os.TempDir()) {
		t.Fatalf("plugin copy is under TMPDIR: %s", copied.path)
	}
	// Replacing the source does not change the copy.
	if err := os.WriteFile(source, []byte("replaced"), 0600); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(inheritedFDPath(int(copied.file.Fd()))); err != nil || string(data) != "plugin" {
		t.Fatalf("sealed copy content: %q %v", data, err)
	}
	if _, err := copied.file.WriteAt([]byte("x"), 0); err == nil {
		t.Fatal("sealed copy accepted a write")
	}
	if err := copied.file.Truncate(0); err == nil {
		t.Fatal("sealed copy accepted truncation")
	}
	if _, err := preparePlugin(ctx, source, dir, want); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("replaced plugin accepted: %v", err)
	}
}

// QEMU is started from the descriptor that was digested and inherits the
// sealed plugin copy at the descriptor named on its command line. A path
// replaced after the digest does not change what runs.
func TestQEMUCommandUsesDigestedFiles(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	qemu := filepath.Join(dir, "qemu-system-x86_64")
	script := "#!/bin/sh\necho original \"$1\"\ncat " + inheritedFDPath(pluginCopyFD) + "\n"
	if err := os.WriteFile(qemu, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	exe, err := openQEMU(ctx, qemu, fmt.Sprintf("%x", sha256.Sum256([]byte(script))))
	if err != nil {
		t.Fatal(err)
	}
	defer exe.Close()
	if !exe.viaFD || exe.executedFrom() != "digested-descriptor" {
		t.Fatalf("QEMU would be started by path: %+v", exe)
	}
	plugin, err := preparePlugin(ctx, fakePlugin(t), t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer plugin.Close()
	replacement := qemu + ".new"
	if err := os.WriteFile(replacement, []byte("#!/bin/sh\necho replaced\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, qemu); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, qemu, "argument")
	attachQEMUFiles(cmd, exe, plugin)
	if cmd.Path != "/proc/self/fd/3" || cmd.Args[0] != qemu || len(cmd.ExtraFiles) != 2 {
		t.Fatalf("command: path %q args %q files %d", cmd.Path, cmd.Args, len(cmd.ExtraFiles))
	}
	output, err := cmd.CombinedOutput()
	if err != nil || string(output) != "original argument\nplugin" {
		t.Fatalf("QEMU output %q: %v", output, err)
	}
	if err := exe.verify(ctx); err != nil {
		t.Fatalf("digested executable rejected: %v", err)
	}
}

// The fallback check reads the mount's noexec flag. /proc is normally
// mounted noexec; a missing directory is not reported as noexec.
func TestDirNoexec(t *testing.T) {
	if dirNoexec(filepath.Join(t.TempDir(), "missing")) {
		t.Fatal("missing directory reported as noexec")
	}
	if !dirNoexec("/proc") {
		t.Skip("/proc is not mounted noexec on this host")
	}
}
