//go:build linux

package msvmx64

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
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
