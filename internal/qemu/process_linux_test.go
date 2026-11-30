// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package qemu

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// processState returns the state and process group fields of /proc/PID/stat,
// or ok=false once the process no longer exists.
func processState(t *testing.T, pid int) (state string, pgrp int, ok bool) {
	t.Helper()
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if errors.Is(err, os.ErrNotExist) {
		return "", 0, false
	}
	if err != nil {
		t.Fatal(err)
	}
	// The command name is parenthesized and may contain spaces.
	fields := strings.Fields(string(data[strings.LastIndexByte(string(data), ')')+1:]))
	pgrp, err = strconv.Atoi(fields[2])
	if err != nil {
		t.Fatal(err)
	}
	return fields[0], pgrp, true
}

func startSleeper(t *testing.T) (*exec.Cmd, <-chan error) {
	t.Helper()
	cmd := exec.Command("sleep", "30")
	exited := make(chan error, 1)
	if err := startQEMU(cmd, func(err error) { exited <- err }); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-exited
	})
	return cmd, exited
}

// QEMU runs in its own process group, so a terminal interrupt reaches only
// pouf, which then stops QEMU through QMP and process cleanup.
func TestQEMUStartsInOwnProcessGroup(t *testing.T) {
	cmd, _ := startSleeper(t)
	_, pgrp, ok := processState(t, cmd.Process.Pid)
	if !ok {
		t.Fatal("started process is missing")
	}
	if pgrp != cmd.Process.Pid || pgrp == syscall.Getpgrp() {
		t.Fatalf("QEMU process group %d; pid %d, pouf group %d", pgrp, cmd.Process.Pid, syscall.Getpgrp())
	}
}

// Linux sends the parent-death signal when the forking thread exits. Other
// goroutines that lock and abandon OS threads must not kill QEMU.
func TestQEMUSurvivesUnrelatedThreadExit(t *testing.T) {
	cmd, exited := startSleeper(t)
	done := make(chan struct{})
	for i := 0; i < 64; i++ {
		go func() {
			runtime.LockOSThread()
			done <- struct{}{}
			// Returning while locked terminates this OS thread.
		}()
	}
	for i := 0; i < 64; i++ {
		<-done
	}
	select {
	case err := <-exited:
		t.Fatalf("QEMU stand-in exited after unrelated thread exits: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	if state, _, ok := processState(t, cmd.Process.Pid); !ok || state == "Z" {
		t.Fatal("QEMU stand-in did not survive unrelated thread exits")
	}
}

// When pouf dies without cleanup (panic, SIGKILL), the kernel kills QEMU so
// it does not keep the disposable disks and control sockets alive.
func TestQEMUKilledWhenParentDies(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	helper := exec.Command(os.Args[0], "-test.run=^TestQEMUParentDeathHelper$")
	helper.Env = append(os.Environ(), "POUF_QEMU_PARENT_DEATH_HELPER="+pidFile)
	if out, err := helper.CombinedOutput(); err != nil {
		t.Fatalf("helper: %v: %s", err, out)
	}
	data, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		state, _, ok := processState(t, pid)
		if !ok || state == "Z" {
			return
		}
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatalf("QEMU stand-in %d survived its parent", pid)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestQEMUParentDeathHelper is the child half of TestQEMUKilledWhenParentDies.
func TestQEMUParentDeathHelper(t *testing.T) {
	pidFile := os.Getenv("POUF_QEMU_PARENT_DEATH_HELPER")
	if pidFile == "" {
		return
	}
	cmd := exec.Command("sleep", "30")
	if err := startQEMU(cmd, func(error) {}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pidFile, []byte(strconv.Itoa(cmd.Process.Pid)), 0600); err != nil {
		t.Fatal(err)
	}
	// Exit without stopping the child, as a killed or panicking pouf would.
	os.Exit(0)
}
