// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"os/exec"
	"testing"
	"time"
)

func TestProcessFenceAbandonedStart(t *testing.T) {
	f := newProcessFence()
	done := make(chan struct{})
	go func() { f.stop(); close(done) }()
	f.abandon()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("stop did not unblock after abandoned start")
	}
	f.abandon()
}

func TestProcessFenceStopsAndWaitsForProcess(t *testing.T) {
	cmd := exec.Command("sleep", "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	f := newProcessFence()
	stopped := make(chan struct{})
	go func() { f.stop(); close(stopped) }()
	f.bind(cmd.Process)
	waited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(waited) }()
	select {
	case <-waited:
	case <-time.After(3 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("process was not killed")
	}
	select {
	case <-stopped:
		t.Fatal("stop returned before process exit was reported")
	default:
	}
	f.markExited()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("stop did not observe process exit")
	}
	f.markExited()
}
