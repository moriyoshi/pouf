// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"pouf/internal/overlay"
	"pouf/internal/qemu"
)

// lockedBuffer lets the test read stderr while the daemon goroutine writes.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func newLockedBuffer() *lockedBuffer { return &lockedBuffer{} }

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func useNetworkBase(t *testing.T) string {
	t.Helper()
	base := filepath.Join(t.TempDir(), "n")
	old := networkBase
	networkBase = func() (string, string) { return base, "" }
	t.Cleanup(func() { networkBase = old })
	return base
}

func TestNetworkCommandUpLsDown(t *testing.T) {
	base := useNetworkBase(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := newLockedBuffer()
	done := make(chan error, 1)
	go func() {
		done <- networkCommand(ctx, []string{"up", "--name", "lab", "--provider", "ec2"}, new(bytes.Buffer), stderr)
	}()
	sock := filepath.Join(base, "lab", overlay.ControlSocketName)
	deadline := time.Now().Add(15 * time.Second)
	for !strings.Contains(stderr.String(), sock) {
		select {
		case err := <-done:
			t.Fatalf("up returned early: %v %s", err, stderr.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("daemon did not report its socket: %q", stderr.String())
		}
		time.Sleep(5 * time.Millisecond)
	}

	var out bytes.Buffer
	if err := networkCommand(ctx, []string{"ls"}, &out, new(bytes.Buffer)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "lab") || !strings.Contains(out.String(), "ec2") {
		t.Fatalf("ls output: %q", out.String())
	}

	// A second daemon with the same name is refused.
	err := networkCommand(ctx, []string{"up", "--name", "lab", "--provider", "ec2"}, new(bytes.Buffer), new(bytes.Buffer))
	if err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("second up: %v", err)
	}

	// overlayAttacher reaches it; a missing overlay is an error.
	att, closeAttacher, err := overlayAttacher(ctx, "lab")
	if err != nil {
		t.Fatal(err)
	}
	closeAttacher()
	var _ qemu.NetworkAttacher = att
	if _, _, err := overlayAttacher(ctx, "absent"); err == nil {
		t.Fatal("attached to a missing overlay")
	}

	if err := networkCommand(ctx, []string{"down", "lab"}, &out, new(bytes.Buffer)); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("up did not return after down")
	}
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Fatalf("socket left behind: %v", err)
	}
	out.Reset()
	if err := networkCommand(ctx, []string{"ls"}, &out, new(bytes.Buffer)); err != nil || strings.Contains(out.String(), "lab") {
		t.Fatalf("ls after down: %q %v", out.String(), err)
	}
	if err := networkCommand(ctx, []string{"down", "lab"}, &out, new(bytes.Buffer)); err == nil {
		t.Fatal("down of a stopped overlay succeeded")
	}
}

func TestNetworkCommandStopsOnContextCancel(t *testing.T) {
	base := useNetworkBase(t)
	ctx, cancel := context.WithCancel(context.Background())
	stderr := newLockedBuffer()
	done := make(chan error, 1)
	go func() {
		done <- networkCommand(ctx, []string{"up", "--name", "x", "--provider", "none"}, new(bytes.Buffer), stderr)
	}()
	sock := filepath.Join(base, "x", overlay.ControlSocketName)
	deadline := time.Now().Add(15 * time.Second)
	for !strings.Contains(stderr.String(), sock) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("up ignored cancellation")
	}
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Fatalf("socket left behind: %v", err)
	}
}

func TestNetworkCommandArguments(t *testing.T) {
	useNetworkBase(t)
	for _, args := range [][]string{
		nil,
		{"bogus"},
		{"up", "--provider", "ec2"},
		{"up", "--name", "Bad_Name", "--provider", "ec2"},
		{"up", "--name", "ok", "--provider", "nosuch"},
		{"up", "--name", "ok", "--provider", "ec2", "--subnet", "not-a-cidr"},
		{"up", "--name", "ok", "--provider", "ec2", "--subnet", "10.0.0.0/8"},
		{"up", "--name", "ok", "--provider", "ec2", "--subnet", "169.254.0.0/16"},
		{"down"},
		{"down", "A/B"},
	} {
		if err := networkCommand(context.Background(), args, new(bytes.Buffer), new(bytes.Buffer)); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}

func TestNetworkCommandUpWithSubnet(t *testing.T) {
	base := useNetworkBase(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := newLockedBuffer()
	done := make(chan error, 1)
	go func() {
		done <- networkCommand(ctx, []string{"up", "--name", "vpc", "--provider", "gce", "--subnet", "172.31.16.0/20"}, new(bytes.Buffer), stderr)
	}()
	sock := filepath.Join(base, "vpc", overlay.ControlSocketName)
	deadline := time.Now().Add(15 * time.Second)
	for !strings.Contains(stderr.String(), sock) {
		select {
		case err := <-done:
			t.Fatalf("up returned early: %v %s", err, stderr.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("daemon did not report its socket: %q", stderr.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !strings.Contains(stderr.String(), "subnet 172.31.16.0/20 gateway 172.31.16.1") {
		t.Fatalf("startup line lacks the subnet: %q", stderr.String())
	}
	st, err := overlay.Ping(ctx, sock)
	if err != nil {
		t.Fatal(err)
	}
	if st.Fabric.Subnet != "172.31.16.0/20" || st.Fabric.Gateway != "172.31.16.1" || st.Fabric.LeasePrefix != 32 {
		t.Fatalf("status fabric %+v", st.Fabric)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
