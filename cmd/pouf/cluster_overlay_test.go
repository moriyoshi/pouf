// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"pouf/internal/overlay"
	"pouf/internal/qemu"
)

// startClusterUp runs `pouf cluster up ARGS...` until it announces the
// cluster and returns its result channel.
func startClusterUp(t *testing.T, ctx context.Context, args ...string) (<-chan error, *lockedBuffer) {
	t.Helper()
	out, stderr := newLockedBuffer(), newLockedBuffer()
	done := make(chan error, 1)
	go func() { done <- run(ctx, append([]string{"cluster", "up"}, args...), out, stderr) }()
	deadline := time.Now().Add(15 * time.Second)
	for !strings.Contains(out.String(), "is up; stop it") {
		select {
		case err := <-done:
			t.Fatalf("up returned early: %v\n%s\n%s", err, out, stderr)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("cluster did not come up:\n%s\n%s", out, stderr)
		}
		time.Sleep(5 * time.Millisecond)
	}
	return done, stderr
}

// joinOverlay reserves a lease on overlay NAME as `pouf run --network
// overlay:NAME --instance-name INSTANCE` does.
func joinOverlay(t *testing.T, ctx context.Context, name, instance string) (qemu.NetworkLease, error) {
	t.Helper()
	att, closeAtt, err := overlayAttacher(ctx, name)
	if err != nil {
		return nil, err
	}
	defer closeAtt()
	l, err := att.Reserve(ctx, qemu.NetworkReservation{
		Overlay: name, InstanceName: instance, Provider: "ec2",
		SocketPath: filepath.Join(t.TempDir(), "network.sock"),
	})
	if err == nil {
		t.Cleanup(l.Release)
	}
	return l, err
}

// While `pouf cluster up` runs, its overlay is listed and joinable like a
// `pouf network up` daemon's, keeps the spec's names, and refuses network
// down; stopping the cluster detaches the joined run as a daemon would.
func TestClusterUpOverlayIsJoinable(t *testing.T) {
	base := useNetworkBase(t)
	dir, path := writeV1(t, upSpec)
	useFakeVMs(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done, stderr := startClusterUp(t, ctx, path)
	sock := filepath.Join(base, "uplab", overlay.ControlSocketName)
	if fi, err := os.Stat(sock); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("overlay socket %v %v", fi, err)
	}

	// The extra run takes the next lease after the spec's reservations.
	extra, err := joinOverlay(t, ctx, "uplab", "extra")
	if err != nil {
		t.Fatal(err)
	}
	if extra.IP() != "10.0.2.17" {
		t.Fatalf("extra got %s, want 10.0.2.17", extra.IP())
	}
	for _, tc := range []struct{ name, want string }{
		{"a", `instance name "a" is reserved by cluster "uplab"`},
		{"b", `instance name "b" is reserved by cluster "uplab"`},
		{"extra", "already in use"},
	} {
		if _, err := joinOverlay(t, ctx, "uplab", tc.name); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("join as %s: %v, want %q", tc.name, err, tc.want)
		}
	}

	ls, err := runPouf(t, "network", "ls")
	if err != nil {
		t.Fatal(err)
	}
	var row []string
	for _, line := range strings.Split(ls, "\n") {
		if f := strings.Fields(line); len(f) > 0 && f[0] == "uplab" {
			row = f
		}
	}
	if len(row) == 5 {
		names := strings.Split(row[3], ",")
		slices.Sort(names)
		row[3] = strings.Join(names, ",")
	}
	if len(row) != 5 || row[1] != "ec2" || row[2] != "denied" || row[3] != "a,b,extra" || row[4] != "cluster" {
		t.Fatalf("network ls:\n%s", ls)
	}

	if _, err := runPouf(t, "network", "down", "uplab"); err == nil || !strings.Contains(err.Error(), "pouf cluster down uplab") {
		t.Fatalf("network down: %v", err)
	}
	if _, err := runPouf(t, "network", "up", "--name", "uplab", "--provider", "ec2"); err == nil || !strings.Contains(err.Error(), `belongs to the running cluster "uplab"`) {
		t.Fatalf("network up: %v", err)
	}

	if _, err := runPouf(t, "cluster", "down", "uplab"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("up: %v\n%s", err, stderr)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("up did not return after down")
	}
	// Errors is on the started network; the lease delivers it already.
	errs := extra.(interface{ Errors() <-chan error }).Errors()
	select {
	case err := <-errs:
		if err == nil || !strings.Contains(err.Error(), "overlay daemon closed the session") {
			t.Fatalf("extra's error: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the joined run saw no error after the cluster stopped")
	}
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Fatalf("overlay socket left behind: %v", err)
	}
	if ls, err := runPouf(t, "network", "ls"); err != nil || strings.Contains(ls, "uplab") {
		t.Fatalf("network ls after down: %v %q", err, ls)
	}
	// overlay.json records the joined run's attachment as fabric evidence.
	var rep overlayReport
	data, _ := os.ReadFile(filepath.Join(dir, "out", "overlay.json"))
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range rep.Fabric.Attachments {
		found = found || a.Name == "extra"
	}
	if !found || len(rep.Instances) != 2 {
		t.Fatalf("overlay.json: %+v", rep)
	}
}

// A cluster and a `pouf network up` daemon never share an overlay name.
func TestClusterUpRefusesLiveNetworkOverlay(t *testing.T) {
	useNetworkBase(t)
	_, path := writeV1(t, upSpec)
	f := useFakeVMs(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := newLockedBuffer()
	netDone := make(chan error, 1)
	go func() {
		netDone <- networkCommand(ctx, []string{"up", "--name", "uplab", "--provider", "ec2"}, new(bytes.Buffer), stderr)
	}()
	deadline := time.Now().Add(15 * time.Second)
	for !strings.Contains(stderr.String(), "listening on") {
		if time.Now().After(deadline) {
			t.Fatalf("daemon did not start: %s", stderr)
		}
		time.Sleep(5 * time.Millisecond)
	}
	other := filepath.Join(t.TempDir(), "other")
	// Bounded, so that an up that wrongly starts ends instead of hanging.
	upCtx, upCancel := context.WithTimeout(ctx, 10*time.Second)
	defer upCancel()
	if err := run(upCtx, []string{"cluster", "up", "--report-dir", other, path}, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "pouf network down uplab") {
		t.Fatalf("cluster up over a network overlay: %v", err)
	}
	if f.runs != 0 {
		t.Fatal("instances booted")
	}
	if _, err := os.Stat(other); !os.IsNotExist(err) {
		t.Fatalf("refused up left %s: %v", other, err)
	}
	if ls, err := runPouf(t, "cluster", "ls"); err != nil || strings.Contains(ls, "uplab") {
		t.Fatalf("cluster ls: %v %q", err, ls)
	}
	// The daemon is untouched.
	if _, err := runPouf(t, "network", "down", "uplab"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-netDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("network up did not stop")
	}
}
