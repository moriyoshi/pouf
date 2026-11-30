// SPDX-License-Identifier: MIT OR Apache-2.0

package gce

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"pouf/internal/verify"
)

func privateDirectory(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "pouf-control-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func TestControlAtomicPatchesPrivacyAndShutdown(t *testing.T) {
	dir := privateDirectory(t)
	service, _ := New(Config{}, nil)
	var audit bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	control, err := NewControl(ctx, filepath.Join(dir, "control.sock"), service, &audit)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	info, err := os.Stat(control.Path())
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("control socket permissions")
	}
	if status, err := ControlStatus(ctx, control.Path()); err != nil || status.Updates != 0 {
		t.Fatalf("status: %+v %v", status, err)
	}
	secret := "PRIVATE-ATTRIBUTE-VALUE"
	result, err := SendUpdate(ctx, control.Path(), Update{InstanceAttributes: map[string]*string{"private-name": &secret}})
	if err != nil || !result.Changed || result.Updates != 1 {
		t.Fatalf("update: %+v %v", result, err)
	}
	leaf := request(service, "GET", "/computeMetadata/v1/instance/attributes/private-name", nil)
	if leaf.Body.String() != secret {
		t.Fatal("control update did not reach metadata")
	}
	var workers sync.WaitGroup
	for i := range 12 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			if _, err := SendUpdate(ctx, control.Path(), Update{ProjectAttributes: map[string]*string{fmt.Sprintf("key-%d", i): str("value")}}); err != nil {
				t.Error(err)
			}
		}()
	}
	workers.Wait()
	if status := service.Status(); status.Updates != 13 {
		t.Fatalf("lost concurrent update: %+v", status)
	}
	// Guest HTTP is read-only even when a host control socket exists.
	if res := request(service, "POST", "/update", nil); res.Code != http.StatusMethodNotAllowed {
		t.Fatal("guest reached control API")
	}
	cancel()
	if err := control.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(control.Path()); !os.IsNotExist(err) {
		t.Fatal("control socket leaked")
	}
	if _, err := ControlStatus(context.Background(), control.Path()); err == nil {
		t.Fatal("control remained reachable")
	}
	if strings.Contains(audit.String(), secret) || strings.Contains(audit.String(), "private-name") || len(strings.Split(strings.TrimSpace(audit.String()), "\n")) != 13 {
		t.Fatalf("audit leaked values or lost events: %s", audit.String())
	}
}

func TestControlRejectsUnprotectedPathsAndMalformedRequests(t *testing.T) {
	dir := privateDirectory(t)
	service, _ := New(Config{}, nil)
	path := filepath.Join(dir, "control.sock")
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := NewControl(context.Background(), path, service, nil); err == nil {
		t.Fatal("public parent accepted")
	}
	os.Chmod(dir, 0700)
	os.WriteFile(path, []byte("keep"), 0600)
	if _, err := NewControl(context.Background(), path, service, nil); err == nil {
		t.Fatal("existing file overwritten")
	}
	if content, _ := os.ReadFile(path); string(content) != "keep" {
		t.Fatal("existing file changed")
	}
	os.Remove(path)
	control, err := NewControl(context.Background(), path, service, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	var result UpdateResult
	for _, body := range []string{`{"instance_id":"2"}`, `{"instance_attributes":{"bad/key":"secret"}}`, `{} {}`, strings.Repeat(" ", MaxUpdateBytes+1)} {
		if err := controlRequest(context.Background(), path, "POST", "/update", []byte(body), &result); err == nil {
			t.Fatal("malformed or oversized control request accepted")
		}
	}
	if service.Status().Updates != 0 {
		t.Fatal("rejected request changed metadata")
	}
}

func TestInitialMetadataPreservesManagedInputs(t *testing.T) {
	_, key, _ := verify.Key()
	for _, cfg := range []Config{
		{SSHUser: "debian", PublicKeys: []string{key}, Initial: Update{InstanceAttributes: map[string]*string{"ssh-keys": nil}}},
		{UserData: []byte("data"), Initial: Update{InstanceAttributes: map[string]*string{"user-data": str("other")}}},
		{UserData: []byte("data"), Initial: Update{InstanceAttributes: map[string]*string{"user-data-encoding": str("base64")}}},
	} {
		if _, err := New(cfg, nil); err == nil {
			t.Fatal("initial metadata silently overrode managed input")
		}
	}
	tags := []string{"initial"}
	service, err := New(Config{Initial: Update{InstanceAttributes: map[string]*string{"startup-script": str("#!/bin/sh\necho ready")}, Tags: &tags}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tags[0] = "modified"
	if status := service.Status(); status.Updates != 0 {
		t.Fatal("initial configuration counted as runtime update")
	}
	if res := request(service, "GET", "/computeMetadata/v1/instance/tags", nil); res.Body.String() != `["initial"]` {
		t.Fatal("initial tags alias caller memory")
	}
}

func TestControlCancellationWithIncompleteRequest(t *testing.T) {
	dir := privateDirectory(t)
	service, _ := New(Config{}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	control, err := NewControl(ctx, filepath.Join(dir, "control.sock"), service, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Establish a regular request, then leave a separate request header incomplete.
	if _, err := ControlStatus(ctx, control.Path()); err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("unix", control.Path())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprint(conn, "GET /status HTTP/1.1\r\nHost: pouf\r\n")
	cancel()
	done := make(chan struct{})
	go func() { control.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("control shutdown blocked")
	}
}
