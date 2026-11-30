// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pouf/internal/provider/gce"
)

type fixtureOutput struct{ lines chan string }

func (w fixtureOutput) Write(p []byte) (int, error) { w.lines <- string(p); return len(p), nil }

func TestGCEFixtureCLIUpdatesAndCancelsLongPolls(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	dir := t.TempDir()
	initial := filepath.Join(dir, "initial.json")
	update := filepath.Join(dir, "update.json")
	startup := filepath.Join(dir, "startup.sh")
	os.WriteFile(startup, []byte("#!/bin/sh\nexit 0\n"), 0600)
	os.WriteFile(initial, []byte(`{"instance_attributes":{"watch":"INITIAL_SECRET"}}`), 0600)
	os.WriteFile(update, []byte(`{"instance_attributes":{"watch":"UPDATED_SECRET"},"project_attributes":{"deployment":"new"},"tags":["updated"]}`), 0600)
	lines := make(chan string, 8)
	var trace bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- metadataGCE(ctx, []string{"--listen", "127.0.0.1:0", "--gce-metadata", initial, "--startup-script", startup}, fixtureOutput{lines}, &trace)
	}()
	var socket, address string
	for socket == "" || address == "" {
		select {
		case line := <-lines:
			if value, ok := strings.CutPrefix(line, "Metadata control: "); ok {
				socket = strings.TrimSpace(value)
			}
			if value, ok := strings.CutPrefix(line, "Synthetic GCE metadata fixture: "); ok {
				address = strings.TrimSpace(value)
			}
		case err := <-done:
			t.Fatalf("fixture exited during setup: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	client := &http.Client{Timeout: 4 * time.Second}
	get := func(path string) ([]byte, string, error) {
		req, _ := http.NewRequest("GET", "http://"+address+"/computeMetadata/v1/"+path, nil)
		req.Header.Set("Metadata-Flavor", "Google")
		response, err := client.Do(req)
		if err != nil {
			return nil, "", err
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err == nil && response.StatusCode != 200 {
			err = io.ErrUnexpectedEOF
		}
		return body, response.Header.Get("ETag"), err
	}
	scriptBody, _, scriptErr := get("instance/attributes/startup-script")
	if scriptErr != nil || string(scriptBody) != "#!/bin/sh\nexit 0\n" {
		t.Fatalf("startup-script flag did not deliver exact file data: %v %q", scriptErr, scriptBody)
	}
	body, etag, err := get("instance/attributes/watch")
	if err != nil || string(body) != "INITIAL_SECRET" {
		t.Fatalf("initial metadata: %v %s", err, body)
	}
	result := make(chan error, 1)
	go func() {
		body, _, err := get("instance/attributes/watch?wait_for_change=true&last_etag=" + etag)
		if err == nil && string(body) != "UPDATED_SECRET" {
			err = io.ErrUnexpectedEOF
		}
		result <- err
	}()
	var out bytes.Buffer
	if err := run(ctx, []string{"metadata", "update", "--socket", socket, "--file", update}, &out, &trace); err != nil {
		t.Fatal(err)
	}
	var acknowledgement gce.UpdateResult
	if json.Unmarshal(out.Bytes(), &acknowledgement) != nil || !acknowledgement.Changed || acknowledgement.Updates != 1 {
		t.Fatalf("invalid acknowledgement: %s", out.String())
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	// Keep another long poll pending across fixture shutdown.
	peerDone := make(chan struct{})
	go func() { defer close(peerDone); _, _, _ = get("instance/tags?wait_for_change=true") }()
	waiting := false
	for !waiting {
		status, err := gce.ControlStatus(ctx, socket)
		if err != nil {
			t.Fatal(err)
		}
		waiting = status.Waiters > 0
		if !waiting {
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(time.Millisecond):
			}
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("fixture shutdown blocked")
	}
	select {
	case <-peerDone:
	case <-time.After(time.Second):
		t.Fatal("fixture left a long poll running")
	}
	if _, err := os.Lstat(socket); !os.IsNotExist(err) {
		t.Fatal("fixture control socket leaked")
	}
	for _, secret := range []string{"INITIAL_SECRET", "UPDATED_SECRET"} {
		if strings.Contains(trace.String(), secret) {
			t.Fatal("metadata values leaked to fixture diagnostics")
		}
	}
}
