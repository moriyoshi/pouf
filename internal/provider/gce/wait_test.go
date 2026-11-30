// SPDX-License-Identifier: MIT OR Apache-2.0

package gce

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func str(value string) *string { return &value }

type pending struct {
	writer *httptest.ResponseRecorder
	done   chan struct{}
	cancel context.CancelFunc
}

func beginWait(t *testing.T, s *Service, path string) *pending {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest("GET", "/computeMetadata/v1/"+path, nil).WithContext(ctx)
	req.Header.Set("Metadata-Flavor", "Google")
	p := &pending{writer: httptest.NewRecorder(), done: make(chan struct{}), cancel: cancel}
	go func() { defer close(p.done); s.ServeHTTP(p.writer, req) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-p.done:
		case <-time.After(time.Second):
			t.Error("metadata waiter leaked")
		}
	})
	return p
}
func (p *pending) result(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	select {
	case <-p.done:
		return p.writer
	case <-time.After(2 * time.Second):
		t.Fatal("metadata wait did not finish")
		return nil
	}
}
func awaitWaiters(t *testing.T, s *Service, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if s.Status().Waiters == n {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("waiters=%d want=%d", s.Status().Waiters, n)
}

func TestWaitForChangeScopesETagsAndAtomicUpdates(t *testing.T) {
	s, err := New(Config{Initial: Update{InstanceAttributes: map[string]*string{"watch": str("before")}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	old := request(s, "GET", "/computeMetadata/v1/instance/attributes/watch", nil)
	leaf := beginWait(t, s, "instance/attributes/watch?wait_for_change=true&last_etag="+old.Header().Get("ETag"))
	root := beginWait(t, s, "?recursive=true&wait_for_change=true")
	awaitWaiters(t, s, 2)
	changed, err := s.Apply(Update{ProjectAttributes: map[string]*string{"unrelated": str("project")}})
	if err != nil || !changed {
		t.Fatal(err)
	}
	res := root.result(t)
	if !strings.Contains(res.Body.String(), "project") || res.Code != 200 {
		t.Fatal(res.Body)
	}
	awaitWaiters(t, s, 1)
	select {
	case <-leaf.done:
		t.Fatal("unrelated update completed leaf wait")
	default:
	}
	changed, err = s.Apply(Update{InstanceAttributes: map[string]*string{"watch": str("before")}})
	if err != nil || changed || s.Status().Updates != 1 {
		t.Fatal("no-op changed metadata revision")
	}
	tags := []string{"updated"}
	if _, err := s.Apply(Update{InstanceAttributes: map[string]*string{"watch": str("after")}, ProjectAttributes: map[string]*string{"atomic": str("yes")}, Tags: &tags}); err != nil {
		t.Fatal(err)
	}
	res = leaf.result(t)
	if res.Code != 200 || res.Body.String() != "after" || res.Header().Get("ETag") == old.Header().Get("ETag") {
		t.Fatalf("leaf did not change: %d %s", res.Code, res.Body)
	}
	tree := request(s, "GET", "/computeMetadata/v1/?recursive=true", nil)
	for _, part := range []string{`"atomic":"yes"`, `"tags":["updated"]`, `"watch":"after"`} {
		if !strings.Contains(tree.Body.String(), part) {
			t.Fatalf("partial update: %s", tree.Body)
		}
	}
	// An update between a read and its subscription cannot be missed.
	stale := beginWait(t, s, "instance/attributes/watch?wait_for_change=true&last_etag="+old.Header().Get("ETag"))
	if res := stale.result(t); res.Body.String() != "after" {
		t.Fatal("stale ETag did not return current value")
	}
	if res := beginWait(t, s, "instance/tags?wait_for_change=true&last_etag=0").result(t); res.Code != 200 {
		t.Fatal("initial ETag zero not supported")
	}
}

func TestWaitTimeoutCancellationDeletionAndClose(t *testing.T) {
	t.Run("timeout", func(t *testing.T) {
		s, _ := New(Config{}, nil)
		start := time.Now()
		p := beginWait(t, s, "instance/tags?wait_for_change=true&timeout_sec=1")
		res := p.result(t)
		if time.Since(start) < 900*time.Millisecond || res.Code != 200 || res.Body.String() != "[]" {
			t.Fatal("timeout did not return current value")
		}
	})
	for _, mode := range []string{"cancel", "delete", "close"} {
		t.Run(mode, func(t *testing.T) {
			s, _ := New(Config{Initial: Update{InstanceAttributes: map[string]*string{"watch": str("before")}}}, nil)
			p := beginWait(t, s, "instance/attributes/watch?wait_for_change=true")
			awaitWaiters(t, s, 1)
			want := 503
			switch mode {
			case "cancel":
				p.cancel()
			case "delete":
				s.Apply(Update{InstanceAttributes: map[string]*string{"watch": nil}})
				want = 404
			case "close":
				s.Close()
				if _, err := s.Apply(Update{}); !errors.Is(err, ErrClosed) {
					t.Fatal("update accepted after close")
				}
			}
			if res := p.result(t); res.Code != want {
				t.Fatalf("status=%d want=%d", res.Code, want)
			}
			awaitWaiters(t, s, 0)
		})
	}
}

func TestWaitLimitAndHTTPWriteDeadline(t *testing.T) {
	t.Run("limit", func(t *testing.T) {
		s, _ := New(Config{}, nil)
		for range MaxWaiters {
			beginWait(t, s, "instance/tags?wait_for_change=true")
		}
		awaitWaiters(t, s, MaxWaiters)
		res := request(s, "GET", "/computeMetadata/v1/instance/tags?wait_for_change=true", nil)
		if res.Code != 503 || res.Header().Get("Retry-After") == "" {
			t.Fatal("waiter limit not enforced")
		}
		s.Close()
	})
	t.Run("write-deadline", func(t *testing.T) {
		s, _ := New(Config{}, nil)
		server := httptest.NewUnstartedServer(s)
		server.Config.WriteTimeout = 25 * time.Millisecond
		server.Start()
		defer server.Close()
		req, _ := http.NewRequest("GET", server.URL+"/computeMetadata/v1/instance/tags?wait_for_change=true&timeout_sec=1", nil)
		req.Header.Set("Metadata-Flavor", "Google")
		client := &http.Client{Timeout: 3 * time.Second}
		response, err := client.Do(req)
		if err != nil {
			t.Fatalf("server write deadline interrupted a bounded long poll: %v", err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil || response.StatusCode != 200 || string(body) != "[]" {
			t.Fatalf("long-poll response: %v %d %s", err, response.StatusCode, body)
		}
	})
}

func TestUpdatesValidateAndLeaveStateAtomic(t *testing.T) {
	s, _ := New(Config{}, nil)
	start := request(s, "GET", "/computeMetadata/v1/?recursive=true", nil).Body.String()
	patch := Update{InstanceAttributes: map[string]*string{"valid": str("value")}, ProjectAttributes: map[string]*string{"bad/path": str("private-value")}}
	if _, err := s.Apply(patch); err == nil {
		t.Fatal("invalid update accepted")
	}
	if res := request(s, "GET", "/computeMetadata/v1/?recursive=true", nil); res.Body.String() != start || s.Status().Updates != 0 {
		t.Fatal("invalid update partially committed")
	}
	for _, raw := range []string{"null", "[]", "{} {}", `{"instance_id":"2"}`, `{"instance_attributes":{"x":1}}`, `{"tags":["duplicate","duplicate"]}`, `{"tags":["BAD"]}`, `{"instance_attributes":{"../bad":"value"}}`, strings.Repeat(" ", MaxUpdateBytes+1)} {
		if _, err := DecodeUpdate(strings.NewReader(raw)); err == nil {
			t.Errorf("accepted malformed update (length=%d)", len(raw))
		}
	}
	decoded, err := DecodeUpdate(strings.NewReader(`{"instance_attributes":{"set":"new","delete":null},"project_attributes":{},"tags":[]}`))
	if err != nil || decoded.Tags == nil || len(*decoded.Tags) != 0 || decoded.InstanceAttributes["delete"] != nil {
		t.Fatalf("update decode: %v %+v", err, decoded)
	}
	attributes := map[string]*string{}
	for i := range 128 {
		attributes[fmt.Sprintf("key-%d", i)] = str("value")
	}
	if _, err := s.Apply(Update{InstanceAttributes: attributes}); err != nil {
		t.Fatal(err)
	}
	attributes["key-0"] = str("mutated-input")
	if res := request(s, "GET", "/computeMetadata/v1/instance/attributes/key-0", nil); res.Body.String() != "value" {
		t.Fatal("caller changed metadata after commit")
	}
	if _, err := s.Apply(Update{InstanceAttributes: map[string]*string{"extra": str("too many")}}); err == nil {
		t.Fatal("state attribute limit not enforced")
	}
	if s.Status().Updates != 1 {
		t.Fatal("invalid update changed revision")
	}
	if opts, err := parseQuery(url.Values{"timeout_sec": {"999999"}, "wait_for_change": {"true"}}); err != nil || opts.timeout != MaxWait {
		t.Fatal("wait deadline not bounded")
	}
	for _, raw := range []string{"timeout_sec=-1", "timeout_sec=1.5", "wait_for_change=bad", "wait_for_change=true&wait_for_change=false", "recursive=true&recursive=false", "alt=text&alt=json"} {
		q, _ := url.ParseQuery(raw)
		if _, err := parseQuery(q); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	var snapshot map[string]any
	if err := json.Unmarshal([]byte(start), &snapshot); err != nil {
		t.Fatal(err)
	}
}
