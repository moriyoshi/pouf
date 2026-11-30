// SPDX-License-Identifier: MIT OR Apache-2.0

package e2e

import (
	"context"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pouf/internal/provider/gce"
	"pouf/internal/qemu"
	"pouf/internal/report"
)

// TestMetadataUpdateWaitsForTheGuestLongPoll runs a real GCE metadata
// service and control socket: the scenario's update must be sent only once
// the (simulated) guest long poll is pending, and the poll must observe it.
func TestMetadataUpdateWaitsForTheGuestLongPoll(t *testing.T) {
	f := newFakeRunner(t)
	before := "before"
	service, err := gce.New(gce.Config{Initial: gce.Update{InstanceAttributes: map[string]*string{"watch": &before}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sockDir, err := os.MkdirTemp("", "e2e-md")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	control, err := gce.NewControl(ctx, filepath.Join(sockDir, "c.sock"), service, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()

	polled := make(chan string, 1)
	run := func(ctx context.Context, opts qemu.RunOptions) (*report.Report, error) {
		opts.OnMetadataReady(control.Path())
		go func() {
			// The guest's first read, then a long poll from its ETag.
			first := httptest.NewRecorder()
			req := httptest.NewRequest("GET", "/computeMetadata/v1/instance/attributes/watch", nil)
			req.Header.Set("Metadata-Flavor", "Google")
			service.ServeHTTP(first, req)
			time.Sleep(100 * time.Millisecond)
			w := httptest.NewRecorder()
			req = httptest.NewRequest("GET", "/computeMetadata/v1/instance/attributes/watch?wait_for_change=true&last_etag="+first.Header().Get("ETag"), nil)
			req.Header.Set("Metadata-Flavor", "Google")
			service.ServeHTTP(w, req)
			polled <- w.Body.String()
		}()
		return f.run(ctx, opts)
	}
	src := `a = vm("a", "g", args = ` + vmList + `)
start(a)
r = a.metadata_update({"instance_attributes": {"watch": "after"}, "tags": ["t"]}, wait_for_waiters = 1, timeout = 5)
assert_eq(r["changed"], True)
assert_eq(r["updates"], 1)
stop(a)
`
	err, out, _ := runSource(t, src, func(o *Options) { f.options(o); o.Run = run })
	if err != nil {
		t.Fatalf("scenario: %v\n%s", err, out)
	}
	select {
	case body := <-polled:
		if body != "after" {
			t.Fatalf("long poll returned %q, want the update", body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the long poll never returned")
	}
}

func TestMetadataUpdateTimesOutWithoutWaiters(t *testing.T) {
	f := newFakeRunner(t)
	service, err := gce.New(gce.Config{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sockDir, _ := os.MkdirTemp("", "e2e-md")
	defer os.RemoveAll(sockDir)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	control, err := gce.NewControl(ctx, filepath.Join(sockDir, "c.sock"), service, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	run := func(ctx context.Context, opts qemu.RunOptions) (*report.Report, error) {
		opts.OnMetadataReady(control.Path())
		return f.run(ctx, opts)
	}
	for name, tc := range map[string]struct{ call, want string }{
		"no waiter":  {`{"tags": ["x"]}, wait_for_waiters = 1, timeout = 0.3`, "0 of 1 long polls pending"},
		"bad update": {`{"no_such_field": 1}`, "vm.metadata_update"},
		"not a dict": {`"tags"`, "must be a dict"},
	} {
		t.Run(name, func(t *testing.T) {
			src := `a = vm("a", "g", args = ` + vmList + `)
start(a)
a.metadata_update(` + tc.call + `)
`
			err, _, _ := runSource(t, src, func(o *Options) { f.options(o); o.Run = run })
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want %q", err, tc.want)
			}
		})
	}
}
