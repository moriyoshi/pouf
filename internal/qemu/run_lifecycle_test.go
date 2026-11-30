// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"pouf/internal/image"
	"pouf/internal/report"
)

// fakeLifecycleQEMU is a QMP-speaking stand-in whose behavior is selected by
// POUF_FAKE_MODE. POUF_FAKE_CTL names a directory used for coordination.
const fakeLifecycleQEMU = `#!/usr/bin/env python3
import json, os, socket, sys, time
if '--version' in sys.argv:
    print('QEMU emulator version 11.1.3')
    sys.exit(0)
mode = os.environ['POUF_FAKE_MODE']
ctl = os.environ['POUF_FAKE_CTL']
def touch(name):
    open(os.path.join(ctl, name), 'w').close()
def wait_for(name):
    while not os.path.exists(os.path.join(ctl, name)):
        time.sleep(0.005)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind('qmp.sock')
s.listen(1)
c, _ = s.accept()
f = c.makefile('rwb', buffering=0)
f.write(b'{"QMP":{"version":{}}}\n')
def reply(request):
    f.write((json.dumps({'return': {'status': 'running', 'running': True}, 'id': request['id']}) + '\n').encode())
count = 0
for line in f:
    request = json.loads(line)
    if request['execute'] == 'quit':
        reply(request)
        os._exit(0)
    if request['execute'] != 'query-status':
        reply(request)
        continue
    count += 1
    if mode == 'cancel-exit' and count == 1:
        # The runner's context is canceled while this reply is pending, and
        # QEMU exits normally before the runner can observe the reply.
        touch('stalled')
        wait_for('canceled')
        if os.fork() == 0:
            os.close(1)
            os.close(2)
            time.sleep(0.2)
            reply(request)
            time.sleep(0.3)
            os._exit(0)
        os._exit(0)
    if mode == 'endpoint-exit' and count == 1:
        reply(request)
        touch('ready')
        wait_for('go')
        sys.stdout.write('READY\n')
        sys.stdout.flush()
        os._exit(0)
    if mode == 'slow-once':
        if count == 2:
            time.sleep(2.5)
        if count == 4:
            sys.stdout.write('READY\n')
            sys.stdout.flush()
    if mode == 'slow-always' and count >= 2:
        continue
    if mode == 'ready' and count == 1:
        sys.stdout.write('READY\n')
        sys.stdout.flush()
    reply(request)
`

func fakeLifecycleRun(t *testing.T, ctx context.Context, mode string, configure func(*RunOptions)) (string, *report.Report, error) {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is required for fake QEMU")
	}
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img is required for the disposable overlay")
	}
	dir := t.TempDir()
	base := filepath.Join(dir, "disk.raw")
	if err := os.WriteFile(base, make([]byte, 4096), 0600); err != nil {
		t.Fatal(err)
	}
	info, err := image.Inspect(context.Background(), base)
	if err != nil {
		t.Fatal(err)
	}
	binary := filepath.Join(dir, "fake-qemu")
	if err := os.WriteFile(binary, []byte(fakeLifecycleQEMU), 0700); err != nil {
		t.Fatal(err)
	}
	ctl := filepath.Join(dir, "ctl")
	if err := os.Mkdir(ctl, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("POUF_FAKE_MODE", mode)
	t.Setenv("POUF_FAKE_CTL", ctl)
	opts := RunOptions{Image: info, Config: Config{Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1, Network: "none", QEMUBinary: binary}, OutputRoot: filepath.Join(dir, "out")}
	if configure != nil {
		configure(&opts)
	}
	r, err := Run(ctx, opts)
	return ctl, r, err
}

func waitForFile(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Errorf("timed out waiting for %s", path)
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func touchFile(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Error(err)
	}
}

// summary keeps failure messages readable; the full report is in report.json.
func summary(r *report.Report) string {
	if r == nil {
		return "<nil report>"
	}
	parts := []string{"status=" + string(r.Status)}
	for _, check := range r.Checks {
		if check.Required {
			parts = append(parts, check.Name+"="+string(check.Status))
		}
	}
	return strings.Join(parts, " ")
}

func requiredFailures(r *report.Report) []string {
	var failed []string
	for _, check := range r.Checks {
		if check.Required && check.Status == report.Failed {
			failed = append(failed, check.Name+": "+check.Detail)
		}
	}
	return failed
}

// Ctrl-C cancels the run context. A QEMU exit observed together with that
// cancellation must not become a serial-assertion failure or a nil error.
// The select between the two is random, so several runs are made.
func TestCanceledRunIsInconclusiveWhenQEMUExitsConcurrently(t *testing.T) {
	for i := 0; i < 3; i++ {
		for _, expect := range []*regexp.Regexp{regexp.MustCompile("NEVER"), nil} {
			ctx, cancel := context.WithCancel(context.Background())
			ctlReady := make(chan string, 1)
			helperDone := make(chan struct{})
			go func() {
				defer close(helperDone)
				ctl := <-ctlReady
				waitForFile(t, filepath.Join(ctl, "stalled"))
				cancel()
				touchFile(t, filepath.Join(ctl, "canceled"))
			}()
			_, r, err := fakeLifecycleRun(t, ctx, "cancel-exit", func(opts *RunOptions) {
				opts.ExpectSerial = expect
				ctlReady <- filepath.Join(filepath.Dir(opts.OutputRoot), "ctl")
			})
			<-helperDone
			cancel()
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("run %d (serial %v): canceled run returned %v", i, expect, err)
			}
			if r == nil || r.Status != report.Inconclusive {
				t.Fatalf("run %d (serial %v): canceled run was not inconclusive: %s", i, expect, summary(r))
			}
			if failed := requiredFailures(r); len(failed) != 0 {
				t.Fatalf("run %d (serial %v): cancellation produced failed checks: %v", i, expect, failed)
			}
		}
	}
}

// An endpoint failure observed just before QEMU exits normally must not be
// dropped in favor of a serial marker that arrives afterwards.
func TestEndpointErrorBeforeNormalExitIsNotDropped(t *testing.T) {
	errs := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ctlReady := make(chan string, 1)
	go func() {
		ctl := <-ctlReady
		waitForFile(t, filepath.Join(ctl, "ready"))
		errs <- errors.New("NVMe vfio-user endpoint: synthetic DMA fault")
		time.Sleep(20 * time.Millisecond)
		touchFile(t, filepath.Join(ctl, "go"))
	}()
	_, r, err := fakeLifecycleRun(t, ctx, "endpoint-exit", func(opts *RunOptions) {
		opts.ExpectSerial = regexp.MustCompile("READY")
		opts.testEndpointErrors = errs
		ctlReady <- filepath.Join(filepath.Dir(opts.OutputRoot), "ctl")
	})
	if err == nil || !strings.Contains(err.Error(), "synthetic DMA fault") {
		t.Fatalf("endpoint error was dropped: report=%s error=%v", summary(r), err)
	}
	if r == nil || r.Status != report.Failed {
		t.Fatalf("endpoint failure was not failed: %s", summary(r))
	}
}

// A clean vfio-user disconnect caused by QEMU's own normal exit is not an
// endpoint failure and must not change a passing result.
func TestEndpointDisconnectAtNormalExitKeepsPass(t *testing.T) {
	errs := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ctlReady := make(chan string, 1)
	go func() {
		ctl := <-ctlReady
		waitForFile(t, filepath.Join(ctl, "ready"))
		touchFile(t, filepath.Join(ctl, "go"))
		errs <- fmt.Errorf("NVMe %w", errVFIOUserDisconnected)
	}()
	_, r, err := fakeLifecycleRun(t, ctx, "endpoint-exit", func(opts *RunOptions) {
		opts.ExpectSerial = regexp.MustCompile("READY")
		opts.testEndpointErrors = errs
		ctlReady <- filepath.Join(filepath.Dir(opts.OutputRoot), "ctl")
	})
	if err != nil || r == nil || r.Status != report.Passed {
		t.Fatalf("clean disconnect at normal exit changed the result: report=%s error=%v", summary(r), err)
	}
}

// One QMP reply later than the per-call deadline is host-side monitor
// latency. The monitor must recover and the run must still be able to pass.
func TestSingleSlowQMPReplyDoesNotFailRun(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, r, err := fakeLifecycleRun(t, ctx, "slow-once", func(opts *RunOptions) {
		opts.ExpectSerial = regexp.MustCompile("READY")
	})
	if err != nil || r == nil || r.Status != report.Passed {
		t.Fatalf("one slow QMP reply changed the result: report=%s error=%v", summary(r), err)
	}
}

// A monitor that stays unresponsive while QEMU is alive does not establish a
// guest or emulator failure; the run is inconclusive.
func TestPersistentQMPLatencyIsInconclusive(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, r, err := fakeLifecycleRun(t, ctx, "slow-always", func(opts *RunOptions) {
		opts.ExpectSerial = regexp.MustCompile("NEVER")
	})
	if err == nil || r == nil || r.Status != report.Inconclusive {
		t.Fatalf("persistent monitor latency was not inconclusive: report=%s error=%v", summary(r), err)
	}
	if failed := requiredFailures(r); len(failed) != 0 {
		t.Fatalf("monitor latency produced failed checks: %v", failed)
	}
}

func TestEndpointDisconnectClassification(t *testing.T) {
	for _, err := range []error{
		fmt.Errorf("NVMe vfio-user endpoint: %w", fmt.Errorf("NVMe %w", errVFIOUserDisconnected)),
		fmt.Errorf("ENA vfio-user endpoint: %w", syscall.ECONNRESET),
		fmt.Errorf("mediated NVMe endpoint: qtest write: %w", syscall.EPIPE),
	} {
		if !endpointDisconnected(err) {
			t.Errorf("%v is not classified as a disconnect", err)
		}
	}
	for _, err := range []error{
		errors.New("NVMe vfio-user endpoint: invalid PRP list"),
		fmt.Errorf("gVNIC vfio-user endpoint: %w", syscall.EINVAL),
	} {
		if endpointDisconnected(err) {
			t.Errorf("%v is classified as a disconnect", err)
		}
	}
	queued := make(chan error, 1)
	queued <- fmt.Errorf("NVMe %w", errVFIOUserDisconnected)
	failure := make(chan error, 1)
	failure <- errors.New("synthetic DMA fault")
	if err := pendingEndpointErrors(true, queued, nil, failure); err == nil || !strings.Contains(err.Error(), "synthetic DMA fault") || strings.Contains(err.Error(), "connection closed") {
		t.Fatalf("pending endpoint errors: %v", err)
	}
	if err := pendingEndpointErrors(true, make(chan error)); err != nil {
		t.Fatalf("empty channel returned %v", err)
	}
}
