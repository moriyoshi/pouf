// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestQMPHandlesEventsAndCorrelatesReplies(t *testing.T) {
	control, err := os.MkdirTemp("/tmp", "pouf-qmp-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(control) })
	socket := filepath.Join(control, "qmp.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		enc, dec := json.NewEncoder(conn), json.NewDecoder(conn)
		if err := enc.Encode(map[string]any{"QMP": map[string]any{"version": map[string]any{}}}); err != nil {
			serverErr <- err
			return
		}
		for _, command := range []string{"qmp_capabilities", "query-status"} {
			var req struct {
				Execute string `json:"execute"`
				ID      uint64 `json:"id"`
			}
			if err := dec.Decode(&req); err != nil {
				serverErr <- err
				return
			}
			if req.Execute != command {
				t.Errorf("got %s, expected %s", req.Execute, command)
			}
			if err := enc.Encode(map[string]any{"event": "RESUME"}); err != nil {
				serverErr <- err
				return
			}
			if err := enc.Encode(map[string]any{"return": map[string]any{"status": "running"}, "id": req.ID}); err != nil {
				serverErr <- err
				return
			}
		}
		serverErr <- nil
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var trace bytes.Buffer
	q, err := OpenQMP(ctx, socket, &trace)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	result, err := q.Execute(ctx, "query-status")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(result, []byte("running")) || !bytes.Contains(trace.Bytes(), []byte("RESUME")) {
		t.Fatal("response or event trace missing")
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}

func TestSerialMarkerAcrossWritesAndAfterLogCap(t *testing.T) {
	var output bytes.Buffer
	writer := &serialObserver{output: &cappedWriter{w: &output, remaining: 2}, pattern: regexp.MustCompile("BOOT-READY"), matched: make(chan struct{})}
	for _, part := range []string{"prefix BOOT-", "READY suffix"} {
		if n, err := writer.Write([]byte(part)); err != nil || n != len(part) {
			t.Fatalf("write: %d %v", n, err)
		}
	}
	select {
	case <-writer.matched:
	default:
		t.Fatal("split marker missed")
	}
	if output.Len() != 2 {
		t.Fatal("log cap not enforced")
	}
}

func TestSerialObserverDoesNotSkipLargeChunk(t *testing.T) {
	writer := &serialObserver{output: io.Discard, pattern: regexp.MustCompile("READY"), matched: make(chan struct{})}
	payload := append([]byte("READY"), bytes.Repeat([]byte("x"), 128*1024)...)
	if _, err := writer.Write(payload); err != nil {
		t.Fatal(err)
	}
	select {
	case <-writer.matched:
	default:
		t.Fatal("marker at start of large write missed")
	}
}

func TestDiskPathsCannotInjectOptions(t *testing.T) {
	cfg := Config{Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 512, CPUs: 1}
	args := cfg.Args("/tmp/disk,readonly=on.qcow2", "")
	for i, arg := range args {
		if arg == "-blockdev" {
			var block map[string]any
			if err := json.Unmarshal([]byte(args[i+1]), &block); err != nil {
				t.Fatal(err)
			}
			if name, ok := block["filename"]; ok && name != "/tmp/disk,readonly=on.qcow2" {
				t.Fatal("path changed")
			}
		}
	}
}

func TestSerialTriggerAcrossChunksWithoutAssertion(t *testing.T) {
	observer := &serialObserver{output: io.Discard, trigger: "login:", triggered: make(chan struct{})}
	if _, err := observer.Write([]byte("waiting log")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-observer.triggered:
		t.Fatal("triggered too early")
	default:
	}
	if _, err := observer.Write([]byte("in: ")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-observer.triggered:
	default:
		t.Fatal("split trigger missed")
	}
	if _, err := observer.Write([]byte("login:")); err != nil {
		t.Fatal(err)
	}
}

func TestSerialInputValidation(t *testing.T) {
	for _, opts := range []RunOptions{{SerialSend: "root\r"}, {SerialSendAfter: "login:"}, {SerialSendAfter: strings.Repeat("x", 4097), SerialSend: "x"}} {
		if _, err := Run(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "serial-send") {
			t.Fatalf("invalid serial input accepted: %v", err)
		}
	}
	for _, opts := range []RunOptions{
		{SerialSteps: []SerialStep{{Trigger: "login:"}}},
		{SerialSteps: make([]SerialStep, 17)},
		{SerialSendAfter: "login:", SerialSend: "root", SerialSteps: []SerialStep{{Trigger: "#", Input: "id"}}},
	} {
		if _, err := Run(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "serial step") {
			t.Fatalf("invalid serial steps accepted: %v", err)
		}
	}
}

func TestSerialOrderedSteps(t *testing.T) {
	observer := &serialObserver{output: io.Discard, pattern: regexp.MustCompile("READY"), matched: make(chan struct{}), trigger: "root device", triggered: make(chan struct{})}
	var input bytes.Buffer
	_, _ = observer.Write([]byte("login: READY root device"))
	<-observer.triggered
	next := make(chan struct{})
	if err := observer.sendStep(&input, "sd0a\r", "login:", next); err != nil {
		t.Fatal(err)
	}
	select {
	case <-next:
		t.Fatal("stale login matched next step")
	case <-observer.matched:
		t.Fatal("assertion armed before last input")
	default:
	}
	_, _ = observer.Write([]byte("READY log"))
	_, _ = observer.Write([]byte("in:"))
	select {
	case <-next:
	default:
		t.Fatal("next trigger missed")
	}
	if err := observer.sendStep(&input, "root\r", "", nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-observer.matched:
		t.Fatal("stale assertion matched")
	default:
	}
	_, _ = observer.Write([]byte("READY"))
	select {
	case <-observer.matched:
	default:
		t.Fatal("final assertion missed")
	}
	if input.String() != "sd0a\rroot\r" {
		t.Fatalf("inputs out of order: %q", input.String())
	}
}

func TestSerialAssertionRequiresOutputAfterInput(t *testing.T) {
	var input bytes.Buffer
	observer := &serialObserver{output: io.Discard, pattern: regexp.MustCompile("READY"), matched: make(chan struct{}), trigger: "login:", triggered: make(chan struct{})}
	if _, err := observer.Write([]byte("READY before login:")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-observer.triggered:
	default:
		t.Fatal("trigger missed")
	}
	select {
	case <-observer.matched:
		t.Fatal("stale marker accepted")
	default:
	}
	if err := observer.send(&input, "root\r"); err != nil {
		t.Fatal(err)
	}
	if input.String() != "root\r" {
		t.Fatal("input changed")
	}
	if _, err := observer.Write([]byte("REA")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-observer.matched:
		t.Fatal("partial marker accepted")
	default:
	}
	if _, err := observer.Write([]byte("DY")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-observer.matched:
	default:
		t.Fatal("guest response missed")
	}
}

func TestSerialAssertionIsNotArmedAfterInputFailure(t *testing.T) {
	observer := &serialObserver{output: io.Discard, pattern: regexp.MustCompile("READY"), matched: make(chan struct{}), trigger: "login:", triggered: make(chan struct{})}
	if err := observer.send(failingSerialWriter{}, "root\r"); err == nil {
		t.Fatal("failed write accepted")
	}
	if _, err := observer.Write([]byte("READY")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-observer.matched:
		t.Fatal("marker accepted after failed input")
	default:
	}
}

type failingSerialWriter struct{}

func (failingSerialWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestSerialResponseConcurrentWithInputWrite(t *testing.T) {
	observer := &serialObserver{output: io.Discard, pattern: regexp.MustCompile("READY"), matched: make(chan struct{}), trigger: "login:", triggered: make(chan struct{})}
	writer := &blockingSerialWriter{entered: make(chan struct{}), release: make(chan struct{})}
	inputDone := make(chan error, 1)
	go func() { inputDone <- observer.send(writer, "go\r") }()
	<-writer.entered
	outputDone := make(chan error, 1)
	go func() { _, err := observer.Write([]byte("READY")); outputDone <- err }()
	close(writer.release)
	if err := <-inputDone; err != nil {
		t.Fatal(err)
	}
	if err := <-outputDone; err != nil {
		t.Fatal(err)
	}
	select {
	case <-observer.matched:
	default:
		t.Fatal("concurrent guest response lost")
	}
}

type blockingSerialWriter struct{ entered, release chan struct{} }

func (w *blockingSerialWriter) Write(p []byte) (int, error) {
	close(w.entered)
	<-w.release
	return len(p), nil
}

// A reply that misses one call's deadline must not break the monitor: the
// late reply is discarded and the next call is answered normally. A second
// miss while the first reply is still outstanding is permanent.
func TestQMPRecoversFromOneLateReply(t *testing.T) {
	control, err := os.MkdirTemp("/tmp", "pouf-qmp-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(control) })
	socket := filepath.Join(control, "qmp.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	timedOut := make(chan struct{})
	finished := make(chan struct{})
	defer close(finished)
	serverErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		enc, dec := json.NewEncoder(conn), json.NewDecoder(conn)
		next := func() (uint64, error) {
			var req struct {
				ID uint64 `json:"id"`
			}
			err := dec.Decode(&req)
			return req.ID, err
		}
		reply := func(id uint64, status string) error {
			return enc.Encode(map[string]any{"return": map[string]any{"status": status}, "id": id})
		}
		if err := enc.Encode(map[string]any{"QMP": map[string]any{"version": map[string]any{}}}); err != nil {
			serverErr <- err
			return
		}
		id, err := next()
		if err == nil {
			err = reply(id, "capabilities")
		}
		var late uint64
		if err == nil {
			late, err = next()
		}
		if err != nil {
			serverErr <- err
			return
		}
		<-timedOut
		// Split the late reply so part of it may already be buffered.
		raw, _ := json.Marshal(map[string]any{"return": map[string]any{"status": "late"}, "id": late})
		if _, err := conn.Write(raw[:5]); err != nil {
			serverErr <- err
			return
		}
		time.Sleep(10 * time.Millisecond)
		if _, err := conn.Write(append(raw[5:], '\n')); err != nil {
			serverErr <- err
			return
		}
		id, err = next()
		if err == nil {
			err = reply(id, "fresh")
		}
		if err == nil {
			// Never answer the next two requests.
			_, err = next()
		}
		if err == nil {
			_, err = next()
		}
		serverErr <- err
		<-finished
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	q, err := OpenQMP(ctx, socket, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	short, cancelShort := context.WithTimeout(ctx, 100*time.Millisecond)
	_, err = q.Execute(short, "query-status")
	cancelShort()
	if !errors.Is(err, errQMPTimeout) {
		t.Fatalf("late reply returned %v", err)
	}
	close(timedOut)
	result, err := q.Execute(ctx, "query-status")
	if err != nil || !bytes.Contains(result, []byte("fresh")) {
		t.Fatalf("monitor did not recover after one late reply: %s %v", result, err)
	}
	for i := 0; i < 2; i++ {
		short, cancelShort = context.WithTimeout(ctx, 100*time.Millisecond)
		_, err = q.Execute(short, "query-status")
		cancelShort()
		if !errors.Is(err, errQMPTimeout) {
			t.Fatalf("unanswered request %d returned %v", i, err)
		}
	}
	if _, err := q.Execute(ctx, "query-status"); !errors.Is(err, errQMPTimeout) {
		t.Fatalf("monitor with two outstanding replies was not failed: %v", err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
}
