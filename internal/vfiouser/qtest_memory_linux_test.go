// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package vfiouser

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestQTestMemoryWriterChunksAndNotifications(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	q, err := NewQTestMemoryWriter(client)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	data := bytes.Repeat([]byte{0, 1, 2, 0xfe, 0xff}, 9000)
	serverErr := make(chan error, 1)
	go func() {
		r := bufio.NewReader(server)
		for offset := 0; offset < len(data); {
			line, err := r.ReadString('\n')
			if err != nil {
				serverErr <- err
				return
			}
			fields := strings.Fields(line)
			if len(fields) != 4 || fields[0] != "b64write" {
				serverErr <- fmt.Errorf("invalid request %q", line)
				return
			}
			address, err := strconv.ParseUint(fields[1], 0, 64)
			if err != nil {
				serverErr <- err
				return
			}
			size, err := strconv.Atoi(fields[2])
			if err != nil {
				serverErr <- err
				return
			}
			payload, err := base64.StdEncoding.DecodeString(fields[3])
			if err != nil {
				serverErr <- err
				return
			}
			end := min(offset+qtestWriteChunk, len(data))
			if address != 0x1000+uint64(offset) || size != end-offset || !bytes.Equal(payload, data[offset:end]) {
				serverErr <- errors.New("wrong address, size, or data")
				return
			}
			if _, err = io.WriteString(server, "IRQ raise 2\nOK\n"); err != nil {
				serverErr <- err
				return
			}
			offset = end
		}
		serverErr <- nil
	}()
	if err := q.WriteGuest(context.Background(), 0x1000, data); err != nil {
		t.Fatal(err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		address uint64
		data    []byte
	}{{0, nil}, {^uint64(0), []byte{1, 2}}, {0, make([]byte, MaxDMATransfer+1)}} {
		if err := q.WriteGuest(context.Background(), tc.address, tc.data); !errors.Is(err, unix.EINVAL) {
			t.Fatalf("invalid request: %v", err)
		}
	}
}

func TestQTestMemoryWriterRejectsBadResponse(t *testing.T) {
	for _, response := range []string{"FAIL denied\n", "OK extra\n", strings.Repeat("x", 5000) + "\n"} {
		t.Run(fmt.Sprintf("length-%d", len(response)), func(t *testing.T) {
			client, server := net.Pipe()
			defer server.Close()
			q, err := NewQTestMemoryWriter(client)
			if err != nil {
				t.Fatal(err)
			}
			defer q.Close()
			go func() { _, _ = bufio.NewReader(server).ReadString('\n'); _, _ = io.WriteString(server, response) }()
			if err := q.WriteGuest(context.Background(), 0x1000, []byte{1}); err == nil {
				t.Fatal("accepted malformed response")
			}
			if err := q.WriteGuest(context.Background(), 0x1000, []byte{2}); !errors.Is(err, ErrClosed) {
				t.Fatalf("failed connection reused: %v", err)
			}
		})
	}
}

func TestQTestMemoryWriterCancellation(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	q, err := NewQTestMemoryWriter(client)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	started := make(chan struct{})
	go func() {
		_, _ = bufio.NewReader(server).ReadString('\n')
		close(started)
		_, _ = io.Copy(io.Discard, server)
	}()
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- q.WriteGuest(ctx, 0x1000, []byte{1}) }()
	<-started
	waitingCtx, waitingCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer waitingCancel()
	if err := q.WriteGuest(waitingCtx, 0x1001, []byte{2}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting caller: %v", err)
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("active caller: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("active write did not stop")
	}
	if err := q.WriteGuest(context.Background(), 0x1000, []byte{3}); !errors.Is(err, ErrClosed) {
		t.Fatalf("canceled connection reused: %v", err)
	}
}

func TestQTestMemoryWriterSerializesConcurrentDevices(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	q, err := NewQTestMemoryWriter(client)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	lines := make(chan string, 2)
	go func() {
		r := bufio.NewReader(server)
		for i := 0; i < 2; i++ {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			lines <- line
		}
	}()
	first, second := make(chan error, 1), make(chan error, 1)
	go func() { first <- q.WriteGuest(ctx, 0x1000, []byte("disk")) }()
	select {
	case got := <-lines:
		if !strings.HasPrefix(got, "b64write 0x1000 ") {
			t.Fatalf("first request: %q", got)
		}
	case <-ctx.Done():
		t.Fatal("first request missing")
	}
	go func() { second <- q.WriteGuest(ctx, 0x2000, []byte("network")) }()
	select {
	case got := <-lines:
		t.Fatalf("second request sent before first reply: %q", got)
	case <-time.After(20 * time.Millisecond):
	}
	if _, err := io.WriteString(server, "OK\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-first:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("first write stuck")
	}
	select {
	case got := <-lines:
		if !strings.HasPrefix(got, "b64write 0x2000 ") {
			t.Fatalf("second request: %q", got)
		}
	case <-ctx.Done():
		t.Fatal("second request missing")
	}
	if _, err := io.WriteString(server, "OK\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-second:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("second write stuck")
	}
}

func TestQTestMemoryWriterBoundsSharedWait(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	q, err := NewQTestMemoryWriter(client)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	<-q.gate // Another request owns the connection.
	done := make(chan error, 1)
	go func() { done <- q.WriteGuest(context.Background(), 0x1000, []byte{1}) }()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("got %v", err)
		}
	case <-time.After(7 * time.Second):
		t.Fatal("shared writer wait was unbounded")
	}
	q.gate <- struct{}{}
	serverDone := make(chan error, 1)
	go func() {
		line, err := bufio.NewReader(server).ReadString('\n')
		if err == nil && !strings.HasPrefix(line, "b64write 0x2000 1 ") {
			err = fmt.Errorf("unexpected request %q", line)
		}
		if err == nil {
			_, err = io.WriteString(server, "OK\n")
		}
		serverDone <- err
	}()
	if err := q.WriteGuest(context.Background(), 0x2000, []byte{2}); err != nil {
		t.Fatalf("waiting timeout closed another owner's connection: %v", err)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}
