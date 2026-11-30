// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package vfiouser

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// qtest is a QEMU testing protocol, not a general DMA or IOMMU API. Its
// physical memory commands are documented at:
// https://www.qemu.org/docs/master/devel/testing/qtest.html
const qtestWriteChunk = 16 << 10
const qtestWriteTimeout = 5 * time.Second

// QTestMemoryWriter owns a dedicated qtest connection and serializes bounded
// physical-memory writes. It is an experimental building block, not a complete
// device backend. Callers must arrange address translation, ordering with the
// guest, and deadlock-free handling of QEMU's device and DMA-unmap requests.
// A failed write may have partially committed; any protocol or I/O failure
// closes the connection so a delayed response cannot satisfy a later write.
type QTestMemoryWriter struct {
	conn   net.Conn
	reader *bufio.Reader
	gate   chan struct{}
	done   chan struct{}
	once   sync.Once
}

// NewQTestMemoryWriter takes ownership of a dedicated connected qtest stream.
// No other code may send requests or receive responses on that stream.
func NewQTestMemoryWriter(conn net.Conn) (*QTestMemoryWriter, error) {
	if conn == nil {
		return nil, unix.EINVAL
	}
	q := &QTestMemoryWriter{conn: conn, reader: bufio.NewReaderSize(conn, 4096), gate: make(chan struct{}, 1), done: make(chan struct{})}
	q.gate <- struct{}{}
	return q, nil
}

func (q *QTestMemoryWriter) Close() error {
	if q == nil {
		return nil
	}
	var err error
	q.once.Do(func() { close(q.done); err = q.conn.Close() })
	return err
}

// WriteGuest writes guest physical memory. Context cancellation during a
// transfer closes the connection and may leave part of the write committed.
// Concurrent requests are serialized; the five-second operation deadline also
// bounds waiting for the writer. A timeout before acquiring it leaves the
// connection open; its caller remains responsible for fail-stop policy.
func (q *QTestMemoryWriter) WriteGuest(ctx context.Context, address uint64, data []byte) error {
	if q == nil {
		return ErrClosed
	}
	if ctx == nil || len(data) == 0 || len(data) > MaxDMATransfer || uint64(len(data)) > ^uint64(0)-address {
		return unix.EINVAL
	}
	// Include time waiting for the shared writer, so a device cannot remain
	// blocked indefinitely behind another request. A timeout before the gate
	// is acquired does not close a stream owned by that other request.
	transferCtx, cancel := context.WithTimeout(ctx, qtestWriteTimeout)
	defer cancel()
	select {
	case <-transferCtx.Done():
		return transferCtx.Err()
	case <-q.done:
		return ErrClosed
	case <-q.gate:
	}
	defer func() { q.gate <- struct{}{} }()
	select {
	case <-q.done:
		return ErrClosed
	default:
	}
	if err := transferCtx.Err(); err != nil {
		return err
	}
	stop := context.AfterFunc(transferCtx, func() { _ = q.Close() })
	defer stop()
	deadline, _ := transferCtx.Deadline()
	if err := q.conn.SetDeadline(deadline); err != nil {
		_ = q.Close()
		return err
	}
	for start := 0; start < len(data); {
		end := min(start+qtestWriteChunk, len(data))
		encoded := base64.StdEncoding.EncodeToString(data[start:end])
		if _, err := fmt.Fprintf(q.conn, "b64write %#x %d %s\n", address+uint64(start), end-start, encoded); err != nil {
			_ = q.Close()
			if transferCtx.Err() != nil {
				return transferCtx.Err()
			}
			return fmt.Errorf("qtest memory write: %w", err)
		}
		// The qtest protocol permits asynchronous IRQ notifications. Limit
		// their number and line length to bound work and memory per request.
		ack := false
		for i := 0; i < 64; i++ {
			bytes, err := q.reader.ReadSlice('\n')
			line := string(bytes)
			if err != nil || len(line) > 1024 {
				_ = q.Close()
				if transferCtx.Err() != nil {
					return transferCtx.Err()
				}
				if err == nil {
					err = errors.New("oversized response")
				}
				return fmt.Errorf("qtest memory write response: %w", err)
			}
			fields := strings.Fields(line)
			if len(fields) == 1 && fields[0] == "OK" {
				ack = true
				break
			}
			if len(fields) == 3 && fields[0] == "IRQ" && (fields[1] == "raise" || fields[1] == "lower") {
				continue
			}
			_ = q.Close()
			return fmt.Errorf("invalid qtest memory write response %q", strings.TrimSpace(line))
		}
		if !ack {
			_ = q.Close()
			return errors.New("too many qtest notifications")
		}
		start = end
	}
	if !stop() {
		_ = q.Close()
		if err := transferCtx.Err(); err != nil {
			return err
		}
		return context.Canceled
	}
	return nil
}
