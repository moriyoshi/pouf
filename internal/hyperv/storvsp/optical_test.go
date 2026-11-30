// SPDX-License-Identifier: MIT OR Apache-2.0

package storvsp

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestOpticalFileReadOnlyLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "disc.iso")
	contents := bytes.Repeat([]byte{0xa5}, 2*OpticalBlockSize)
	if err := os.WriteFile(path, contents, 0600); err != nil {
		t.Fatal(err)
	}
	f, err := OpenOpticalFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !f.ReadOnly() || f.Capacity() != int64(len(contents)) {
		t.Fatal("incorrect optical geometry")
	}
	buf := make([]byte, OpticalBlockSize)
	if n, err := f.ReadAt(buf, OpticalBlockSize); n != len(buf) || err != nil || !bytes.Equal(buf, contents[OpticalBlockSize:]) {
		t.Fatalf("read: %d %v", n, err)
	}
	if _, err := f.ReadAt(buf, int64(len(contents))); !errors.Is(err, io.EOF) {
		t.Fatalf("past end: %v", err)
	}
	if _, err := f.WriteAt(buf, 0); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("write: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ReadAt(buf, 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("read after close: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, contents) {
		t.Fatalf("source changed: %v", err)
	}
	if err := os.WriteFile(path, contents[:100], 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenOpticalFile(path); err == nil {
		t.Fatal("misaligned media accepted")
	}
}
