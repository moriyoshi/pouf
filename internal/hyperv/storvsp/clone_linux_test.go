// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package storvsp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
	"pouf/internal/image"
)

func TestRawCloneFallbackAndFailureCleanup(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "source")
	if err := os.WriteFile(source, []byte("source data"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		err  error
		want error
	}{
		{"unsupported", unix.EOPNOTSUPP, nil},
		{"cross-device", unix.EXDEV, nil},
		{"io failure", unix.EIO, unix.EIO},
		{"disk full", unix.ENOSPC, unix.ENOSPC},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dest := filepath.Join(dir, tc.name)
			cloned, err := cloneRawWith(source, dest, func(dst, _ *os.File) error {
				if _, e := dst.Write([]byte("partial")); e != nil {
					return e
				}
				return tc.err
			})
			if cloned || !errors.Is(err, tc.want) {
				t.Fatalf("clone=%t error=%v, want %v", cloned, err, tc.want)
			}
			if _, err := os.Stat(dest); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("partial destination remains: %v", err)
			}
		})
	}
	dest := filepath.Join(dir, "existing")
	if err := os.WriteFile(dest, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := cloneRawWith(source, dest, func(_, _ *os.File) error { t.Fatal("existing destination reached clone"); return nil }); !errors.Is(err, os.ErrExist) {
		t.Fatalf("existing destination accepted: %v", err)
	}
}

func TestRawClonePreservesSourceOnWrite(t *testing.T) {
	dir := t.TempDir()
	source, dest := filepath.Join(dir, "source"), filepath.Join(dir, "clone")
	original := bytes.Repeat([]byte("test"), 1024)
	if err := os.WriteFile(source, original, 0600); err != nil {
		t.Fatal(err)
	}
	cloned, err := cloneRawDisk(source, dest)
	if err != nil {
		t.Fatal(err)
	}
	if !cloned {
		if _, err := os.Stat(dest); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unsupported clone left a destination: %v", err)
		}
		t.Skip("filesystem does not support copy-on-write cloning")
	}
	f, err := os.OpenFile(dest, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := f.WriteAt([]byte("changed"), 0)
	if err := errors.Join(writeErr, f.Close()); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(source)
	if err != nil || !bytes.Equal(got, original) {
		t.Fatalf("source changed: %v", err)
	}
	clonedData, err := os.ReadFile(dest)
	if err != nil || bytes.Equal(clonedData, original) {
		t.Fatalf("clone write did not persist: %v", err)
	}
}

func TestRawCloneHelperSuccess(t *testing.T) {
	dir := t.TempDir()
	source, dest := filepath.Join(dir, "source"), filepath.Join(dir, "clone")
	if err := os.WriteFile(source, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	cloned, err := cloneRawWith(source, dest, func(dst, src *os.File) error {
		_, err := io.Copy(dst, src)
		return err
	})
	if !cloned || err != nil {
		t.Fatalf("clone=%t error=%v", cloned, err)
	}
	data, err := os.ReadFile(dest)
	if err != nil || string(data) != "test" {
		t.Fatalf("destination=%q error=%v", data, err)
	}
}

func TestPreparedClonePadsAndIsolatesRawImage(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img is unavailable")
	}
	dir := t.TempDir()
	source := filepath.Join(dir, "source.raw")
	original := bytes.Repeat([]byte{0x5a}, 1234)
	if err := os.WriteFile(source, original, 0600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	info, err := image.Inspect(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	// Use a private byte copy to exercise the selected-clone branch on hosts
	// without reflink support; the separate native test checks actual cloning.
	clone := func(src, dst string) (bool, error) {
		return cloneRawWith(src, dst, func(out, in *os.File) error {
			_, err := io.Copy(out, in)
			return err
		})
	}
	disk, err := prepareRawDisk(ctx, info, dir, clone)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = disk.Close() })
	lease, err := disk.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	data := make([]byte, info.VirtualSize)
	if _, err := lease.ReadAt(data, 0); err != nil || !bytes.Equal(data[:len(original)], original) || !bytes.Equal(data[len(original):], make([]byte, len(data)-len(original))) {
		t.Fatalf("cloned disk is not zero padded: %v", err)
	}
	if _, err := lease.WriteAt([]byte("modified"), 0); err != nil {
		t.Fatal(err)
	}
	if err := disk.VerifySource(ctx); err != nil {
		t.Fatal(err)
	}
}
