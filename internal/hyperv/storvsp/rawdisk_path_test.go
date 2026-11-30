// SPDX-License-Identifier: MIT OR Apache-2.0

package storvsp

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRawDiskExternalPathLease(t *testing.T) {
	disk, err := NewEmptyRawDisk(t.TempDir(), 4096)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := disk.LeasePath()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(lease.Path()); err != nil {
		t.Fatal(err)
	}
	if got := lease.DiscardSupported(); got != disk.discard {
		t.Fatalf("lease discard support %v differs from the filesystem probe %v", got, disk.discard)
	}
	if _, err := disk.Open(); err == nil {
		t.Fatal("concurrent backend lease accepted")
	}
	if _, err := disk.LeasePath(); err == nil {
		t.Fatal("concurrent external lease accepted")
	}
	if err := disk.Close(); err == nil {
		t.Fatal("closed disk with active external lease")
	}
	if err := disk.Sync(); err == nil {
		t.Fatal("synced disk with active external lease")
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	if lease.DiscardSupported() {
		t.Fatal("closed lease advertised discard")
	}
	if err := disk.Sync(); err != nil {
		t.Fatalf("sync after lease: %v", err)
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	if err := disk.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := disk.LeasePath(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed disk lease: %v", err)
	}
	if err := disk.Sync(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed disk sync: %v", err)
	}
}

func TestTransferPrivateDiskAfterLease(t *testing.T) {
	disk, err := NewEmptyRawDisk(t.TempDir(), 4096)
	if err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(t.TempDir(), "snapshot.raw")
	lease, err := disk.Open()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lease.WriteAt([]byte("pouf"), 0); err != nil {
		t.Fatal(err)
	}
	if err := disk.Transfer(destination); err == nil {
		t.Fatal("transferred an active lease")
	}
	if err := lease.Close(); err != nil {
		t.Fatal(err)
	}
	if err := disk.Transfer(destination); err != nil {
		t.Fatal(err)
	}
	if err := disk.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(destination)
	if err != nil || string(data[:4]) != "pouf" {
		t.Fatalf("snapshot: %v", err)
	}
}

func TestRawDiskGrowRequiresNoLease(t *testing.T) {
	disk, err := NewEmptyRawDisk(t.TempDir(), 4096)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	for _, n := range []int64{0, 3584, 8193} {
		if err := disk.Grow(n); err == nil {
			t.Fatalf("accepted size %d", n)
		}
	}
	if err := disk.Grow(8192); err != nil {
		t.Fatal(err)
	}
	backend, err := disk.Open()
	if err != nil {
		t.Fatal(err)
	}
	if backend.Capacity() != 8192 {
		t.Fatalf("capacity = %d", backend.Capacity())
	}
	if err := disk.Grow(16384); err == nil {
		t.Fatal("grew leased disk")
	}
	buf := make([]byte, 512)
	if n, err := backend.ReadAt(buf, 4096); err != nil || n != len(buf) {
		t.Fatalf("read extension: %d %v", n, err)
	}
	for _, b := range buf {
		if b != 0 {
			t.Fatal("extension not zero-filled")
		}
	}
	if err := backend.Close(); err != nil {
		t.Fatal(err)
	}
	pathLease, err := disk.LeasePath()
	if err != nil {
		t.Fatal(err)
	}
	if err := disk.Grow(16384); err == nil {
		t.Fatal("grew externally leased disk")
	}
	if err := pathLease.Close(); err != nil {
		t.Fatal(err)
	}
	if err := disk.Close(); err != nil {
		t.Fatal(err)
	}
	if err := disk.Grow(16384); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed disk: %v", err)
	}
}
