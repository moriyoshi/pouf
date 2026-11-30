// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package qemu

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"pouf/internal/vfiouser"
)

func TestGCEMediatedEndpointCleanup(t *testing.T) {
	for _, connect := range []bool{false, true} {
		t.Run(map[bool]string{false: "before-start", true: "invalid-handshake"}[connect], func(t *testing.T) {
			dir := t.TempDir()
			disk := filepath.Join(dir, "disk.raw")
			f, err := os.Create(disk)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.Truncate(1 << 20); err != nil {
				t.Fatal(err)
			}
			f.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			var stops atomic.Int32
			endpoint, err := startGCENVMeMediated(ctx, dir, disk, "boot-disk", func() { stops.Add(1) })
			if err != nil {
				t.Fatal(err)
			}
			if connect {
				qt, err := net.DialTimeout("unix", filepath.Join(dir, "gce-nvme-qtest.sock"), time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer qt.Close()
				dc, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: filepath.Join(dir, "gce-nvme-vfio.sock"), Net: "unix"})
				if err != nil {
					t.Fatal(err)
				}
				peer, err := vfiouser.NewPeer(dc)
				if err != nil {
					dc.Close()
					t.Fatal(err)
				}
				defer peer.Close()
				reply, _ := peer.Call(ctx, 4, nil)
				reply.CloseFDs()
				select {
				case err := <-endpoint.Errors():
					if err == nil {
						t.Fatal("missing handshake error")
					}
				case <-ctx.Done():
					t.Fatal("no handshake failure")
				}
				if stops.Load() != 1 {
					t.Fatalf("guest stop count: %d", stops.Load())
				}
			}
			done := make(chan struct{})
			go func() { endpoint.Close(); close(done) }()
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("endpoint cleanup blocked")
			}
			if !connect && stops.Load() != 0 {
				t.Fatal("stopped a guest before any connection")
			}
		})
	}
}

func TestSharedMediatedEndpointsCloseBeforeGuestStart(t *testing.T) {
	dir := t.TempDir()
	disk := filepath.Join(dir, "disk.raw")
	f, err := os.Create(disk)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(1 << 20); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var stops atomic.Int32
	nvme, err := startGCENVMeMediated(ctx, dir, disk, "boot-disk", func() { stops.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	nic, err := startGVNICMediatedShared(ctx, dir, oneGuestNICAddr, 2, nvme, func() { stops.Add(1) })
	if err != nil {
		nvme.Close()
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "gvnic-qtest.sock")); !os.IsNotExist(err) {
		t.Fatalf("unexpected second qtest listener: %v", err)
	}
	done := make(chan struct{})
	go func() { nic.Close(); nvme.Close(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("shared endpoint cleanup blocked")
	}
	if stops.Load() != 0 {
		t.Fatalf("stopped guest before connection: %d", stops.Load())
	}
}

func TestSharedEC2MediatedEndpointsCloseBeforeGuestStart(t *testing.T) {
	dir := t.TempDir()
	disk := filepath.Join(dir, "disk.raw")
	f, err := os.Create(disk)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Truncate(1 << 20); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var stops atomic.Int32
	nvme, err := startEBSMediated(ctx, dir, disk, "vol-0123456789abcdef0", func() { stops.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	nic, err := startENAMediatedShared(ctx, dir, oneGuestNICAddr, nvme, func() { stops.Add(1) })
	if err != nil {
		nvme.Close()
		t.Fatal(err)
	}
	if _, err = os.Stat(filepath.Join(dir, "ena-qtest.sock")); !os.IsNotExist(err) {
		t.Fatalf("unexpected second qtest listener: %v", err)
	}
	done := make(chan struct{})
	go func() { nic.Close(); nvme.Close(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("shared EC2 cleanup blocked")
	}
	if stops.Load() != 0 {
		t.Fatalf("stopped guest before connection: %d", stops.Load())
	}
}
