// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package ebsvfio

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"pouf/internal/nitro/nvme"
	"pouf/internal/vfiouser"
)

func mediatedProtocolPeers(t *testing.T) (*vfiouser.Peer, *vfiouser.Peer) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	var peers [2]*vfiouser.Peer
	for i, fd := range fds {
		f := os.NewFile(uintptr(fd), "mediated-protocol")
		conn, err := net.FileConn(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		peers[i], err = vfiouser.NewPeer(conn.(*net.UnixConn))
		if err != nil {
			conn.Close()
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = peers[i].Close() })
	}
	return peers[0], peers[1]
}

func TestServeMediatedResetAndDisconnect(t *testing.T) {
	for _, failWrite := range []bool{false, true} {
		t.Run(map[bool]string{false: "clean-disconnect", true: "asynchronous-failure"}[failWrite], func(t *testing.T) {
			server, client := mediatedProtocolPeers(t)
			qclient, qserver := net.Pipe()
			defer qserver.Close()
			writer, err := vfiouser.NewQTestMemoryWriter(qclient)
			if err != nil {
				t.Fatal(err)
			}
			disk, err := os.CreateTemp(t.TempDir(), "disk")
			if err != nil {
				t.Fatal(err)
			}
			defer disk.Close()
			if err := disk.Truncate(1 << 20); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			var stops, resets atomic.Int32
			stats := make(chan nvme.RegisterWorkerStats, 1)
			identity := nvme.Identity{Provider: nvme.GCE, DeviceName: "boot-disk", CapacityBytes: 1 << 20, BlockSize: 512}
			done := make(chan error, 1)
			go func() {
				done <- ServeMediated(ctx, server, disk, identity, MediatedOptions{Writer: writer, Translate: func(a uint64, _ int) (uint64, error) { return a, nil }, StopGuest: func() { stops.Add(1) }, OnTransportReset: func() { resets.Add(1) }, OnWorkerStopped: func(s nvme.RegisterWorkerStats) { stats <- s }})
			}()
			body := make([]byte, 4)
			body = append(body, []byte(`{"capabilities":{"max_dma_maps":4096}}`)...)
			body = append(body, 0)
			reply, err := client.Call(ctx, 1, body)
			if err != nil {
				t.Fatal(err)
			}
			reply.CloseFDs()
			reply, err = client.Call(ctx, 3, make([]byte, 23))
			reply.CloseFDs()
			if !errors.Is(err, unix.EINVAL) {
				t.Fatalf("invalid unmap reply: %v", err)
			}
			missing := make([]byte, 24)
			binary.LittleEndian.PutUint32(missing, 24)
			binary.LittleEndian.PutUint64(missing[8:], 0x9000)
			binary.LittleEndian.PutUint64(missing[16:], 4096)
			reply, err = client.Call(ctx, 3, missing)
			reply.CloseFDs()
			if !errors.Is(err, unix.ENOENT) || stops.Load() != 0 {
				t.Fatalf("missing unmap reply: %v stops=%d", err, stops.Load())
			}
			reply, err = client.Call(ctx, 13, nil)
			if err != nil {
				t.Fatal(err)
			}
			reply.CloseFDs()
			if resets.Load() != 1 {
				t.Fatalf("reset observer: %d", resets.Load())
			}
			if failWrite {
				// This aligned doorbell is accepted into the worker but fails
				// asynchronously because the controller is disabled.
				m := request(10, 0, nvme.RegAdminSQTail, 4, []byte{1, 0, 0, 0})
				reply, err = client.Call(ctx, m.Command, m.Data)
				reply.CloseFDs()
				if err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, vfiouser.ErrClosed) {
					t.Logf("client observed failure during reply: %v", err)
				}
			} else {
				_ = client.Close()
			}
			select {
			case err := <-done:
				if failWrite && !errors.Is(err, nvme.ErrRegister) {
					t.Fatalf("worker failure: %v", err)
				}
				if !failWrite && err != nil {
					t.Fatalf("clean disconnect: %v", err)
				}
			case <-ctx.Done():
				t.Fatal("endpoint did not stop")
			}
			if stops.Load() != 1 {
				t.Fatalf("stop callback count: %d", stops.Load())
			}
			select {
			case s := <-stats:
				if s.QueueCapacity != 4096 || s.QueueFull != 0 || failWrite && s.PeakPending != 1 {
					t.Fatalf("worker statistics: %+v", s)
				}
			default:
				t.Fatal("missing worker statistics")
			}
			if err := writer.WriteGuest(context.Background(), 0x1000, []byte{1}); !errors.Is(err, vfiouser.ErrClosed) {
				t.Fatalf("writer remained usable: %v", err)
			}
		})
	}
}
