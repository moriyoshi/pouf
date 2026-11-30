// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package gvnicvfio

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"pouf/internal/gce/gvnic"
	"pouf/internal/vfiouser"
)

func mediatedPeers(t *testing.T) (*vfiouser.Peer, *vfiouser.Peer) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	var peers [2]*vfiouser.Peer
	for i, fd := range fds {
		f := os.NewFile(uintptr(fd), "gvnic-mediated")
		c, err := net.FileConn(f)
		_ = f.Close()
		if err != nil {
			t.Fatal(err)
		}
		peers[i], err = vfiouser.NewPeer(c.(*net.UnixConn))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = peers[i].Close() })
	}
	return peers[0], peers[1]
}

func TestMediatedEndpointDisconnectAndAsyncFailure(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "disconnect", true: "async-failure"}[fail], func(t *testing.T) {
			server, client := mediatedPeers(t)
			qclient, qserver := net.Pipe()
			defer qserver.Close()
			writer, err := vfiouser.NewQTestMemoryWriter(qclient)
			if err != nil {
				t.Fatal(err)
			}
			netdevice, nettest := net.Pipe()
			defer nettest.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			var stops atomic.Int32
			done := make(chan error, 1)
			go func() {
				done <- ServeNetworkMediated(ctx, server, [6]byte{2, 0, 0, 0, 0, 1}, netdevice, 3, MediatedOptions{Writer: writer, Translate: func(a uint64, _ int) (uint64, error) { return a, nil }, StopGuest: func() { stops.Add(1) }})
			}()
			body := append(make([]byte, 4), []byte(`{"capabilities":{"max_dma_maps":4096}}`)...)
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
			if fail {
				// An admin doorbell with no active admin queue is structurally valid but
				// fails asynchronously in the controller.
				m := request(10, 0, gvnic.RegAdminDoorbell, 4, 0, 0, 0, 1)
				reply, err = client.Call(ctx, m.Command, m.Data)
				reply.CloseFDs()
				if err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, vfiouser.ErrClosed) {
					t.Logf("client observed failure: %v", err)
				}
			} else {
				_ = client.Close()
			}
			select {
			case err := <-done:
				if fail && !errors.Is(err, gvnic.ErrRegister) {
					t.Fatalf("async failure: %v", err)
				}
				if !fail && err != nil {
					t.Fatalf("disconnect: %v", err)
				}
			case <-ctx.Done():
				t.Fatal("endpoint did not stop")
			}
			if stops.Load() != 1 {
				t.Fatalf("guest stop count: %d", stops.Load())
			}
			if err := writer.WriteGuest(context.Background(), 0x1000, []byte{1}); !errors.Is(err, vfiouser.ErrClosed) {
				t.Fatalf("writer not closed: %v", err)
			}
		})
	}
}

func TestMediatedControlUnmapStopsBeforeDMARelease(t *testing.T) {
	peer, _ := mediatedPeers(t)
	space, err := vfiouser.NewDMASpace(context.Background(), peer, vfiouser.MaxDMATransfer)
	if err != nil {
		t.Fatal(err)
	}
	defer space.Close(context.Background())
	fd, err := unix.MemfdCreate("gvnic-mediated-test", unix.MFD_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Ftruncate(fd, 0x5000); err != nil {
		t.Fatal(err)
	}
	mapping := make([]byte, 32)
	binary.LittleEndian.PutUint32(mapping, 32)
	binary.LittleEndian.PutUint32(mapping[4:], 7)
	binary.LittleEndian.PutUint64(mapping[24:], 0x5000)
	if err := space.Map(vfiouser.Message{Data: mapping, FDs: []int{fd}}); err != nil {
		t.Fatal(err)
	}
	command := make([]byte, 64)
	binary.BigEndian.PutUint32(command, 1)
	binary.BigEndian.PutUint64(command[8:], 0x3000)
	binary.BigEndian.PutUint32(command[16:], 1)
	binary.BigEndian.PutUint32(command[20:], 40)
	if _, err := unix.Pwrite(fd, command, 0x1000); err != nil {
		t.Fatal(err)
	}
	qc, qs := net.Pipe()
	defer qs.Close()
	writer, err := vfiouser.NewQTestMemoryWriter(qc)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	stopped, permit := make(chan struct{}), make(chan struct{})
	guard, err := vfiouser.NewMediatedDMAGuard(space, writer, func(a uint64, _ int) (uint64, error) { return a, nil }, func() { close(stopped); <-permit })
	if err != nil {
		t.Fatal(err)
	}
	region, err := NewRegisterRegion(mediatedMemory{space, guard}, [6]byte{2})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = region.Handle(request(10, 0, gvnic.RegAdminPFN, 4, 0, 0, 0, 1)); err != nil {
		t.Fatal(err)
	}
	worker, err := newRegisterWorker(region, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close(context.Background())
	var config [256]byte
	var msix [4096]byte
	sent := make(chan struct{})
	go func() { _, _ = bufio.NewReader(qs).ReadString('\n'); close(sent) }()
	_, code, fatal := mediatedControlRequest(context.Background(), request(10, 0, gvnic.RegAdminDoorbell, 4, 0, 0, 0, 1), space, guard, worker, region, &config, nil, &msix, 0)
	if code != 0 || fatal != nil {
		t.Fatalf("doorbell: %d %v", code, fatal)
	}
	select {
	case <-sent:
	case <-time.After(time.Second):
		t.Fatal("missing mediated DMA")
	}
	_, code, fatal = mediatedControlRequest(context.Background(), vfiouser.Message{Command: 3, Data: make([]byte, 23)}, space, guard, worker, region, &config, nil, &msix, 0)
	if code != uint32(unix.EINVAL) || fatal != nil {
		t.Fatalf("invalid unmap: %d %v", code, fatal)
	}
	missing := make([]byte, 24)
	binary.LittleEndian.PutUint32(missing, 24)
	binary.LittleEndian.PutUint64(missing[8:], 0x9000)
	binary.LittleEndian.PutUint64(missing[16:], 4096)
	_, code, fatal = mediatedControlRequest(context.Background(), vfiouser.Message{Command: 3, Data: missing}, space, guard, worker, region, &config, nil, &msix, 0)
	if code != uint32(unix.ENOENT) || fatal != nil {
		t.Fatalf("missing unmap: %d %v", code, fatal)
	}
	select {
	case <-stopped:
		t.Fatal("rejected unmap stopped guest")
	default:
	}
	_, code, fatal = mediatedControlRequest(context.Background(), vfiouser.Message{Command: 13}, space, guard, worker, region, &config, nil, &msix, 0)
	if code != 0 || !errors.Is(fatal, errWorkerBusy) {
		t.Fatalf("busy reset: %d %v", code, fatal)
	}
	unmap := make([]byte, 24)
	binary.LittleEndian.PutUint32(unmap, 24)
	binary.LittleEndian.PutUint64(unmap[16:], 0x5000)
	done := make(chan error, 1)
	go func() {
		_, _, err := mediatedControlRequest(context.Background(), vfiouser.Message{Command: 3, Data: unmap}, space, guard, worker, region, &config, nil, &msix, 0)
		done <- err
	}()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("unmap did not stop guest")
	}
	select {
	case err := <-done:
		t.Fatalf("unmap finished before guest reaped: %v", err)
	default:
	}
	close(permit)
	select {
	case err := <-done:
		if !errors.Is(err, vfiouser.ErrMediatedDMAStopped) {
			t.Fatalf("unmap: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("unmap did not finish")
	}
	select {
	case <-worker.done:
	case <-time.After(time.Second):
		t.Fatal("worker did not report interrupted DMA")
	}
}
