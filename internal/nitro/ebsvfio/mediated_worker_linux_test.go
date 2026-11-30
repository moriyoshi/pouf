// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package ebsvfio

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"pouf/internal/nitro/nvme"
	"pouf/internal/vfiouser"
)

// This adapter is used only by the controlled experiment. Transport reset,
// synchronous register visibility, IRQ reset ordering and failure handling
// remain unresolved, so the production endpoint does not construct it.
type testWorkerRegisters struct {
	*nvme.RegisterWorker
	onReset func()
}

func (*testWorkerRegisters) Reset()            { panic("experimental worker reset is not implemented") }
func (*testWorkerRegisters) deferredIRQReset() {}
func (r *testWorkerRegisters) TryReset() error { return r.RegisterWorker.TryReset(r.onReset) }

type testMediatedMemory struct {
	space *vfiouser.DMASpace
	guard *vfiouser.MediatedDMAGuard
}

func (m testMediatedMemory) ReadGuest(a uint64, b []byte) error  { return m.space.ReadGuest(a, b) }
func (m testMediatedMemory) WriteGuest(a uint64, b []byte) error { return m.guard.WriteGuest(a, b) }

func TestMediatedWorkerIdentifyAndRegisterHandler(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fds[0]), "dma-peer")
	conn, err := net.FileConn(file)
	file.Close()
	if err != nil {
		unix.Close(fds[1])
		t.Fatal(err)
	}
	peer, err := vfiouser.NewPeer(conn.(*net.UnixConn))
	if err != nil {
		conn.Close()
		unix.Close(fds[1])
		t.Fatal(err)
	}
	defer peer.Close()
	defer unix.Close(fds[1])
	space, err := vfiouser.NewDMASpace(context.Background(), peer, vfiouser.MaxDMATransfer)
	if err != nil {
		t.Fatal(err)
	}
	defer space.Close(context.Background())
	fd, err := unix.MemfdCreate("pouf-nvme-mediated-test", unix.MFD_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if err := unix.Ftruncate(fd, 0x10000); err != nil {
		t.Fatal(err)
	}
	mapData := make([]byte, 32)
	binary.LittleEndian.PutUint32(mapData, 32)
	binary.LittleEndian.PutUint32(mapData[4:], 7)
	binary.LittleEndian.PutUint64(mapData[16:], 0x1000)
	binary.LittleEndian.PutUint64(mapData[24:], 0x8000)
	if err := space.Map(vfiouser.Message{Data: mapData, FDs: []int{fd}}); err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	defer server.Close()
	writer, err := vfiouser.NewQTestMemoryWriter(client)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	var stopped atomic.Bool
	guard, err := vfiouser.NewMediatedDMAGuard(space, writer, func(a uint64, _ int) (uint64, error) { return a, nil }, func() { stopped.Store(true) })
	if err != nil {
		t.Fatal(err)
	}
	first, release := make(chan struct{}), make(chan struct{})
	serverDone := make(chan error, 1)
	go func() {
		reader := bufio.NewReader(server)
		count := 0
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
					serverDone <- nil
				} else {
					serverDone <- err
				}
				return
			}
			f := strings.Fields(line)
			if len(f) != 4 || f[0] != "b64write" {
				serverDone <- fmt.Errorf("invalid qtest request %q", line)
				return
			}
			addr, err := strconv.ParseUint(f[1], 0, 64)
			if err != nil {
				serverDone <- err
				return
			}
			size, err := strconv.Atoi(f[2])
			if err != nil {
				serverDone <- err
				return
			}
			payload, err := base64.StdEncoding.DecodeString(f[3])
			if err != nil || len(payload) != size || addr < 0x1000 || addr-0x1000+uint64(size) > 0x8000 {
				serverDone <- errors.New("invalid qtest payload")
				return
			}
			if n, err := unix.Pwrite(fd, payload, int64(addr-0x1000)); err != nil || n != len(payload) {
				serverDone <- fmt.Errorf("DMA write: %d %v", n, err)
				return
			}
			if count == 0 {
				close(first)
				<-release
			}
			count++
			if _, err := io.WriteString(server, "OK\n"); err != nil {
				serverDone <- err
				return
			}
		}
	}()
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()
	disk, err := os.CreateTemp(t.TempDir(), "disk-*.raw")
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	if err := disk.Truncate(1 << 20); err != nil {
		t.Fatal(err)
	}
	irq, err := vfiouser.NewIRQRelay(2, vectorCount)
	if err != nil {
		t.Fatal(err)
	}
	defer irq.Close()
	event, err := unix.Eventfd(0, unix.EFD_CLOEXEC|unix.EFD_NONBLOCK)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(event)
	irqRequest := make([]byte, 20)
	for i, v := range []uint32{20, 0x24, 2, 0, 1} {
		binary.LittleEndian.PutUint32(irqRequest[i*4:], v)
	}
	if err := irq.Configure(vfiouser.Message{Data: irqRequest, FDs: []int{event}}); err != nil {
		t.Fatal(err)
	}
	identity := nvme.Identity{Provider: nvme.GCE, DeviceName: "boot-disk", CapacityBytes: 1 << 20, BlockSize: 512}
	regs, err := nvme.NewRegistersWithBackendVectors(testMediatedMemory{space, guard}, identity, disk, vectorCount, irq.Signal)
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range []struct {
		off   uint32
		width int
		value uint64
	}{{nvme.RegAQA, 4, 1<<16 | 1}, {nvme.RegASQ, 8, 0x1000}, {nvme.RegACQ, 8, 0x2000}, {nvme.RegCC, 4, 4<<20 | 6<<16 | 1}} {
		if err := regs.Write(op.off, op.width, op.value); err != nil {
			t.Fatal(err)
		}
	}
	command := make([]byte, 64)
	command[0] = 6
	binary.LittleEndian.PutUint16(command[2:], 7)
	binary.LittleEndian.PutUint64(command[24:], 0x3000)
	binary.LittleEndian.PutUint32(command[40:], 1)
	if n, err := unix.Pwrite(fd, command, 0); err != nil || n != len(command) {
		t.Fatalf("queue setup: %d %v", n, err)
	}
	lastCC := uint64(4<<20 | 6<<16 | 1)
	worker, err := nvme.NewRegisterWorker(regs, 8, func(offset uint32, width int, value uint64) {
		if offset == nvme.RegCC && width == 4 {
			if lastCC&1 != 0 && value&1 == 0 {
				irq.ResetPending()
			}
			lastCC = value
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if !released {
			close(release)
			released = true
		}
		_ = worker.Close(context.Background())
	}()
	d := device{space: space, regs: &testWorkerRegisters{RegisterWorker: worker, onReset: func() { lastCC = 0 }}, irq: irq}
	write := func(offset uint64, value uint32) {
		t.Helper()
		b := make([]byte, 4)
		binary.LittleEndian.PutUint32(b, value)
		_, code, fatal := d.handle(context.Background(), request(10, 0, offset, 4, b))
		if code != 0 || fatal != nil {
			t.Fatalf("register write %#x: %d %v", offset, code, fatal)
		}
	}
	write(nvme.RegAdminSQTail, 1)
	select {
	case <-first:
	case <-time.After(time.Second):
		t.Fatal("identify did not reach mediated DMA")
	}
	_, code, fatal := handleMediatedUnmap(context.Background(), guard, vfiouser.Message{Command: 3, Data: make([]byte, 23)})
	if code != uint32(unix.EINVAL) || fatal != nil {
		t.Fatalf("invalid unmap: %d %v", code, fatal)
	}
	missing := make([]byte, 24)
	binary.LittleEndian.PutUint32(missing, 24)
	binary.LittleEndian.PutUint64(missing[8:], 0x10000)
	binary.LittleEndian.PutUint64(missing[16:], 4096)
	_, code, fatal = handleMediatedUnmap(context.Background(), guard, vfiouser.Message{Command: 3, Data: missing})
	if code != uint32(unix.ENOENT) || fatal != nil || stopped.Load() {
		t.Fatalf("missing unmap: %d %v stopped=%v", code, fatal, stopped.Load())
	}
	// A transport must fail-stop on this error, not acknowledge a reset
	// while the prior command can still write guest memory.
	if _, _, fatal := d.handle(context.Background(), vfiouser.Message{Command: 13}); !errors.Is(fatal, nvme.ErrRegisterWorkerBusy) {
		t.Fatalf("reset while DMA pending: %v", fatal)
	}
	reply, code, fatal := d.handle(context.Background(), request(9, 0, nvme.RegCSTS, 4, nil))
	if code != 0 || fatal != nil || binary.LittleEndian.Uint32(reply[16:]) != 1 {
		t.Fatalf("status while DMA pending: %x %d %v", reply, code, fatal)
	}
	write(nvme.RegINTMS, 1)
	if err := irq.Signal(8); err != nil {
		t.Fatal(err)
	}
	write(nvme.RegCC, 0)
	var pending [2]byte
	irq.OverlayPending(pending[:], 0x800, 0x800)
	if binary.LittleEndian.Uint16(pending[:])&(1<<8) == 0 {
		t.Fatal("controller disable cleared pending IRQ before earlier DMA finished")
	}
	var eventData [8]byte
	if _, err := unix.Read(event, eventData[:]); !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("interrupt before completion: %v", err)
	}
	close(release)
	released = true
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := worker.WaitIdle(ctx); err != nil {
		t.Fatal(err)
	}
	clear(pending[:])
	irq.OverlayPending(pending[:], 0x800, 0x800)
	if binary.LittleEndian.Uint16(pending[:]) != 0 {
		t.Fatalf("controller disable retained pending IRQs: %x", pending)
	}
	if n, err := unix.Read(event, eventData[:]); err != nil || n != 8 || binary.NativeEndian.Uint64(eventData[:]) != 1 {
		t.Fatalf("completion interrupt: %d %x %v", n, eventData, err)
	}
	ctrl := make([]byte, 4096)
	if n, err := unix.Pread(fd, ctrl, 0x2000); err != nil || n != len(ctrl) {
		t.Fatalf("identify read: %d %v", n, err)
	}
	if binary.LittleEndian.Uint16(ctrl) != 0x1ae0 || strings.TrimSpace(string(ctrl[24:64])) != "nvme_card-pd" {
		t.Fatalf("GCE identify: %x %q", ctrl[:4], ctrl[24:64])
	}
	completion := make([]byte, 16)
	if n, err := unix.Pread(fd, completion, 0x1000); err != nil || n != 16 {
		t.Fatalf("completion read: %d %v", n, err)
	}
	if binary.LittleEndian.Uint16(completion[12:]) != 7 || binary.LittleEndian.Uint16(completion[14:]) != 1 {
		t.Fatalf("completion: %x", completion)
	}
	if _, code, fatal := d.handle(context.Background(), vfiouser.Message{Command: 13}); code != 0 || fatal != nil {
		t.Fatalf("idle transport reset: errno=%d error=%v", code, fatal)
	}
	if stopped.Load() {
		t.Fatal("guest stop called on successful operation")
	}
	if err := worker.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	select {
	case err := <-serverDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("qtest fixture did not stop")
	}
}
