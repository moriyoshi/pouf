// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package vfiouser

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestTCGExternalDMACodeCoherency compares our descriptor-backed DMA with
// QEMU's documented qtest memory write. It is diagnostic: QEMU versions may
// gain automatic coherency for shared writes. No guest image is required.
func TestTCGExternalDMACodeCoherency(t *testing.T) {
	qemu := os.Getenv("POUF_TEST_TCG_DMA_QEMU")
	if qemu == "" {
		t.Skip("set POUF_TEST_TCG_DMA_QEMU to qemu-system-aarch64")
	}
	assembler, err := exec.LookPath("aarch64-linux-gnu-as")
	if err != nil {
		t.Fatal(err)
	}
	objcopy, err := exec.LookPath("aarch64-linux-gnu-objcopy")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	object, firmware := filepath.Join(dir, "guest.o"), filepath.Join(dir, "guest.bin")
	for _, cmd := range []*exec.Cmd{exec.Command(assembler, "-o", object, "testdata/tcg_dma_cache_aarch64.s"), exec.Command(objcopy, "-O", "binary", object, firmware)} {
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %v: %s", cmd.Args, err, out)
		}
	}
	for _, mode := range []string{"shared", "qtest"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			ramPath, serialPath, qtestPath := filepath.Join(dir, "ram"), filepath.Join(dir, "serial"), filepath.Join(dir, "qtest.sock")
			ram, err := os.OpenFile(ramPath, os.O_CREATE|os.O_RDWR, 0600)
			if err != nil {
				t.Fatal(err)
			}
			defer ram.Close()
			if err := ram.Truncate(128 << 20); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, qemu, "-machine", "virt,accel=tcg,memory-backend=ram", "-cpu", "cortex-a57", "-m", "128M", "-object", "memory-backend-file,id=ram,mem-path="+ramPath+",size=128M,share=on", "-bios", firmware, "-nographic", "-monitor", "none", "-serial", "file:"+serialPath, "-qtest", "unix:"+qtestPath+",server=on,wait=off")
			log, err := os.Create(filepath.Join(dir, "qemu.log"))
			if err != nil {
				t.Fatal(err)
			}
			defer log.Close()
			cmd.Stdout, cmd.Stderr = log, log
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			processExited := make(chan struct{})
			go func() { _ = cmd.Wait(); close(processExited) }()
			defer func() { cancel(); <-processExited }()
			waitSerial := func(n int) string {
				t.Helper()
				for ctx.Err() == nil {
					b, _ := os.ReadFile(serialPath)
					if len(b) >= n {
						return string(b)
					}
					time.Sleep(10 * time.Millisecond)
				}
				log.Sync()
				b, _ := os.ReadFile(log.Name())
				t.Fatalf("timed out waiting for serial %d: %s", n, b)
				return ""
			}
			if got := waitSerial(1); got != "1" {
				t.Fatalf("initial instruction: %q", got)
			}
			peer, _ := peerPair(t)
			space, err := NewDMASpace(ctx, peer, MaxDMATransfer)
			if err != nil {
				t.Fatal(err)
			}
			defer space.Close(context.Background())
			msg := dmaMapMessage(0x40000000, 128<<20, dmaReadable|dmaWritable|4)
			msg.FDs = []int{int(ram.Fd())}
			if err := space.Map(msg); err != nil {
				t.Fatal(err)
			}
			if mode == "shared" {
				if err := space.WriteGuest(0x40001000, []byte{0x40, 0x00, 0x80, 0x52}); err != nil {
					t.Fatal(err)
				}
				if err := space.WriteGuest(0x40002000, []byte{1, 0, 0, 0}); err != nil {
					t.Fatal(err)
				}
			} else {
				conn, err := net.DialTimeout("unix", qtestPath, 5*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				writer, err := NewQTestMemoryWriter(conn)
				if err != nil {
					t.Fatal(err)
				}
				defer writer.Close()
				guard, err := NewMediatedDMAGuard(space, writer, func(address uint64, _ int) (uint64, error) { return address, nil }, func() { _ = cmd.Process.Kill(); <-processExited })
				if err != nil {
					t.Fatal(err)
				}
				pattern := bytes.Repeat([]byte{0x00, 0x13, 0x7f, 0x80, 0xff}, 9000)
				if err := guard.WriteGuest(0x40008000, pattern); err != nil {
					t.Fatal(err)
				}
				observed := make([]byte, len(pattern))
				if _, err := ram.ReadAt(observed, 0x8000); err != nil || !bytes.Equal(observed, pattern) {
					t.Fatalf("multi-chunk QEMU memory write mismatch: %v", err)
				}
				for _, request := range []struct {
					address uint64
					data    []byte
				}{{0x40001000, []byte{0x40, 0x00, 0x80, 0x52}}, {0x40002000, []byte{1, 0, 0, 0}}} {
					if err := guard.WriteGuest(request.address, request.data); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := guard.Unmap(ctx, dmaUnmapMessage(0x40000000, 128<<20)); err != nil {
					t.Fatalf("idle DMA unmap: %v", err)
				}
			}
			got := waitSerial(2)
			if got != "11" && got != "12" {
				t.Fatalf("unexpected guest result %q", got)
			}
			if mode == "qtest" && got != "12" {
				t.Fatalf("QEMU-mediated write executed stale instruction: %q", got)
			}
			t.Logf("%s DMA: guest observed %q (second digit is the post-write instruction)", mode, got)
		})
	}
}

// TestTCGMediatedDMAUnmapStopsQEMU exercises the fail-stop mapping lifecycle
// with a real QEMU process. A proxy withholds an actual qtest acknowledgement;
// it does not claim that QEMU itself was blocked on a device request.
func TestTCGMediatedDMAUnmapStopsQEMU(t *testing.T) {
	qemu := os.Getenv("POUF_TEST_TCG_DMA_QEMU")
	if qemu == "" {
		t.Skip("set POUF_TEST_TCG_DMA_QEMU to qemu-system-aarch64")
	}
	dir := t.TempDir()
	ramPath, qtestPath := filepath.Join(dir, "ram"), filepath.Join(dir, "qtest.sock")
	ram, err := os.OpenFile(ramPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer ram.Close()
	if err := ram.Truncate(128 << 20); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, qemu, "-machine", "virt,accel=tcg,memory-backend=ram", "-cpu", "cortex-a57", "-m", "128M", "-object", "memory-backend-file,id=ram,mem-path="+ramPath+",size=128M,share=on", "-nodefaults", "-display", "none", "-monitor", "none", "-serial", "none", "-S", "-qtest", "unix:"+qtestPath+",server=on,wait=off")
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	processExited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(processExited) }()
	defer func() { _ = cmd.Process.Kill(); <-processExited }()
	var actual net.Conn
	for ctx.Err() == nil {
		actual, err = net.DialTimeout("unix", qtestPath, 200*time.Millisecond)
		if err == nil {
			break
		}
		select {
		case <-processExited:
			t.Fatalf("QEMU exited early: %s", output.String())
		case <-time.After(10 * time.Millisecond):
		}
	}
	if actual == nil {
		t.Fatalf("qtest unavailable: %v", err)
	}
	defer actual.Close()
	client, proxy := net.Pipe()
	defer proxy.Close()
	ack := make(chan error, 1)
	proxyRelease := make(chan struct{})
	defer close(proxyRelease)
	go func() {
		request, err := bufio.NewReader(proxy).ReadString('\n')
		if err == nil {
			_, err = io.WriteString(actual, request)
		}
		var reply string
		if err == nil {
			reply, err = bufio.NewReader(actual).ReadString('\n')
		}
		if err == nil && strings.TrimSpace(reply) != "OK" {
			err = fmt.Errorf("unexpected QEMU reply %q", reply)
		}
		ack <- err
		<-proxyRelease
	}()
	writer, err := NewQTestMemoryWriter(client)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	peer, _ := peerPair(t)
	space, err := NewDMASpace(ctx, peer, 4096)
	if err != nil {
		t.Fatal(err)
	}
	defer space.Close(context.Background())
	message := dmaMapMessage(0x40000000, 128<<20, dmaReadable|dmaWritable|4)
	message.FDs = []int{int(ram.Fd())}
	if err := space.Map(message); err != nil {
		t.Fatal(err)
	}
	stopRequested, permitStop := make(chan struct{}), make(chan struct{})
	var allowOnce sync.Once
	allowStop := func() { allowOnce.Do(func() { close(permitStop) }) }
	defer allowStop()
	guard, err := NewMediatedDMAGuard(space, writer, func(a uint64, _ int) (uint64, error) { return a, nil }, func() { close(stopRequested); <-permitStop; _ = cmd.Process.Kill(); <-processExited })
	if err != nil {
		t.Fatal(err)
	}
	writeDone := make(chan error, 1)
	go func() { writeDone <- guard.WriteGuest(0x40003000, []byte{1, 2, 3, 4}) }()
	select {
	case err := <-ack:
		if err != nil {
			t.Fatalf("QEMU qtest command: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("QEMU did not acknowledge write")
	}
	actualData := make([]byte, 4)
	if _, err := ram.ReadAt(actualData, 0x3000); err != nil || !bytes.Equal(actualData, []byte{1, 2, 3, 4}) {
		t.Fatalf("QEMU did not write guest RAM: %v %x", err, actualData)
	}
	unmapDone := make(chan error, 1)
	go func() {
		_, err := guard.Unmap(context.Background(), dmaUnmapMessage(0x40000000, 128<<20))
		unmapDone <- err
	}()
	select {
	case <-stopRequested:
	case <-ctx.Done():
		t.Fatal("QEMU stop not requested")
	}
	select {
	case <-processExited:
		t.Fatal("QEMU exited before test allowed stop")
	default:
	}
	select {
	case err := <-writeDone:
		t.Fatalf("write released before QEMU exit: %v", err)
	default:
	}
	select {
	case err := <-unmapDone:
		t.Fatalf("mapping released before QEMU exit: %v", err)
	default:
	}
	space.mu.Lock()
	leased := len(space.maps) == 1 && space.maps[0].users == 1
	space.mu.Unlock()
	if !leased {
		t.Fatal("mapping lease did not remain active while QEMU ran")
	}
	allowStop()
	select {
	case err := <-writeDone:
		if !errors.Is(err, ErrMediatedDMAStopped) {
			t.Fatalf("write: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("write failed to stop")
	}
	select {
	case err := <-unmapDone:
		if !errors.Is(err, ErrMediatedDMAStopped) {
			t.Fatalf("unmap: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("unmap failed to finish")
	}
	select {
	case <-processExited:
	default:
		t.Fatal("QEMU not reaped")
	}
	if space.IsShared(0x40000000) {
		t.Fatal("mapping remains after unmap")
	}
}
