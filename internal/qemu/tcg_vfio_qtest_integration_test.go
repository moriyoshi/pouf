// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package qemu

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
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

	"pouf/internal/vfiouser"
)

// TestTCGVFIOQTestReentry observes whether a QEMU qtest memory write can
// complete while QEMU is servicing a guest vfio-user BAR access. It is a
// bounded diagnostic, not a production DMA implementation.
func TestTCGVFIOQTestReentry(t *testing.T) {
	qemu := os.Getenv("POUF_TEST_TCG_VFIO_QEMU")
	if qemu == "" {
		t.Skip("set POUF_TEST_TCG_VFIO_QEMU to a vfio-user-capable qemu-system-aarch64")
	}
	as, err := exec.LookPath("aarch64-linux-gnu-as")
	if err != nil {
		t.Fatal(err)
	}
	objcopy, err := exec.LookPath("aarch64-linux-gnu-objcopy")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	obj, bios := filepath.Join(dir, "guest.o"), filepath.Join(dir, "guest.bin")
	for _, cmd := range []*exec.Cmd{exec.Command(as, "-o", obj, "testdata/tcg_vfio_qtest_arm64.s"), exec.Command(objcopy, "-O", "binary", obj, bios)} {
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %v: %s", cmd.Args, err, out)
		}
	}
	for _, mode := range []string{"posted-write", "posted-then-read", "async-posted-then-read", "nonposted-write", "read"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			devicePath, monitorPath, qtestPath, serialPath := filepath.Join(dir, "dev.sock"), filepath.Join(dir, "qmp.sock"), filepath.Join(dir, "qt.sock"), filepath.Join(dir, "serial")
			listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: devicePath, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			type result struct {
				posted   bool
				response string
				err      error
			}
			outcome := make(chan result, 1)
			ready := make(chan struct{})
			serverDone := make(chan error, 1)
			var qt net.Conn
			var reader *bufio.Reader
			go func() {
				conn, err := listener.AcceptUnix()
				if err != nil {
					serverDone <- err
					return
				}
				peer, err := vfiouser.NewPeer(conn)
				if err != nil {
					conn.Close()
					serverDone <- err
					return
				}
				var once sync.Once
				callback := func(m vfiouser.Message) {
					if len(m.Data) < 16 || binary.LittleEndian.Uint64(m.Data) != 0x100 {
						return
					}
					call := func(posted bool) {
						<-ready
						if mode == "posted-then-read" || mode == "async-posted-then-read" {
							time.Sleep(100 * time.Millisecond)
						}
						_ = qt.SetDeadline(time.Now().Add(1500 * time.Millisecond))
						_, err := fmt.Fprintln(qt, "writel 0x40003000 0x12345678")
						var line string
						if err == nil {
							line, err = reader.ReadString('\n')
						}
						outcome <- result{posted, strings.TrimSpace(line), err}
					}
					if mode == "async-posted-then-read" {
						once.Do(func() { go call(m.Flags&0x10 != 0) })
						return
					}
					call(m.Flags&0x10 != 0)
				}
				serverDone <- serveVFIOEnumeration(ctx, peer, nil, make(chan vfioInterrupt, 2), false, true, nil, nil, nil, nil, callback)
			}()
			device := map[string]any{"driver": "vfio-user-pci", "socket": map[string]string{"type": "unix", "path": devicePath}}
			if mode == "nonposted-write" {
				device["x-no-posted-writes"] = true
			}
			devJSON, _ := json.Marshal(device)
			cmd := exec.CommandContext(ctx, qemu, "-machine", "virt,accel=tcg,memory-backend=ram", "-cpu", "cortex-a57", "-m", "128M", "-object", "memory-backend-memfd,id=ram,size=128M,share=on", "-bios", bios, "-nodefaults", "-display", "none", "-serial", "file:"+serialPath, "-device", string(devJSON), "-qmp", "unix:"+monitorPath+",server=on,wait=off", "-qtest", "unix:"+qtestPath+",server=on,wait=off")
			output := &vfioTestOutput{}
			cmd.Stdout, cmd.Stderr = output, output
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			defer func() { cancel(); <-done }()
			var monitor *QMP
			for ctx.Err() == nil {
				monitor, err = OpenQMP(ctx, monitorPath, io.Discard)
				if err == nil {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			if monitor == nil {
				t.Fatalf("QMP: %v: %s", err, output.String())
			}
			defer monitor.Close()
			pci, err := monitor.Execute(ctx, "query-pci")
			if err != nil {
				t.Fatal(err)
			}
			var buses []struct {
				Devices []struct {
					Bus, Slot, Function uint32
					ID                  struct{ Vendor, Device uint16 } `json:"id"`
				} `json:"devices"`
			}
			if err := json.Unmarshal(pci, &buses); err != nil {
				t.Fatal(err)
			}
			var addr uint64
			for _, bus := range buses {
				for _, d := range bus.Devices {
					if d.ID.Vendor == 0x1b36 && d.ID.Device == 0xf00d {
						addr = 0x4010000004 + uint64(d.Bus)<<20 + uint64(d.Slot)<<15 + uint64(d.Function)<<12
					}
				}
			}
			if addr == 0 {
				t.Fatalf("PCI device missing: %s", pci)
			}
			qt, err = net.DialTimeout("unix", qtestPath, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer qt.Close()
			reader = bufio.NewReader(qt)
			_ = qt.SetDeadline(time.Now().Add(5 * time.Second))
			qcommand := func(s string) {
				t.Helper()
				if _, err := fmt.Fprintln(qt, s); err != nil {
					t.Fatal(err)
				}
				line, err := reader.ReadString('\n')
				if err != nil || !strings.HasPrefix(line, "OK") {
					t.Fatalf("qtest %q: %q %v", s, line, err)
				}
			}
			qcommand(fmt.Sprintf("writel %#x 0x10000000", addr+12))
			qcommand(fmt.Sprintf("writew %#x 0x6", addr))
			for ctx.Err() == nil {
				b, _ := os.ReadFile(serialPath)
				if strings.Contains(string(b), "R") {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if ctx.Err() != nil {
				t.Fatalf("guest did not start: %s", output.String())
			}
			trigger := 1
			if mode == "read" {
				trigger = 2
			} else if mode == "posted-then-read" || mode == "async-posted-then-read" {
				trigger = 3
			}
			qcommand(fmt.Sprintf("writel 0x40002000 %d", trigger))
			close(ready)
			var got result
			select {
			case got = <-outcome:
			case <-ctx.Done():
				t.Fatalf("no BAR access: %s", output.String())
			}
			t.Logf("%s: posted=%v qtest response=%q error=%v", mode, got.posted, got.response, got.err)
			if mode == "async-posted-then-read" && (!got.posted || got.err != nil || got.response != "OK") {
				t.Fatalf("asynchronous qtest write did not complete after the posted write: %+v", got)
			}
			if got.err != nil {
				netErr, ok := got.err.(net.Error)
				if !ok || !netErr.Timeout() {
					t.Fatalf("unexpected qtest error: %v", got.err)
				}
			}
			if got.err == nil && got.response != "OK" {
				t.Fatalf("unexpected qtest response %q", got.response)
			}
			for ctx.Err() == nil {
				b, _ := os.ReadFile(serialPath)
				if strings.Contains(string(b), "D") {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Fatalf("guest did not finish BAR operation: %s", output.String())
		})
	}
}
