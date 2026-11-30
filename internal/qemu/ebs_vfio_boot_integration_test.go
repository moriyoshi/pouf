// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package qemu

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pouf/internal/nitro/ebsvfio"
	"pouf/internal/nitro/nvme"
	"pouf/internal/vfiouser"
)

// observedDisk records completed reads initiated by the guest controller.
type observedDisk struct {
	*os.File
	reads atomic.Uint64
}

func (d *observedDisk) ReadAt(b []byte, offset int64) (int, error) {
	n, err := d.File.ReadAt(b, offset)
	if n > 0 {
		d.reads.Add(1)
	}
	return n, err
}

// A virtio root disk boots the guest while the separate experimental EBS disk
// exercises the real guest NVMe driver. This is not an EBS-root boot test.
func TestTCGVFIOUserEBSGuestController(t *testing.T) { testEBSGuest(t, false) }

func TestTCGVFIOUserEBSNetBSDIO(t *testing.T) { testEBSGuest(t, true) }

func testEBSGuest(t *testing.T, netbsd bool) {
	t.Helper()
	image, qemu, firmware := os.Getenv("POUF_EBS_GUEST_IMAGE"), os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE")
	if netbsd {
		image = os.Getenv("POUF_EBS_NETBSD_IMAGE")
	}
	if image == "" || qemu == "" || firmware == "" {
		t.Skip("set POUF_EBS_GUEST_IMAGE and QEMU/firmware paths")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	dir := t.TempDir()
	disk, err := os.Create(filepath.Join(dir, "ebs.raw"))
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	if err := disk.Truncate(8 << 20); err != nil {
		t.Fatal(err)
	}
	if netbsd {
		if _, err := disk.WriteAt([]byte("POUF_EBS_INITIAL"), 4*512); err != nil {
			t.Fatal(err)
		}
	}
	observed := &observedDisk{File: disk}
	path := filepath.Join(dir, "ebs.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverDone := make(chan error, 1)
	go func() {
		conn, err := listener.AcceptUnix()
		if err == nil {
			peer, e := vfiouser.NewPeer(conn)
			if e != nil {
				conn.Close()
				err = e
			} else {
				err = ebsvfio.Serve(ctx, peer, observed, nvme.Identity{VolumeID: "vol-0123456789abcdef0", DeviceName: "sda1", CapacityBytes: 8 << 20, BlockSize: 512})
			}
		}
		serverDone <- err
	}()
	device, _ := json.Marshal(map[string]any{"driver": "vfio-user-pci", "socket": map[string]string{"type": "unix", "path": path}})
	args := []string{"-machine", "q35,accel=tcg,memory-backend=pouf-mem", "-object", "memory-backend-memfd,id=pouf-mem,size=1G,share=on", "-cpu", "max", "-smp", "2", "-m", "1024", "-L", firmware, "-nodefaults", "-display", "none", "-monitor", "none", "-serial", "stdio", "-no-reboot", "-snapshot", "-drive", fmt.Sprintf("file=%s,format=raw,if=virtio", image), "-device", string(device)}
	launcher := qemu
	if netbsd && os.Getenv("POUF_EBS_NETBSD_BOOTSTRAP") == "1" {
		launcher, err = filepath.Abs("testdata/netbsd_boot_console.py")
		if err != nil {
			t.Fatal(err)
		}
		args = append(args, "-qmp", "unix:"+filepath.Join(dir, "qmp.sock")+",server=on,wait=off")
	}
	cmd := exec.CommandContext(ctx, launcher, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "POUF_BOOT_REAL_QEMU="+qemu)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output := &bootCapture{}
	cmd.Stdout = output
	cmd.Stderr = output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() { cancel(); <-done }()
	var loginAt time.Time
	var loginSent, testSent bool
	for ctx.Err() == nil {
		serial := output.String()
		if netbsd {
			if strings.Contains(serial, "login:") && !loginSent {
				if _, err := io.WriteString(stdin, "root\r"); err != nil {
					t.Fatal(err)
				}
				loginSent = true
			}
			if loginSent && strings.Contains(serial, "# ") && !testSent {
				// The virtio boot disk and EBS disk are separate. Resolve the
				// namespace by its parent device before touching any block node.
				line := `d=$(dmesg | sed -n 's/.*\(ld[0-9]*\) at nvme0.*/\1/p' | head -1); if [ -n "$d" ] && [ "$(dd if=/dev/r${d}d bs=512 skip=4 count=1 2>/dev/null | tr -d '\000')" = POUF_EBS_INITIAL ] && dd if=/dev/zero of=/dev/r${d}d bs=512 seek=4 count=1 2>/dev/null; then printf 'POUF_EBS_IO_%s\n' OK; else printf 'POUF_EBS_IO_%s\n' FAIL; fi` + "\r"
				if _, err := io.WriteString(stdin, line); err != nil {
					t.Fatal(err)
				}
				testSent = true
			}
			if strings.Contains(serial, "POUF_EBS_IO_FAIL") {
				t.Fatalf("NetBSD EBS I/O failed:\n%s", serial)
			}
			if strings.Contains(serial, "POUF_EBS_IO_OK") {
				buf := make([]byte, 512)
				if _, err := disk.ReadAt(buf, 4*512); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(buf, make([]byte, 512)) {
					t.Fatal("guest write missing from EBS backend")
				}
				t.Log("NetBSD read seeded data and wrote the disposable EBS namespace")
				return
			}
		} else if strings.Contains(serial, "login:") {
			if loginAt.IsZero() {
				loginAt = time.Now()
			}
			if time.Since(loginAt) > 8*time.Second {
				if strings.Contains(serial, "nvme nvme0:") && strings.Contains(serial, "default/read/poll queues") && observed.reads.Load() > 0 && !strings.Contains(serial, "Identify Descriptors failed") && !strings.Contains(serial, "vfio_region_read(") {
					t.Logf("guest reached login and initialized EBS NVMe I/O queues; observed namespace reads: %d", observed.reads.Load())
					return
				}
				var relevant []string
				for _, line := range strings.Split(serial, "\n") {
					lower := strings.ToLower(line)
					if strings.Contains(lower, "nvme") || strings.Contains(lower, "1d0f") || strings.Contains(lower, "vfio") {
						relevant = append(relevant, line)
					}
				}
				t.Fatalf("guest reached login but EBS driver attach or namespace read was not confirmed (reads=%d):\n%s", observed.reads.Load(), strings.Join(relevant, "\n"))
			}
		}
		select {
		case err := <-serverDone:
			serverDone <- err
			t.Fatalf("EBS endpoint stopped: %v\n%s", err, serial)
		case err := <-done:
			done <- err
			t.Fatalf("QEMU exited: %v\n%s", err, serial)
		case <-time.After(100 * time.Millisecond):
		}
	}
	t.Fatalf("guest attach timed out: %v\n%s", ctx.Err(), output.String())
}

// TestTCGVFIOUserEBSRootBoot attempts to boot a disposable copy of a raw
// UEFI disk through the experimental EBS endpoint. It requires explicit
// opt-in paths because it exercises guest writes and firmware-specific boot.
func TestTCGVFIOUserEBSRootBoot(t *testing.T) {
	image, qemu, firmware := os.Getenv("POUF_EBS_ROOT_IMAGE"), os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE")
	code, vars := os.Getenv("POUF_EBS_UEFI_CODE"), os.Getenv("POUF_EBS_UEFI_VARS")
	if image == "" || qemu == "" || firmware == "" || code == "" || vars == "" {
		t.Skip("set EBS root image, QEMU, firmware, and UEFI code/vars")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	dir := t.TempDir()
	copyFile := func(src, dst string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "cp", "--reflink=auto", "--sparse=always", "--", src, dst)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("copy %s: %v: %s", src, err, out)
		}
	}
	diskPath, varsPath := filepath.Join(dir, "disk.raw"), filepath.Join(dir, "vars.fd")
	copyFile(image, diskPath)
	copyFile(vars, varsPath)
	disk, err := os.OpenFile(diskPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	stat, err := disk.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if stat.Size() <= 0 || stat.Size()%512 != 0 {
		t.Fatal("invalid raw disk size")
	}
	observed := &observedDisk{File: disk}
	path := filepath.Join(dir, "ebs.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverDone := make(chan error, 1)
	var traceMu sync.Mutex
	var trace []ebsvfio.TraceEvent
	traceAccess := func(e ebsvfio.TraceEvent) {
		traceMu.Lock()
		defer traceMu.Unlock()
		if len(trace) < 2000 {
			trace = append(trace, e)
		}
	}
	traceSummary := func() string {
		traceMu.Lock()
		defer traceMu.Unlock()
		var lines []string
		for _, e := range trace {
			if e.Region == 0 || e.Region == ^uint32(0) || (e.Region == 7 && e.Command == 10) {
				lines = append(lines, fmt.Sprintf("cmd=%d region=%d offset=%#x width=%d value=%#x errno=%d", e.Command, e.Region, e.Offset, e.Width, e.Value, e.Errno))
			}
		}
		return strings.Join(lines, "\n")
	}
	go func() {
		conn, err := listener.AcceptUnix()
		if err == nil {
			peer, e := vfiouser.NewPeer(conn)
			if e != nil {
				conn.Close()
				err = e
			} else {
				err = ebsvfio.ServeWithTrace(ctx, peer, observed, nvme.Identity{VolumeID: "vol-0123456789abcdef0", DeviceName: "sda1", CapacityBytes: uint64(stat.Size()), BlockSize: 512}, traceAccess)
			}
		}
		serverDone <- err
	}()
	device, _ := json.Marshal(map[string]any{"driver": "vfio-user-pci", "socket": map[string]string{"type": "unix", "path": path}})
	args := []string{"-machine", "q35,accel=tcg,memory-backend=pouf-mem", "-object", "memory-backend-memfd,id=pouf-mem,size=1G,share=on", "-cpu", "max", "-smp", "2", "-m", "1024", "-L", firmware, "-nodefaults", "-display", "none", "-monitor", "none", "-serial", "stdio", "-no-reboot", "-drive", "if=pflash,format=raw,readonly=on,file=" + code, "-drive", "if=pflash,format=raw,file=" + varsPath, "-device", string(device)}
	netbsdConsole := os.Getenv("POUF_EBS_ROOT_NETBSD_BOOTSTRAP") == "1"
	qmpPath := filepath.Join(dir, "qmp.sock")
	if netbsdConsole {
		args = append(args, "-device", "VGA", "-qmp", "unix:"+qmpPath+",server=on,wait=off")
	}
	cmd := exec.CommandContext(ctx, qemu, args...)
	cmd.Dir = dir
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	output := &bootCapture{}
	cmd.Stdout = output
	cmd.Stderr = output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() { cancel(); <-done }()
	consoleConfigured := false
	for ctx.Err() == nil {
		serial := output.String()
		if netbsdConsole && !consoleConfigured && strings.Contains(serial, "Drop to boot prompt") {
			qmp, err := OpenQMP(ctx, qmpPath, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			key := func(k string) {
				t.Helper()
				_, err := qmp.ExecuteArgs(ctx, "send-key", map[string]any{"keys": []any{map[string]string{"type": "qcode", "data": k}}, "hold-time": 40})
				if err != nil {
					t.Fatal(err)
				}
				time.Sleep(80 * time.Millisecond)
			}
			key("3")
			time.Sleep(600 * time.Millisecond)
			for _, c := range "consdev com0\n" {
				k := string(c)
				if c == ' ' {
					k = "spc"
				} else if c == '\n' {
					k = "ret"
				}
				key(k)
			}
			qmp.Close()
			time.Sleep(time.Second)
			if _, err := io.WriteString(stdin, "boot\r"); err != nil {
				t.Fatal(err)
			}
			consoleConfigured = true
		}
		if strings.Contains(serial, "map: No mapping found.") || (strings.Contains(serial, "No mapping found.") && strings.Contains(serial, "Shell>")) {
			t.Fatalf("UEFI found no bootable disk mapping; EBS backend reads=%d\n%s\nregister trace:\n%s", observed.reads.Load(), serial, traceSummary())
		}
		if strings.Contains(serial, "login:") && observed.reads.Load() > 0 {
			t.Logf("guest reached login from EBS with %d backend reads", observed.reads.Load())
			return
		}
		select {
		case err := <-serverDone:
			serverDone <- err
			t.Fatalf("EBS root endpoint stopped: %v\n%s", err, serial)
		case err := <-done:
			done <- err
			t.Fatalf("EBS root QEMU exited: %v\n%s", err, serial)
		case <-time.After(100 * time.Millisecond):
		}
	}
	t.Fatalf("EBS root boot timed out after %d reads: %v\n%s", observed.reads.Load(), ctx.Err(), output.String())
}
