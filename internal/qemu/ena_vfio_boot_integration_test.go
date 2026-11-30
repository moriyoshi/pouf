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
	"testing"
	"time"

	"pouf/internal/network"
	"pouf/internal/nitro/enavfio"
	"pouf/internal/vfiouser"
)

type bootCapture struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (b *bootCapture) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	if b.buffer.Len() < 1<<20 {
		_, _ = b.buffer.Write(p[:min(len(p), (1<<20)-b.buffer.Len())])
	}
	return n, nil
}
func (b *bootCapture) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.buffer.String() }

func TestTCGVFIOUserENANetBSDBoot(t *testing.T) {
	testTCGVFIOUserENAGuest(t, "netbsd", os.Getenv("POUF_ENA_NETBSD_IMAGE"))
}

func TestTCGVFIOUserENALinuxBoot(t *testing.T) {
	testTCGVFIOUserENAGuest(t, "linux", os.Getenv("POUF_ENA_LINUX_IMAGE"))
}

// The opt-in guest tests use disposable disk overlays and validate the
// experimental vfio-user ENA path, not the complete EC2 profile.
func testTCGVFIOUserENAGuest(t *testing.T, guest, image string) {
	t.Helper()
	qemu, firmware := os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE")
	if image == "" || qemu == "" || firmware == "" {
		t.Skip("set the guest image, POUF_PLUGIN_QEMU and POUF_PLUGIN_FIRMWARE")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	dir := t.TempDir()
	netPath, devicePath := filepath.Join(dir, "net.sock"), filepath.Join(dir, "ena.sock")
	privateNet, err := network.New(ctx, network.Config{SocketPath: netPath})
	if err != nil {
		t.Fatal(err)
	}
	defer privateNet.Close()
	backend, err := net.Dial("unix", netPath)
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: devicePath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverDone := make(chan error, 1)
	go func() {
		conn, err := listener.AcceptUnix()
		if err == nil {
			peer, peerErr := vfiouser.NewPeer(conn)
			if peerErr != nil {
				_ = conn.Close()
				err = peerErr
			} else {
				err = enavfio.ServeNetwork(ctx, peer, [6]byte{0x52, 0x54, 0, 0x12, 0x34, 0x56}, backend, 8)
			}
		}
		serverDone <- err
	}()
	device, _ := json.Marshal(map[string]any{"driver": "vfio-user-pci", "socket": map[string]string{"type": "unix", "path": devicePath}})
	launcher := qemu
	if guest == "netbsd" && os.Getenv("POUF_ENA_NETBSD_BOOTSTRAP") == "1" {
		launcher, err = filepath.Abs("testdata/netbsd_boot_console.py")
		if err != nil {
			t.Fatal(err)
		}
	}
	format := os.Getenv("POUF_ENA_IMAGE_FORMAT")
	if format == "" {
		format = "raw"
	}
	if format != "raw" && format != "qcow2" {
		t.Fatalf("unsupported image format %q", format)
	}
	args := []string{"-machine", "q35,accel=tcg", "-cpu", "max", "-smp", "2", "-m", "1024", "-L", firmware, "-nodefaults", "-display", "none", "-monitor", "none", "-serial", "stdio", "-qmp", "unix:" + filepath.Join(dir, "qmp.sock") + ",server=on,wait=off", "-no-reboot", "-snapshot", "-drive", fmt.Sprintf("file=%s,format=%s,if=virtio", image, format), "-device", string(device)}
	if os.Getenv("POUF_ENA_SHARED_MEM") == "1" {
		args[1] += ",memory-backend=pouf-mem"
		args = append(args, "-object", "memory-backend-memfd,id=pouf-mem,size=1G,share=on")
	}
	withSeed := guest == "linux" && os.Getenv("POUF_ENA_LINUX_SEED") == "1"
	if withSeed {
		seed := filepath.Join(dir, "seed")
		if err := os.Mkdir(seed, 0700); err != nil {
			t.Fatal(err)
		}
		files := map[string]string{
			"meta-data":      "instance-id: pouf-ena-vfio-test\nlocal-hostname: pouf-ena\n",
			"network-config": "version: 2\nethernets:\n  ena:\n    match:\n      macaddress: '52:54:00:12:34:56'\n    dhcp4: true\n",
			"user-data":      "#cloud-config\npackage_update: false\npackage_upgrade: false\nruncmd:\n  - [sh, -c, 'ping -c 2 -W 5 10.0.2.2 && echo POUF_LINUX_ENA_OK > /dev/console || echo POUF_LINUX_ENA_FAIL > /dev/console']\n",
		}
		for name, content := range files {
			if err := os.WriteFile(filepath.Join(seed, name), []byte(content), 0600); err != nil {
				t.Fatal(err)
			}
		}
		iso := filepath.Join(dir, "seed.iso")
		makeSeed := exec.CommandContext(ctx, "xorriso", "-as", "mkisofs", "-quiet", "-volid", "cidata", "-output", iso, seed)
		if out, err := makeSeed.CombinedOutput(); err != nil {
			t.Fatalf("create cloud-init seed: %v: %s", err, out)
		}
		args = append(args, "-drive", "file="+iso+",format=raw,media=cdrom,if=ide,readonly=on")
	}
	cmd := exec.CommandContext(ctx, launcher, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "POUF_BOOT_REAL_QEMU="+qemu)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output := &bootCapture{}
	cmd.Stdout, cmd.Stderr = output, output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer func() { cancel(); <-done }()
	await := func(needle string) {
		t.Helper()
		for ctx.Err() == nil {
			if strings.Contains(output.String(), needle) {
				return
			}
			select {
			case err := <-done:
				done <- err
				t.Fatalf("QEMU exited waiting for %q: %v\n%s", needle, err, output.String())
			case err := <-serverDone:
				serverDone <- err
				t.Fatalf("ENA server stopped waiting for %q: %v\n%s", needle, err, output.String())
			case <-time.After(100 * time.Millisecond):
			}
		}
		t.Fatalf("timed out waiting for %q: %v\n%s", needle, ctx.Err(), output.String())
	}
	if guest == "linux" && os.Getenv("POUF_ENA_LINUX_DHCP_ONLY") == "1" {
		for ctx.Err() == nil && privateNet.Snapshot().DHCPACKs == 0 {
			select {
			case err := <-done:
				done <- err
				t.Fatalf("QEMU exited before ENA DHCP: %v\n%s", err, output.String())
			case err := <-serverDone:
				serverDone <- err
				t.Fatalf("ENA server stopped before DHCP: %v\n%s", err, output.String())
			case <-time.After(100 * time.Millisecond):
			}
		}
		// Allow asynchronous IRQ setup failures to appear before stopping.
		select {
		case <-time.After(5 * time.Second):
		case <-ctx.Done():
		}
		snapshot, serial := privateNet.Snapshot(), output.String()
		// ENA is the only network device attached in this test.
		if snapshot.DHCPACKs == 0 || snapshot.FramesReceived == 0 || snapshot.FramesSent == 0 || strings.Contains(serial, "timed out waiting for reply") {
			t.Fatalf("Linux ENA DHCP-only check failed: %+v\n%s", snapshot, serial)
		}
		t.Logf("Linux ENA exchanged DHCP; login and ping not checked: %+v", snapshot)
		return
	}
	await("login:")
	if guest == "linux" {
		if !strings.Contains(strings.ToLower(output.String()), "ena ") {
			t.Fatalf("Linux did not report the ENA driver:\n%s", output.String())
		}
		deadline := time.Now().Add(45 * time.Second)
		for ctx.Err() == nil && time.Now().Before(deadline) {
			if withSeed && (strings.Contains(output.String(), "POUF_LINUX_ENA_OK") || strings.Contains(output.String(), "POUF_LINUX_ENA_FAIL")) {
				break
			}
			if !withSeed && privateNet.Snapshot().DHCPACKs > 0 {
				break
			}
			select {
			case err := <-serverDone:
				serverDone <- err
				t.Fatalf("ENA server stopped during DHCP: %v\n%s", err, output.String())
			case <-time.After(100 * time.Millisecond):
			}
		}
		snapshot := privateNet.Snapshot()
		if snapshot.DHCPACKs == 0 || snapshot.FramesReceived == 0 || snapshot.FramesSent == 0 || (withSeed && !strings.Contains(output.String(), "POUF_LINUX_ENA_OK")) {
			t.Fatalf("Linux ENA DHCP did not complete: %+v\n%s", snapshot, output.String())
		}
		t.Logf("Linux ENA DHCP passed; network snapshot: %+v", snapshot)
		return
	}
	if !strings.Contains(output.String(), "ena0") {
		t.Fatalf("guest did not identify ENA device:\n%s", output.String())
	}
	if _, err := io.WriteString(stdin, "root\r"); err != nil {
		t.Fatal(err)
	}
	await("# ")
	command := `if ifconfig ena0 inet 10.0.2.15 netmask 255.255.255.0 up && ping -c 2 -w 8 10.0.2.2; then printf 'POUF_VFIO_ENA_%s\n' OK; else printf 'POUF_VFIO_ENA_%s\n' FAIL; fi` + "\r"
	if _, err := io.WriteString(stdin, command); err != nil {
		t.Fatal(err)
	}
	for ctx.Err() == nil {
		serial := output.String()
		if strings.Contains(serial, "POUF_VFIO_ENA_OK") || strings.Contains(serial, "POUF_VFIO_ENA_FAIL") {
			break
		}
		select {
		case err := <-done:
			done <- err
			t.Fatalf("QEMU exited during ENA network test: %v\n%s", err, serial)
		case err := <-serverDone:
			serverDone <- err
			t.Fatalf("ENA server stopped during network test: %v\n%s", err, serial)
		case <-time.After(100 * time.Millisecond):
		}
	}
	if strings.Contains(output.String(), "POUF_VFIO_ENA_FAIL") || !strings.Contains(output.String(), "POUF_VFIO_ENA_OK") {
		t.Fatalf("ENA network test failed:\n%s", output.String())
	}
	t.Logf("NetBSD ENA guest network passed; network snapshot: %+v", privateNet.Snapshot())
}
