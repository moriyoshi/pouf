// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package ebsvfio

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pouf/internal/nitro/nvme"
	"pouf/internal/vfiouser"
)

type testSerialBuffer struct {
	mu      sync.Mutex
	data    bytes.Buffer
	limit   int
	dropped bool
	log     *os.File
}

func (s *testSerialBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.log != nil {
		_, _ = s.log.Write(p)
	}
	n := len(p)
	if n > s.limit {
		p = p[n-s.limit:]
		s.dropped = true
	}
	if excess := s.data.Len() + len(p) - s.limit; excess > 0 {
		s.data.Next(excess)
		s.dropped = true
	}
	_, _ = s.data.Write(p)
	return n, nil
}
func (s *testSerialBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.data.String() }
func (s *testSerialBuffer) Dropped() bool  { s.mu.Lock(); defer s.mu.Unlock(); return s.dropped }
func testImageDigest(path string) ([32]byte, error) {
	var result [32]byte
	f, err := os.Open(path)
	if err != nil {
		return result, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return result, err
	}
	copy(result[:], h.Sum(nil))
	return result, nil
}

// TestTCGNetBSDMediatedNVMeReboot uses a private copy of a serial-configured,
// pre-expanded NetBSD ARM64 image and the experimental mediated PCI endpoint.
// It checks disk identity and a marker across a guest-initiated reboot; it does
// not test GCE metadata, networking, IOMMUs, or production runner integration.
func TestTCGNetBSDMediatedNVMeReboot(t *testing.T) {
	qemu, imagePath, code, vars := os.Getenv("POUF_TEST_TCG_VFIO_QEMU"), os.Getenv("POUF_TEST_NETBSD_NVME_IMAGE"), os.Getenv("POUF_TEST_NETBSD_UEFI_CODE"), os.Getenv("POUF_TEST_NETBSD_UEFI_VARS")
	if qemu == "" || imagePath == "" || code == "" || vars == "" {
		t.Skip("set POUF_TEST_TCG_VFIO_QEMU, POUF_TEST_NETBSD_NVME_IMAGE, POUF_TEST_NETBSD_UEFI_CODE and POUF_TEST_NETBSD_UEFI_VARS")
	}
	before, err := testImageDigest(imagePath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		after, err := testImageDigest(imagePath)
		if err != nil || before != after {
			t.Errorf("source image changed: %v", err)
		}
	}()
	dir, err := os.MkdirTemp("/tmp", "pouf-netbsd-med-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	diskPath, varsCopy := filepath.Join(dir, "disk.raw"), filepath.Join(dir, "vars.fd")
	for _, item := range [][2]string{{imagePath, diskPath}, {vars, varsCopy}} {
		cp := exec.Command("cp", "--reflink=auto", "--sparse=always", "--", item[0], item[1])
		if out, err := cp.CombinedOutput(); err != nil {
			t.Fatalf("copy test image: %v: %s", err, out)
		}
	}
	originalInfo, err := os.Stat(imagePath)
	if err != nil {
		t.Fatal(err)
	}
	copyInfo, err := os.Stat(diskPath)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(originalInfo, copyInfo) || originalInfo.Size() != copyInfo.Size() {
		t.Fatal("test disk is not an independent full-size copy")
	}
	disk, err := os.OpenFile(diskPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	devicePath, qtestPath := filepath.Join(dir, "dev.sock"), filepath.Join(dir, "qt.sock")
	devListener, err := net.ListenUnix("unix", &net.UnixAddr{Name: devicePath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer devListener.Close()
	qtListener, err := net.ListenUnix("unix", &net.UnixAddr{Name: qtestPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer qtListener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Minute)
	defer cancel()
	client, proxy := net.Pipe()
	defer proxy.Close()
	writer, err := vfiouser.NewQTestMemoryWriter(client)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	proxyDone := make(chan error, 1)
	go func() {
		qt, err := qtListener.AcceptUnix()
		if err != nil {
			proxyDone <- err
			return
		}
		defer qt.Close()
		defer proxy.Close()
		go func() { _, _ = io.Copy(qt, proxy); _ = qt.Close() }()
		_, err = io.Copy(proxy, qt)
		proxyDone <- err
	}()
	devJSON := fmt.Sprintf(`{"driver":"vfio-user-pci","bootindex":0,"socket":{"type":"unix","path":%q}}`, devicePath)
	cmd := exec.CommandContext(ctx, qemu, "-machine", "virt,accel=tcg,memory-backend=ram", "-cpu", "cortex-a72", "-m", "1024", "-smp", "2", "-object", "memory-backend-memfd,id=ram,size=1024M,share=on", "-object", "rng-random,id=rng0,filename=/dev/urandom", "-device", "virtio-rng-pci,rng=rng0", "-nodefaults", "-display", "none", "-monitor", "none", "-serial", "stdio", "-nic", "none", "-drive", "if=pflash,format=raw,unit=0,readonly=on,file="+code, "-drive", "if=pflash,format=raw,unit=1,file="+varsCopy, "-device", devJSON, "-qtest", "unix:"+qtestPath+",server=off", "-qtest-log", "/dev/null")
	serialLog, err := os.Create(filepath.Join(dir, "serial.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer serialLog.Close()
	serial, stderr := &testSerialBuffer{limit: 8 << 20, log: serialLog}, &testSerialBuffer{limit: 256 << 10}
	cmd.Stdout = serial
	cmd.Stderr = stderr
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	exited, started := make(chan struct{}), make(chan struct{})
	var stopOnce sync.Once
	stopVM := func() { stopOnce.Do(func() { <-started; _ = cmd.Process.Kill(); <-exited }) }
	serverDone := make(chan error, 1)
	var resets atomic.Uint64
	var queuePeak, queueFull atomic.Uint64
	go func() {
		conn, err := devListener.AcceptUnix()
		if err == nil {
			peer, peerErr := vfiouser.NewPeer(conn)
			if peerErr != nil {
				_ = conn.Close()
				err = peerErr
			} else {
				identity := nvme.Identity{Provider: nvme.GCE, DeviceName: "boot-disk", CapacityBytes: uint64(copyInfo.Size()), BlockSize: 512}
				err = ServeMediated(ctx, peer, disk, identity, MediatedOptions{
					Writer: writer, Translate: func(a uint64, _ int) (uint64, error) { return a, nil },
					StopGuest: stopVM, OnTransportReset: func() { resets.Add(1) },
					OnWorkerStopped: func(stats nvme.RegisterWorkerStats) {
						queuePeak.Store(uint64(stats.PeakPending))
						queueFull.Store(stats.QueueFull)
					},
				})
			}
		}
		serverDone <- err
	}()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = cmd.Wait(); close(exited) }()
	close(started)
	serverSeen := false
	defer func() {
		cancel()
		<-exited
		_ = devListener.Close()
		if !serverSeen {
			select {
			case <-serverDone:
			case <-time.After(5 * time.Second):
				t.Error("endpoint did not stop")
			}
		}
		t.Logf("NVMe register queue peak=%d full=%d", queuePeak.Load(), queueFull.Load())
	}()
	waitPattern := func(from int, pattern *regexp.Regexp) int {
		t.Helper()
		for ctx.Err() == nil {
			out := serial.String()
			if serial.Dropped() {
				t.Fatal("guest serial log exceeded the test buffer")
			}
			if from <= len(out) {
				if at := pattern.FindStringIndex(out[from:]); at != nil {
					return from + at[1]
				}
			}
			select {
			case err := <-serverDone:
				serverSeen = true
				t.Fatalf("NVMe endpoint stopped: %v\nserial tail:\n%s\nQEMU: %s", err, tailTestSerial(out), stderr.String())
			case <-exited:
				var endpointErr error
				select {
				case endpointErr = <-serverDone:
					serverSeen = true
				case <-time.After(2 * time.Second):
					endpointErr = fmt.Errorf("endpoint did not finish after QEMU exit")
				}
				t.Fatalf("QEMU exited; NVMe endpoint: %v\nserial tail:\n%s\nQEMU: %s", endpointErr, tailTestSerial(out), stderr.String())
			case <-time.After(100 * time.Millisecond):
			}
		}
		t.Fatalf("guest timed out\nserial tail:\n%s\nQEMU: %s", tailTestSerial(serial.String()), stderr.String())
		return 0
	}
	send := func(s string) {
		t.Helper()
		if _, err := io.WriteString(input, s+"\r"); err != nil {
			t.Fatal(err)
		}
	}
	login := regexp.MustCompile(`(?m)^[^\r\n]{0,80}login: ?`)
	prompt := regexp.MustCompile(`(?m)^[^\r\n]{0,80}# `)
	pos := waitPattern(0, login)
	send("root")
	pos = waitPattern(pos, prompt)
	if !regexp.MustCompile(`nvme0 at pci0[^\r\n]*vendor 1ae0 product 001f`).MatchString(serial.String()) {
		t.Fatal("GCE NVMe PCI identity missing")
	}
	send(`echo pouf-mediated > /etc/pouf-mediated-disk-marker && sync && reboot`)
	pos = waitPattern(pos, login)
	send("root")
	pos = waitPattern(pos, prompt)
	send(`if [ "$(cat /etc/pouf-mediated-disk-marker)" = pouf-mediated ]; then printf 'POUF_MEDIATED_%s\n' OK; else printf 'POUF_MEDIATED_%s\n' FAIL; fi`)
	pos = waitPattern(pos, regexp.MustCompile(`POUF_MEDIATED_(OK|FAIL)`))
	output := serial.String()
	if !stringsContainsAfter(output, "POUF_MEDIATED_OK", pos-32) || bytes.Contains([]byte(output), []byte("Segmentation fault")) {
		t.Fatalf("reboot marker or userspace failed:\n%s", tailTestSerial(output))
	}
	if err := verifyNetBSDNVMeRoots(output); err != nil {
		t.Fatalf("guest root evidence: %v\n%s", err, tailTestSerial(output))
	}
	t.Logf("NetBSD booted and rebooted on the GCE NVMe endpoint; transport resets observed: %d", resets.Load())
}

// Tie each boot/root partition to the actual GCE NVMe namespace, rather than
// accepting a generic boot-device line from a different controller.
func verifyNetBSDNVMeRoots(output string) error {
	boots := strings.Split(output, "nvme0 at pci0")
	if len(boots) < 3 {
		return fmt.Errorf("fewer than two NVMe attachments")
	}
	for _, boot := range boots[1:3] {
		if !strings.Contains(boot, "vendor 1ae0 product 001f") {
			return fmt.Errorf("GCE PCI identity missing")
		}
		ld := regexp.MustCompile(`(ld[0-9]+) at nvme0 nsid 1`).FindStringSubmatch(boot)
		if len(ld) != 2 {
			return fmt.Errorf("NVMe namespace missing")
		}
		part := regexp.MustCompile(`(dk[0-9]+) at ` + regexp.QuoteMeta(ld[1]) + `: "netbsd-root"`).FindStringSubmatch(boot)
		if len(part) != 2 || !strings.Contains(boot, "boot device: "+part[1]) || !strings.Contains(boot, "root on "+part[1]) {
			return fmt.Errorf("boot/root partition is not on %s", ld[1])
		}
	}
	return nil
}

func TestVerifyNetBSDNVMeRoots(t *testing.T) {
	boot := `nvme0 at pci0 dev 2 function 0: vendor 1ae0 product 001f
ld4 at nvme0 nsid 1
dk1 at ld4: "netbsd-root", 8191967 blocks
boot device: dk1
root on dk1
`
	if err := verifyNetBSDNVMeRoots(boot + boot); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{boot, boot + strings.Replace(boot, "root on dk1", "root on dk2", 1), boot + strings.Replace(boot, "dk1 at ld4", "dk1 at ld9", 1)} {
		if err := verifyNetBSDNVMeRoots(bad); err == nil {
			t.Fatal("accepted missing or unrelated NVMe root evidence")
		}
	}
}
func tailTestSerial(s string) string {
	if len(s) > 8000 {
		return s[len(s)-8000:]
	}
	return s
}
func stringsContainsAfter(s, needle string, from int) bool {
	if from < 0 {
		from = 0
	}
	return bytes.Contains([]byte(s[from:]), []byte(needle))
}
