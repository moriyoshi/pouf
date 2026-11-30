// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package qemu

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// This checks shared low RAM on the pinned TCG machine, not device overlays,
// guest physical holes, or the VMBus plugin's mapping and lifecycle behavior.
func TestTCGFileBackedRAMAtomic(t *testing.T) {
	qemu, firmware := os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE")
	if qemu == "" || firmware == "" {
		t.Skip("set POUF_PLUGIN_QEMU and POUF_PLUGIN_FIRMWARE")
	}
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skip("probe requires a supported little-endian host")
	}
	dir := t.TempDir()
	ramPath := filepath.Join(dir, "ram")
	ram, err := os.OpenFile(ramPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer ram.Close()
	if err := ram.Truncate(64 << 20); err != nil {
		t.Fatal(err)
	}
	mapping, err := syscall.Mmap(int(ram.Fd()), 0, 64<<20, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Munmap(mapping)
	word := func(offset int) *uint32 { return (*uint32)(unsafe.Pointer(&mapping[offset])) }
	counter, ready, start, done := word(0x5000), word(0x5004), word(0x5008), word(0x500c)
	boot := make([]byte, 512)
	// Original 16-bit probe waits for the host, performs 200,000 locked
	// increments at 0x5000, marks completion, and exits through the test port.
	copy(boot, []byte{
		0x31, 0xc0, 0x8e, 0xd8, 0x66, 0xc7, 0x06, 0x00, 0x50, 0x00, 0x00, 0x00, 0x00,
		0x66, 0xc7, 0x06, 0x04, 0x50, 0x01, 0x00, 0x00, 0x00, 0x66, 0x83, 0x3e, 0x08,
		0x50, 0x01, 0x75, 0xf8, 0x66, 0xb9, 0x40, 0x0d, 0x03, 0x00, 0xf0, 0x66, 0xff,
		0x06, 0x00, 0x50, 0x66, 0x49, 0x75, 0xf6, 0x66, 0xc7, 0x06, 0x0c, 0x50, 0x01,
		0x00, 0x00, 0x00, 0xba, 0xf4, 0x00, 0xb0, 0x2d, 0xee, 0xf4,
	})
	boot[510], boot[511] = 0x55, 0xaa
	bootPath := filepath.Join(dir, "boot.raw")
	if err := os.WriteFile(bootPath, boot, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	args := []string{"-machine", "pc,memory-backend=ram", "-object", "memory-backend-file,id=ram,mem-path=" + escape(ramPath) + ",size=64M,share=on", "-accel", "tcg,thread=multi", "-smp", "2", "-m", "64", "-L", firmware, "-display", "none", "-serial", "none", "-monitor", "none", "-no-reboot", "-drive", "file=" + escape(bootPath) + ",if=floppy,format=raw,readonly=on", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"}
	cmd := exec.CommandContext(ctx, qemu, args...)
	var output bytes.Buffer
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() { result <- cmd.Wait() }()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for atomic.LoadUint32(ready) != 1 {
		select {
		case err := <-result:
			t.Fatalf("guest exited before shared RAM handshake: %v: %s", err, output.String())
		case <-ctx.Done():
			<-result
			t.Fatalf("guest RAM handshake timed out: %s", output.String())
		case <-ticker.C:
		}
	}
	atomic.StoreUint32(start, 1)
	for i := 0; i < 200000; i++ {
		atomic.AddUint32(counter, 1)
	}
	err = <-result
	var exit *exec.ExitError
	if ctx.Err() != nil || !errors.As(err, &exit) || exit.ExitCode() != 91 {
		t.Fatalf("guest atomic probe failed: %v: %s", err, output.String())
	}
	if got, finished := atomic.LoadUint32(counter), atomic.LoadUint32(done); got != 400000 || finished != 1 {
		t.Fatalf("shared counter=%d done=%d, want 400000 and 1", got, finished)
	}
}
