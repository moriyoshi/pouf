// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// This controlled guest checks only the mapping of ordinary low RAM, not the
// PCI hole, memory above 4 GiB, shared-memory ordering, or VMBus overlays.
func TestTCGFileBackedRAMMapping(t *testing.T) {
	qemu, firmware := os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE")
	if qemu == "" || firmware == "" {
		t.Skip("set POUF_PLUGIN_QEMU and POUF_PLUGIN_FIRMWARE")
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
	// Original 16-bit probe: write one dword below the legacy hole and one
	// above it, then exit through the test machine's debug port.
	boot := make([]byte, 512)
	copy(boot, []byte{
		0x31, 0xc0, 0x8e, 0xd8, 0x66, 0xc7, 0x06, 0x00, 0x50, 0x78, 0x56, 0x34, 0x12,
		0xb8, 0xff, 0xff, 0x8e, 0xc0, 0x26, 0x66, 0xc7, 0x06, 0x20, 0x00, 0xd4, 0xc3, 0xb2, 0xa1,
		0xba, 0xf4, 0x00, 0xb0, 0x2d, 0xee, 0xf4,
	})
	boot[510], boot[511] = 0x55, 0xaa
	bootPath := filepath.Join(dir, "boot.raw")
	if err := os.WriteFile(bootPath, boot, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	args := []string{"-machine", "pc,memory-backend=ram", "-object", "memory-backend-file,id=ram,mem-path=" + escape(ramPath) + ",size=64M,share=on", "-accel", "tcg", "-m", "64", "-L", firmware, "-display", "none", "-serial", "none", "-monitor", "none", "-no-reboot", "-drive", "file=" + escape(bootPath) + ",if=floppy,format=raw,readonly=on", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"}
	output, err := exec.CommandContext(ctx, qemu, args...).CombinedOutput()
	var exit *exec.ExitError
	if ctx.Err() != nil || !errors.As(err, &exit) || exit.ExitCode() != 91 {
		t.Fatalf("guest RAM probe failed: %v: %s", err, output)
	}
	for _, tc := range []struct {
		offset int64
		want   uint32
	}{{0x5000, 0x12345678}, {0x100010, 0xa1b2c3d4}} {
		var value [4]byte
		if _, err := ram.ReadAt(value[:], tc.offset); err != nil {
			t.Fatal(err)
		}
		if got := binary.LittleEndian.Uint32(value[:]); got != tc.want {
			t.Fatalf("RAM offset %#x = %#x, want %#x", tc.offset, got, tc.want)
		}
	}
}
