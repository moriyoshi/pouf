// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package vfiouser

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// x86DMACoherencyBootSector is an original 16-bit guest fixture. It installs
// and executes a tiny function, emits its return byte, waits for a host flag,
// serializes the CPU with CPUID, then executes and emits the function again.
func x86DMACoherencyBootSector() []byte {
	b := make([]byte, 0, 512)
	emit := func(v ...byte) { b = append(b, v...) }
	emit(0xfa, 0x31, 0xc0, 0x8e, 0xd8, 0x8e, 0xc0, 0x8e, 0xd0, 0xbc, 0x00, 0x7c, 0xfb) // segments and stack
	emit(0xba, 0xfb, 0x03, 0xb0, 0x80, 0xee, 0xba, 0xf8, 0x03, 0xb0, 0x01, 0xee)       // UART divisor low
	emit(0xba, 0xf9, 0x03, 0x30, 0xc0, 0xee, 0xba, 0xfb, 0x03, 0xb0, 0x03, 0xee)       // divisor high, 8N1
	emit(0xba, 0xf9, 0x03, 0x30, 0xc0, 0xee, 0xba, 0xf8, 0x03)                         // disable UART interrupts
	emit(0x66, 0xc7, 0x06, 0x00, 0x10, 0xb0, 0x31, 0xc3, 0x90)                         // mov dword [0x1000], function
	call := func() {
		pos := len(b)
		emit(0xe8, 0, 0)
		binary.LittleEndian.PutUint16(b[pos+1:], uint16(int32(0x1000)-int32(0x7c00+pos+3)))
	}
	call()
	emit(0xee)                                     // print first result
	emit(0x80, 0x3e, 0x00, 0x20, 0x00, 0x74, 0xf9) // wait until [0x2000] != 0
	emit(0x66, 0x31, 0xc0, 0x0f, 0xa2)             // CPUID serialization
	call()
	emit(0xba, 0xf8, 0x03, 0xee) // print second result
	emit(0xfa, 0xf4, 0xeb, 0xfd) // halt
	b = append(b, make([]byte, 510-len(b))...)
	emit(0x55, 0xaa)
	return b
}

// This isolates x86 TCG code-cache behavior. It accepts either shared-memory
// result because QEMU behavior can change, but requires the qtest write to be
// visible to the guest's next execution.
func TestTCGX86ExternalDMACodeCoherency(t *testing.T) {
	qemu := os.Getenv("POUF_TEST_TCG_X86_DMA_QEMU")
	firmware := os.Getenv("POUF_TEST_TCG_X86_DMA_FIRMWARE")
	if qemu == "" || firmware == "" {
		t.Skip("set POUF_TEST_TCG_X86_DMA_QEMU and POUF_TEST_TCG_X86_DMA_FIRMWARE")
	}
	for _, mode := range []string{"shared", "qtest"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			ramPath, serialPath, qtestPath := filepath.Join(dir, "ram"), filepath.Join(dir, "serial"), filepath.Join(dir, "qtest.sock")
			bootPath := filepath.Join(dir, "boot.img")
			if err := os.WriteFile(bootPath, x86DMACoherencyBootSector(), 0600); err != nil {
				t.Fatal(err)
			}
			ram, err := os.OpenFile(ramPath, os.O_CREATE|os.O_RDWR, 0600)
			if err != nil {
				t.Fatal(err)
			}
			defer ram.Close()
			if err = ram.Truncate(128 << 20); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, qemu, "-machine", "pc,accel=tcg,memory-backend=ram", "-m", "128M", "-object", "memory-backend-file,id=ram,mem-path="+ramPath+",size=128M,share=on", "-bios", firmware, "-drive", "file="+bootPath+",format=raw,if=floppy", "-boot", "a", "-display", "none", "-monitor", "none", "-serial", "file:"+serialPath, "-qtest", "unix:"+qtestPath+",server=on,wait=off")
			log, err := os.Create(filepath.Join(dir, "qemu.log"))
			if err != nil {
				t.Fatal(err)
			}
			defer log.Close()
			cmd.Stdout, cmd.Stderr = log, log
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
			}
			exited := make(chan struct{})
			go func() { _ = cmd.Wait(); close(exited) }()
			defer func() { cancel(); <-exited }()
			wait := func(n int) string {
				t.Helper()
				for ctx.Err() == nil {
					data, _ := os.ReadFile(serialPath)
					if len(data) >= n {
						return string(data)
					}
					select {
					case <-exited:
						log.Sync()
						b, _ := os.ReadFile(log.Name())
						t.Fatalf("QEMU exited: %s", b)
					case <-time.After(10 * time.Millisecond):
					}
				}
				log.Sync()
				b, _ := os.ReadFile(log.Name())
				t.Fatalf("serial timeout: %s", b)
				return ""
			}
			if got := wait(1); got != "1" {
				t.Fatalf("initial instruction: %q", got)
			}
			peer, _ := peerPair(t)
			space, err := NewDMASpace(ctx, peer, MaxDMATransfer)
			if err != nil {
				t.Fatal(err)
			}
			defer space.Close(context.Background())
			msg := dmaMapMessage(0, 128<<20, dmaReadable|dmaWritable|4)
			msg.FDs = []int{int(ram.Fd())}
			if err = space.Map(msg); err != nil {
				t.Fatal(err)
			}
			var writer *QTestMemoryWriter
			if mode == "qtest" {
				conn, err := net.DialTimeout("unix", qtestPath, 5*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				writer, err = NewQTestMemoryWriter(conn)
				if err != nil {
					t.Fatal(err)
				}
				defer writer.Close()
			}
			write := func(addr uint64, data []byte) {
				t.Helper()
				var err error
				if writer != nil {
					err = writer.WriteGuest(ctx, addr, data)
				} else {
					err = space.WriteGuest(addr, data)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			patch := []byte{0xb0, 0x32, 0xc3, 0x90}
			write(0x1000, patch)
			observed := make([]byte, len(patch))
			if _, err := ram.ReadAt(observed, 0x1000); err != nil || !bytes.Equal(observed, patch) {
				t.Fatalf("updated guest RAM does not contain patched instruction: %x %v", observed, err)
			}
			write(0x2000, []byte{1})
			got := wait(2)
			if got != "11" && got != "12" {
				t.Fatalf("unexpected guest result %q", got)
			}
			if mode == "qtest" && got != "12" {
				t.Fatalf("mediated write executed stale instruction: %q", got)
			}
			t.Logf("%s DMA: guest observed %q", mode, got)
		})
	}
}
