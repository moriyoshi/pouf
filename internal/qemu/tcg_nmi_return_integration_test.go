// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A timer stops after three interrupts; an NMI must then resume immediately
// after HLT. This checks one architectural boundary, not general SMP safety.
func TestTCGNMIReturnAfterHLT(t *testing.T) {
	qemu, firmware := os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_PLUGIN_FIRMWARE")
	if qemu == "" || firmware == "" {
		t.Skip("set POUF_PLUGIN_QEMU and POUF_PLUGIN_FIRMWARE")
	}
	image := "testdata/tcg_plugin_smp_nmi_return.bin"
	contents, err := os.ReadFile(image)
	if err != nil || len(contents) != 1536 || contents[510] != 0x55 || contents[511] != 0xaa {
		t.Fatalf("invalid NMI guest: %v", err)
	}
	if nasm := os.Getenv("POUF_TEST_NASM"); nasm != "" {
		out := filepath.Join(t.TempDir(), "guest.bin")
		if output, err := exec.Command(nasm, "-f", "bin", "-Dtimer_oneshot=1", "-o", out, "testdata/tcg_plugin_smp_nmi_return.asm").CombinedOutput(); err != nil {
			t.Fatalf("assemble NMI guest: %v\n%s", err, output)
		}
		built, err := os.ReadFile(out)
		if err != nil || !bytes.Equal(contents, built) {
			t.Fatalf("NMI guest differs from source: %v", err)
		}
	}
	for _, usePlugin := range []bool{false, true} {
		name := "qemu"
		if usePlugin {
			name = "vmbus"
		}
		t.Run(name, func(t *testing.T) {
			plugin := os.Getenv("POUF_PLUGIN_VMBUS_LIBRARY")
			if usePlugin && plugin == "" {
				t.Skip("set POUF_PLUGIN_VMBUS_LIBRARY")
			}
			dir := t.TempDir()
			qtestPath, qmpPath := filepath.Join(dir, "qtest"), filepath.Join(dir, "qmp")
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			args := []string{"-machine", "pc", "-accel", "tcg,thread=multi", "-smp", "2", "-m", "64", "-L", firmware,
				"-display", "none", "-serial", "none", "-monitor", "none", "-no-reboot",
				"-drive", "file=" + image + ",if=floppy,format=raw,readonly=on", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
				"-qtest", "unix:" + qtestPath + ",server=on,wait=off", "-qmp", "unix:" + qmpPath + ",server=on,wait=off"}
			if usePlugin {
				args = append(args, "-plugin", plugin+",page=on,guest=on,sec-entry=0x100000,sec-fv=0x100000,firmware-hyperv=on,firmware-timer-probe=on,firmware-timer-expire=on,idle-pump=on,firmware-timer-deliver=on,firmware-continue=on,firmware-boot=on,firmware-guest=on,smp-probe=on", "-d", "plugin")
			}
			cmd := exec.CommandContext(ctx, qemu, args...)
			var log bytes.Buffer
			cmd.Stderr = &log
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			defer func() { cancel(); <-done }()
			dial := func(path string) net.Conn {
				t.Helper()
				var conn net.Conn
				var err error
				for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
					conn, err = net.DialTimeout("unix", path, time.Second)
					if err == nil {
						return conn
					}
					time.Sleep(20 * time.Millisecond)
				}
				t.Fatalf("connect %s: %v", path, err)
				return nil
			}
			qt := dial(qtestPath)
			defer qt.Close()
			_ = qt.SetDeadline(time.Now().Add(20 * time.Second))
			qr := bufio.NewReader(qt)
			ready := false
			for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
				if _, err := fmt.Fprintln(qt, "readb 0x503"); err != nil {
					t.Fatal(err)
				}
				line, err := qr.ReadString('\n')
				if err != nil {
					t.Fatal(err)
				}
				if strings.TrimSpace(line) == "OK 0x0000000000000003" {
					ready = true
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			if !ready {
				t.Fatal("guest timer did not stop after three interrupts")
			}
			qmp := dial(qmpPath)
			defer qmp.Close()
			_ = qmp.SetDeadline(time.Now().Add(10 * time.Second))
			reader := bufio.NewReader(qmp)
			if _, err := reader.ReadString('\n'); err != nil {
				t.Fatal(err)
			}
			request := func(s string) map[string]json.RawMessage {
				t.Helper()
				if _, err := fmt.Fprintln(qmp, s); err != nil {
					t.Fatal(err)
				}
				for {
					line, err := reader.ReadBytes('\n')
					if err != nil {
						t.Fatal(err)
					}
					var response map[string]json.RawMessage
					if err := json.Unmarshal(line, &response); err != nil {
						t.Fatal(err)
					}
					if _, ok := response["error"]; ok {
						t.Fatalf("QMP: %s", line)
					}
					if _, ok := response["return"]; ok {
						return response
					}
				}
			}
			request(`{"execute":"qmp_capabilities"}`)
			halted := false
			for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); {
				response := request(`{"execute":"human-monitor-command","arguments":{"command-line":"info registers","cpu-index":0}}`)
				var regs string
				if err := json.Unmarshal(response["return"], &regs); err != nil {
					t.Fatal(err)
				}
				if strings.Contains(regs, "HLT=1") {
					halted = true
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			if !halted {
				t.Fatal("BSP did not halt after its timer stopped")
			}
			request(`{"execute":"inject-nmi"}`)
			select {
			case err := <-done:
				done <- err
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 91 {
					t.Fatalf("NMI return check failed: %v\n%s", err, log.String())
				}
			case <-ctx.Done():
				t.Fatal("NMI return check timed out")
			}
		})
	}
}
