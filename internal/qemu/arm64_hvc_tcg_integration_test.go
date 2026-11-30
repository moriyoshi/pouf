// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64 && cgo

package qemu

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestARM64VMBusDiagnosticACPI(t *testing.T) {
	table, err := os.ReadFile("testdata/arm64_vmbus_probe.aml")
	if err != nil {
		t.Fatal(err)
	}
	if len(table) < 36 || string(table[:4]) != "SSDT" || binary.LittleEndian.Uint32(table[4:8]) != uint32(len(table)) {
		t.Fatal("invalid VMBus SSDT header")
	}
	var checksum byte
	for _, value := range table {
		checksum += value
	}
	if checksum != 0 || !bytes.Contains(table, []byte("MSFT1000\x00")) || !bytes.Contains(table, []byte("VMBus\x00")) || !bytes.Contains(table, []byte{0x89, 6, 0, 3, 1, 18, 0, 0, 0}) {
		t.Fatal("invalid VMBus SSDT checksum, device identity or edge-triggered PPI 18")
	}
	if compiler := os.Getenv("POUF_TEST_IASL"); compiler != "" {
		prefix := filepath.Join(t.TempDir(), "vmbus")
		output, err := exec.Command(compiler, "-p", prefix, "testdata/arm64_vmbus_probe.asl").CombinedOutput()
		if err != nil {
			t.Fatalf("compile VMBus SSDT: %v\n%s", err, output)
		}
		compiled, err := os.ReadFile(prefix + ".aml")
		if err != nil || !bytes.Equal(table, compiled) {
			t.Fatalf("VMBus SSDT differs from its ASL source: %v", err)
		}
	}
}

// TestARM64TCGHypercallProbe is a controlled instruction fixture, not a VM boot.
// QEMU, the Go archive and the test plugin all execute on this ARM64 host.
func TestARM64TCGHypercallProbe(t *testing.T) {
	qemu := os.Getenv("POUF_ARM64_HVC_QEMU")
	if qemu == "" {
		t.Skip("set POUF_ARM64_HVC_QEMU to a plugin-enabled ARM64 QEMU")
	}
	dir := t.TempDir()
	archive := filepath.Join(dir, "libpouf_vmbus.a")
	plugin := os.Getenv("POUF_ARM64_HVC_PLUGIN")
	object := filepath.Join(dir, "guest.o")
	guest := filepath.Join(dir, "guest.bin")
	guestModeObject := filepath.Join(dir, "guest-mode.o")
	guestModeImage := filepath.Join(dir, "guest-mode.bin")
	smcccObject := filepath.Join(dir, "smccc.o")
	smcccImage := filepath.Join(dir, "smccc.bin")
	smccc12Object := filepath.Join(dir, "smccc12.o")
	smccc12Image := filepath.Join(dir, "smccc12.bin")
	haltObject := filepath.Join(dir, "halt.o")
	haltImage := filepath.Join(dir, "halt.bin")
	build := func(name string, args ...string) {
		t.Helper()
		cmd := exec.Command(name, args...)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, output)
		}
	}
	if plugin == "" {
		plugin = filepath.Join(dir, "arm64-hvc.so")
		build("go", "build", "-buildmode=c-archive", "-o", archive, "../../cmd/pouf-vmbus-qemu")
		build("cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-I"+dir, "-I../../cmd/pouf-vmbus-qemu", "-o", plugin, "testdata/arm64_hvc_tcg_probe.c", "-Wl,--whole-archive", archive, "-Wl,--no-whole-archive", "-pthread", "-ldl", "-lm")
	}
	build("as", "-o", object, "testdata/arm64_hvc_guest.S")
	build("objcopy", "-O", "binary", "-j", ".text", object, guest)
	build("as", "--defsym", "GUEST_MODE=1", "-o", guestModeObject, "testdata/arm64_hvc_guest.S")
	build("objcopy", "-O", "binary", "-j", ".text", guestModeObject, guestModeImage)
	build("as", "--defsym", "GUEST_MODE=1", "--defsym", "GUEST_SMCCC11=1", "-o", smcccObject, "testdata/arm64_hvc_guest.S")
	build("objcopy", "-O", "binary", "-j", ".text", smcccObject, smcccImage)
	build("as", "--defsym", "GUEST_MODE=1", "--defsym", "GUEST_SMCCC11=1", "--defsym", "GUEST_SMCCC12=1", "-o", smccc12Object, "testdata/arm64_hvc_guest.S")
	build("objcopy", "-O", "binary", "-j", ".text", smccc12Object, smccc12Image)
	build("as", "--defsym", "GUEST_MODE=1", "--defsym", "HALT_PROBE=1", "-o", haltObject, "testdata/arm64_hvc_guest.S")
	build("objcopy", "-O", "binary", "-j", ".text", haltObject, haltImage)
	controlSerial := filepath.Join(dir, "control-serial")
	controlCtx, controlCancel := context.WithTimeout(context.Background(), time.Second)
	control := exec.CommandContext(controlCtx, qemu, "-machine", "virt,gic-version=3,accel=tcg", "-cpu", "max", "-m", "256", "-display", "none", "-serial", "file:"+controlSerial, "-monitor", "none", "-no-reboot", "-kernel", guest)
	controlOutput, controlErr := control.CombinedOutput()
	controlTimedOut := controlCtx.Err() != nil
	controlCancel()
	controlData, _ := os.ReadFile(controlSerial)
	if !controlTimedOut || bytes.Contains(controlData, []byte("P")) {
		t.Fatalf("unintercepted guest unexpectedly exited or reported success: %v, serial=%q\n%s", controlErr, controlData, controlOutput)
	}
	run := func(name, image, pluginArg, want, outputMarker string) {
		t.Helper()
		serial := filepath.Join(dir, name+"-serial")
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, qemu, "-machine", "virt,gic-version=3,accel=tcg", "-cpu", "max", "-m", "256", "-display", "none", "-serial", "file:"+serial, "-monitor", "none", "-no-reboot", "-kernel", image, "-plugin", pluginArg, "-d", "plugin")
		var output bytes.Buffer
		cmd.Stdout, cmd.Stderr = &output, &output
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case err := <-done:
				t.Fatalf("%s: QEMU exited before guest result: %v\n%s", name, err, output.String())
			case <-ctx.Done():
				<-done
				t.Fatalf("%s: guest timed out: %v\n%s", name, ctx.Err(), output.String())
			case <-ticker.C:
				data, _ := os.ReadFile(serial)
				if len(data) == 0 {
					continue
				}
				_ = cmd.Process.Kill()
				<-done
				if string(data) != want || outputMarker != "" && !bytes.Contains(output.Bytes(), []byte(outputMarker)) {
					t.Fatalf("%s: unexpected guest or plugin result: %q\n%s", name, data, output.String())
				}
				return
			}
		}
	}
	run("delivered", guest, plugin, "P", "arm64 HVC translated alias")
	run("suppressed", guest, plugin+",suppress-irq=on", "F", "arm64 HVC interrupt deliberately suppressed")
	run("guest-mode", guestModeImage, plugin+",guest=on", "P", "arm64 guest requested Hyper-V UID")
	run("guest-kvp", guestModeImage, plugin+",guest=on,kvp=on", "P", "arm64 KVP configured")
	disk := filepath.Join(dir, "disk.raw")
	if err := os.WriteFile(disk, make([]byte, 4096), 0600); err != nil {
		t.Fatal(err)
	}
	run("guest-disk", guestModeImage, plugin+",guest=on,disk="+disk, "P", "arm64 guest requested Hyper-V UID")
	run("smccc11", smcccImage, plugin+",guest=on,smccc11=on", "P", "arm64 SMCCC HVC function=80000000")
	run("smccc12", smccc12Image, plugin+",guest=on,smccc12=on", "P", "arm64 SMCCC HVC function=80000000")
	runHaltedWake := func(t *testing.T, txBackpressure, paused, peerFailure bool) {
		fixtureDir := t.TempDir()
		listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(fixtureDir, "network.sock"), Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		serial, log := filepath.Join(fixtureDir, "serial"), filepath.Join(fixtureDir, "plugin.log")
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		pluginArg := plugin + ",guest=on,net=on,async-net=on,halt-probe=on"
		if txBackpressure {
			pluginArg += ",halt-tx=on"
		}
		cmd := exec.CommandContext(ctx, qemu, "-machine", "virt,gic-version=3,accel=tcg", "-cpu", "max", "-m", "256", "-display", "none", "-serial", "file:"+serial, "-monitor", "none", "-qmp", "unix:qmp.sock,server=on,wait=off", "-no-reboot", "-kernel", haltImage, "-qtest", "unix:pouf-net-wake.sock,server=on,wait=off", "-qtest-log", "/dev/null", "-plugin", pluginArg, "-d", "plugin", "-D", log)
		cmd.Dir = fixtureDir
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		reaped := false
		defer func() {
			if !reaped {
				_ = cmd.Process.Kill()
				<-done
			}
		}()
		if err := listener.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatal(err)
		}
		conn, err := listener.AcceptUnix()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		waitFor := func(predicate func([]byte, []byte) bool) {
			t.Helper()
			for {
				serialData, _ := os.ReadFile(serial)
				logData, _ := os.ReadFile(log)
				if predicate(serialData, logData) {
					return
				}
				select {
				case <-ctx.Done():
					t.Fatalf("halt fixture timed out: serial=%q log=%s", serialData, logData)
				case <-time.After(10 * time.Millisecond):
				}
			}
		}
		waitFor(func(s, l []byte) bool {
			return string(s) == "H" && bytes.Contains(l, []byte("arm64 wake fixture halted"))
		})
		// No guest timer is armed. Verify it remains halted beyond the old
		// 100 ms idle polling window before making the socket readable.
		time.Sleep(300 * time.Millisecond)
		if data, _ := os.ReadFile(serial); string(data) != "H" {
			t.Fatalf("guest woke without network input: %q", data)
		}
		monitor, err := OpenQMP(ctx, filepath.Join(fixtureDir, "qmp.sock"), io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		defer monitor.Close()
		if peerFailure {
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				reaped = true
				data, _ := os.ReadFile(log)
				if err == nil || !bytes.Contains(data, []byte("arm64 NetVSP asynchronous wake failed")) {
					t.Fatalf("network failure did not stop the halted guest: %v\n%s", err, data)
				}
			case <-ctx.Done():
				t.Fatal("halted guest did not report network peer failure")
			}
			return
		}
		if paused {
			if _, err := monitor.Execute(ctx, "stop"); err != nil {
				t.Fatalf("pause halted guest: %v", err)
			}
		}
		if txBackpressure {
			// Reading makes the previously full host socket writable. The
			// worker must wake the halted guest to drain its accepted queue.
			go func() { _, _ = io.Copy(io.Discard, conn) }()
		} else {
			if _, err := conn.Write([]byte{1}); err != nil {
				t.Fatal(err)
			}
		}
		if paused {
			waitFor(func(s, l []byte) bool {
				return string(s) == "H" && bytes.Contains(l, []byte("arm64 NetVSP qtest wake requested"))
			})
			// Exceed the worker's qtest I/O deadline while the request is
			// already acknowledged, so pause itself must not fail the VM.
			time.Sleep(2300 * time.Millisecond)
			if data, _ := os.ReadFile(serial); string(data) != "H" {
				t.Fatalf("paused guest executed after network wake: %q", data)
			}
			if _, err := monitor.Execute(ctx, "cont"); err != nil {
				t.Fatalf("resume halted guest: %v", err)
			}
		}
		waitFor(func(s, l []byte) bool {
			return string(s) == "HP" && bytes.Contains(l, []byte("arm64 NetVSP qtest wake requested")) && bytes.Contains(l, []byte("arm64 NetVSP vCPU wake tick")) && (!txBackpressure || bytes.Contains(l, []byte("arm64 wake fixture tx drained")))
		})
		if _, err := monitor.Execute(ctx, "quit"); err != nil {
			t.Fatalf("request orderly QEMU shutdown: %v", err)
		}
		select {
		case err := <-done:
			reaped = true
			if err != nil {
				data, _ := os.ReadFile(log)
				t.Fatalf("QEMU failed during orderly shutdown: %v\n%s", err, data)
			}
		case <-ctx.Done():
			t.Fatal("QEMU did not stop after quit")
		}
		if data, _ := os.ReadFile(log); !bytes.Contains(data, []byte("arm64 NetVSP wake worker stopped")) {
			t.Fatalf("QEMU exited without joining the wake worker: %s", data)
		}
	}
	t.Run("halted-network-wake", func(t *testing.T) { runHaltedWake(t, false, false, false) })
	t.Run("halted-network-tx-backpressure", func(t *testing.T) { runHaltedWake(t, true, false, false) })
	t.Run("paused-network-wake", func(t *testing.T) { runHaltedWake(t, false, true, false) })
	t.Run("halted-network-peer-failure", func(t *testing.T) { runHaltedWake(t, false, false, true) })
	t.Log("ARM64 TCG guest verified EL0 exception, PSCI passthrough, a translated HVC alias, VMBus contact and a guest-observed GICv3 PPI; suppressing the PPI caused guest failure")
}
