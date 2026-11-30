// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"pouf/internal/hyperv/vmbus"
	"pouf/internal/report"
	"pouf/internal/verify"
)

func TestVMBusNativePlatformGuardAndArgs(t *testing.T) {
	c := Config{VerifyVMBusHeartbeat: true, Arch: "amd64", Accel: "kvm"}
	for _, host := range []struct {
		os, arch string
		ok       bool
	}{{"linux", "amd64", true}, {"linux", "arm64", false}, {"darwin", "amd64", false}} {
		if err := validateVMBusPlatform(c, host.os, host.arch); (err == nil) != host.ok {
			t.Fatal(host, err)
		}
	}
	c.Accel = "tcg"
	if validateVMBusPlatform(c, "linux", "amd64") == nil {
		t.Fatal("TCG accepted")
	}
	c.Accel = "kvm"
	args := strings.Join(c.Args("overlay", ""), " ")
	for _, want := range []string{"hv-vpindex=on", "hv-synic=on", "hv-time=on", "vmbus-bridge,id=pouf-vmbus", "pouf-hv-heartbeat,id=pouf-heartbeat,bus=vmbus", "virtio-blk-pci", "virtio-net-pci"} {
		if !strings.Contains(args, want) {
			t.Fatal("missing", want, args)
		}
	}
	base := Config{Profile: "azure", QEMUBinary: "./custom-qemu", VerifyVMBusHeartbeat: true, Arch: "amd64", Accel: "kvm", Boot: "bios", MemoryMiB: 128, CPUs: 1, SSHUser: "debian"}
	normalized, err := base.Normalize()
	if runtime.GOOS == "linux" && runtime.GOARCH == "amd64" {
		if err != nil || !normalized.VerifyProvisioning || !filepath.IsAbs(normalized.Binary()) {
			t.Fatal(normalized, err)
		}
	} else if err == nil {
		t.Fatal("native verification accepted on wrong host")
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.QEMUBinary = "" }, func(c *Config) { c.Profile = "gce" },
		func(c *Config) { c.Network = "none" }, func(c *Config) { c.SSHUser = "" },
		func(c *Config) { c.VerifyReboot = true }, func(c *Config) { c.VerifyGuestAgent = true },
	} {
		bad := base
		change(&bad)
		if _, err := bad.Normalize(); err == nil {
			t.Fatal("accepted invalid native scope", bad)
		}
	}
}
func TestVMBusCapabilityChecksRequirePinnedVersionAndBothDevices(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell fixture")
	}
	for _, mode := range []string{"both", "missing", "similar", "query-failed", "wrong-version"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "qemu with spaces")
			body := "#!/bin/sh\n"
			switch mode {
			case "both", "wrong-version":
				body += "printf '%s\n' 'name \"vmbus-bridge\", bus System' 'name \"pouf-hv-heartbeat\", bus vmbus'\n"
			case "missing":
				body += "printf '%s\n' 'name \"vmbus-bridge\", bus System'\n"
			case "similar":
				body += "printf '%s\n' 'name \"vmbus-bridge-old\"' 'name \"pouf-hv-heartbeat-fake\"'\n"
			case "query-failed":
				body += "exit 7\n"
			}
			if err := os.WriteFile(path, []byte(body), 0700); err != nil {
				t.Fatal(err)
			}
			r := &report.Report{Directory: t.TempDir()}
			version := "QEMU emulator version 8.2.2 (Pouf)"
			if mode == "wrong-version" {
				version = "QEMU emulator version 9.2.2"
			}
			err := checkVMBusBackend(context.Background(), path, version, r)
			if (err == nil) != (mode == "both") {
				t.Fatal(err, r.Checks)
			}
			if mode == "both" {
				if r.VMBusBackendEvidence == "" {
					t.Fatal("missing backend evidence")
				}
				data, err := os.ReadFile(filepath.Join(r.Directory, r.VMBusBackendEvidence))
				if err != nil {
					t.Fatal(err)
				}
				var e vmbusBackend
				if err := json.Unmarshal(data, &e); err != nil || len(e.SHA256) != 64 || e.Binary != path {
					t.Fatal(e, err)
				}
			} else if len(r.Checks) != 1 || !r.Checks[0].Required || r.Checks[0].Status == report.Passed {
				t.Fatal("capability failure could pass", r.Checks)
			}
		})
	}
}
func TestNativeHostQMPArgumentsAndStoppedVM(t *testing.T) {
	for _, mode := range []string{"running", "stopped", "missing-device"} {
		t.Run(mode, func(t *testing.T) {
			client, server := net.Pipe()
			q := &QMP{conn: client, decoder: json.NewDecoder(client), encoder: json.NewEncoder(client), trace: json.NewEncoder(io.Discard)}
			defer q.Close()
			done := make(chan error, 1)
			go func() {
				defer server.Close()
				dec, enc := json.NewDecoder(server), json.NewEncoder(server)
				var req struct {
					Execute string         `json:"execute"`
					ID      uint64         `json:"id"`
					Args    map[string]any `json:"arguments"`
				}
				if err := dec.Decode(&req); err != nil {
					done <- err
					return
				}
				if req.Execute != "query-status" {
					done <- errors.New("wrong status command")
					return
				}
				running := mode != "stopped"
				state := "running"
				if !running {
					state = "internal-error"
				}
				if err := enc.Encode(map[string]any{"id": req.ID, "return": map[string]any{"running": running, "status": state}}); err != nil {
					done <- err
					return
				}
				if !running {
					done <- nil
					return
				}
				if err := dec.Decode(&req); err != nil {
					done <- err
					return
				}
				if req.Execute != "qom-get" || req.Args["path"] != "/machine/peripheral/pouf-heartbeat" || req.Args["property"] != "heartbeat-state" {
					done <- errors.New("wrong QOM arguments")
					return
				}
				if mode == "missing-device" {
					done <- enc.Encode(map[string]any{"id": req.ID, "error": map[string]any{"class": "DeviceNotFound", "desc": "not installed"}})
					return
				}
				raw, _ := json.Marshal(vmbus.HeartbeatSnapshot{State: "closed"})
				done <- enc.Encode(map[string]any{"id": req.ID, "return": string(raw)})
			}()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			host, err := readVMBusHost(ctx, q)
			if mode == "running" && (err != nil || host.State.State != "closed" || host.ObservedAt.IsZero()) {
				t.Fatal(host, err)
			}
			if mode == "stopped" && !errors.Is(err, verify.ErrVMBusVMStopped) {
				t.Fatal(err)
			}
			if mode == "missing-device" && err == nil {
				t.Fatal("missing device accepted")
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}
func TestCustomQEMUPathIsResolvedBeforePrivateWorkingDirectory(t *testing.T) {
	base := Config{QEMUBinary: "./qemu-custom", Arch: "amd64", Boot: "bios", Accel: "tcg", CPUs: 1, MemoryMiB: 128}
	cfg, err := base.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(cfg.Binary()) || !strings.HasSuffix(cfg.Binary(), "qemu-custom") {
		t.Fatal("binary path remains relative", cfg.Binary())
	}
}
