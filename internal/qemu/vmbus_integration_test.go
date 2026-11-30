// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"pouf/internal/image"
	"pouf/internal/report"
	"pouf/internal/verify"
)

// This is the native acceptance gate, never replaced by the protocol fixtures.
// It requires an x86 Linux host and the explicitly built experimental QEMU.
func TestVMBusHeartbeatIntegration(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("native VMBus acceptance requires Linux/amd64 KVM")
	}
	binary, path, user := os.Getenv("POUF_VMBUS_QEMU"), os.Getenv("POUF_CLOUD_INIT_IMAGE"), os.Getenv("POUF_CLOUD_INIT_USER")
	if os.Getenv("POUF_INTEGRATION") != "1" || binary == "" || path == "" || user == "" {
		t.Skip("set POUF_INTEGRATION, POUF_VMBUS_QEMU, POUF_CLOUD_INIT_IMAGE and POUF_CLOUD_INIT_USER")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	info, err := image.Inspect(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{QEMUBinary: binary, Profile: "azure", VerifyVMBusHeartbeat: true, SSHUser: user, Arch: "amd64", Boot: "bios", Accel: "kvm", MemoryMiB: 1024, CPUs: 2}
	r, err := Run(ctx, RunOptions{Image: info, Config: cfg, OutputRoot: t.TempDir(), AssertCommands: []string{"test -d /sys/bus/vmbus/devices"}})
	if err != nil || r == nil || r.Status != report.Passed {
		t.Fatalf("native acceptance: %v %+v", err, r)
	}
	if r.Scope != "azure-vmbus-heartbeat" || r.VMBusBackendEvidence == "" || r.VMBusHeartbeatEvidence == "" {
		t.Fatal("missing native scope/artifacts", r)
	}
	for _, name := range []string{"vmbus-backend", "vmbus-device", "vmbus-native-driver", "vmbus-heartbeat", "cloud-init", "azure-fabric-ready", "source-unchanged"} {
		passed := false
		for _, c := range r.Checks {
			if c.Name == name && c.Required && c.Status == report.Passed {
				passed = true
			}
		}
		if !passed {
			t.Error("missing passing check", name)
		}
	}
	raw, err := os.ReadFile(filepath.Join(r.Directory, r.VMBusHeartbeatEvidence))
	if err != nil {
		t.Fatal(err)
	}
	var e verify.VMBusEvidence
	if err := json.Unmarshal(raw, &e); err != nil {
		t.Fatal(err)
	}
	if e.GuestBefore == nil || e.GuestAfter == nil || e.HostBefore == nil || e.HostAfter == nil ||
		e.GuestBefore.BootID != e.GuestAfter.BootID || e.HostAfter.State.Replies <= e.HostBefore.State.Replies ||
		e.HostAfter.State.ChannelGeneration != e.HostBefore.State.ChannelGeneration {
		t.Fatalf("incomplete native evidence: %+v", e)
	}
	t.Logf("Authenticated native driver and advancing heartbeat replies verified: %d -> %d", e.HostBefore.State.Replies, e.HostAfter.State.Replies)
}
