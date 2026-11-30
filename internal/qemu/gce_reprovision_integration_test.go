// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pouf/internal/image"
	"pouf/internal/provider/gce"
	"pouf/internal/report"
)

// Captures a shut-down overlay and verifies it as a different GCE instance.
// The optional stale case deliberately keeps cloud-init's prior instance cache.
func TestGCEReprovisioningIntegration(t *testing.T) {
	testGCEReprovisioningIntegration(t, false)
}

func TestGCEVFIOReprovisioningIntegration(t *testing.T) {
	testGCEReprovisioningIntegration(t, true)
}

func testGCEReprovisioningIntegration(t *testing.T, vfio bool) {
	t.Helper()
	path, user, binary := os.Getenv("POUF_CLOUD_INIT_IMAGE"), os.Getenv("POUF_CLOUD_INIT_USER"), os.Getenv("POUF_GVE_QEMU")
	if vfio {
		binary = os.Getenv("POUF_PLUGIN_QEMU")
	}
	if os.Getenv("POUF_TEST_GCE_REPROVISION") != "1" || path == "" || user == "" || binary == "" || (vfio && os.Getenv("POUF_TEST_GCE_VFIO_REPROVISION") != "1") {
		t.Skip("set GCE reprovisioning, image, user, and matching QEMU variables")
	}
	nic := "gvnic"
	if vfio {
		nic = "gvnic-vfio"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	info, err := image.Inspect(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	stale := os.Getenv("POUF_TEST_GCE_REPROVISION_STALE") == "1"
	first := "#cloud-config\npackage_update: false\npackage_upgrade: false\nwrite_files:\n  - path: /var/tmp/pouf-gce-reprovision-value\n    content: initial\n"
	if stale {
		first += "  - path: /etc/cloud/cloud.cfg.d/99-pouf-cache.cfg\n    content: 'manual_cache_clean: true'\n"
	}
	first += "runcmd:\n  - [sh, -c, 'echo once >> /var/tmp/pouf-gce-reprovision-runs']\n"
	second := strings.ReplaceAll(first, "content: initial", "content: replacement")
	const diskName = "boot-abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuv"
	cfg := Config{Profile: "gce", RootDevice: "gce-pd", GCEDiskDeviceName: diskName, NetworkDevice: nic, Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 1024, CPUs: 2, QEMUBinary: binary, VerifyReprovisioning: true, SSHUser: user}
	r, err := Run(ctx, RunOptions{
		Image: info, Config: cfg, OutputRoot: t.TempDir(),
		GCEMetadata: gce.Config{InstanceID: "1234567890123456789", UserData: []byte(first)}, ReprovisionUserData: []byte(second),
		AssertCommands:      []string{"test -s /var/tmp/pouf-gce-reprovision-value"},
		ReprovisionCommands: []string{"test \"$(cat /var/tmp/pouf-gce-reprovision-value)\" = replacement", "test \"$(wc -l < /var/tmp/pouf-gce-reprovision-runs)\" -eq 2"},
	})
	if r == nil {
		t.Fatalf("missing report: %v", err)
	}
	if stale {
		if err == nil || r.Status != report.Failed {
			t.Fatalf("stale GCE cache accepted: %v, status %s, checks %+v", err, r.Status, r.Checks)
		}
	} else if err != nil || r.Status != report.Passed {
		t.Fatalf("GCE reprovisioning: %v, status %s, checks %+v", err, r.Status, r.Checks)
	}
	if r.Scope != "gce-reprovisioning" || len(r.Instances) != 2 || r.CachedImage == nil || r.Instances[0].InstanceID == r.Instances[1].InstanceID {
		t.Fatalf("missing fresh-instance evidence: %+v", r)
	}
	var children [2]report.Report
	for i, instance := range r.Instances {
		data, readErr := os.ReadFile(filepath.Join(r.Directory, instance.Report))
		if readErr != nil {
			t.Fatal(readErr)
		}
		if err := json.Unmarshal(data, &children[i]); err != nil {
			t.Fatal(err)
		}
	}
	if children[0].MachineIdentity == nil || children[1].MachineIdentity == nil || children[0].MachineIdentity.UUID == children[1].MachineIdentity.UUID {
		t.Fatal("machine identity did not change")
	}
	poweredOff := false
	for _, c := range children[0].Checks {
		if c.Name == "guest-poweroff" && c.Status == report.Passed {
			poweredOff = true
		}
	}
	if !poweredOff {
		t.Fatal("initial disk was captured without a verified guest poweroff")
	}
	found := false
	for _, c := range r.Checks {
		if !stale && c.Name == "fresh-instance" && c.Required && c.Status == report.Passed {
			found = true
		}
		if stale && c.Name == "reprovisioned-instance" && c.Status == report.Failed {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing outcome evidence: %+v", r.Checks)
	}
	if stale {
		found = false
		for _, c := range children[1].Checks {
			if c.Name == "cached-instance-state" && c.Status == report.Failed {
				found = true
			}
		}
		if !found {
			t.Fatalf("stale cache was not specifically diagnosed: %+v", children[1].Checks)
		}
	}
	preserved := false
	for _, c := range r.Checks {
		if c.Name == "source-unchanged" && c.Required && c.Status == report.Passed {
			preserved = true
		}
	}
	if !preserved {
		t.Fatal("source image preservation was not verified")
	}
}
