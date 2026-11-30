// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"pouf/internal/image"
	"pouf/internal/provider/gce"
	"pouf/internal/report"
	"pouf/internal/verify"
)

// The prepared image contains the native startup runner. Pouf does not install
// guest software during verification; the same private overlay is used twice.
func TestGCEStartupRebootIntegration(t *testing.T) {
	testGCEStartupReboot(t, false)
}

func TestGCENativeAgentRebootIntegration(t *testing.T) {
	testGCEStartupReboot(t, true)
}

func testGCEStartupReboot(t *testing.T, agent bool) {
	t.Helper()
	enableEnv, imageEnv := "POUF_TEST_GCE_STARTUP_REBOOT", "POUF_GCE_STARTUP_IMAGE"
	if agent {
		enableEnv, imageEnv = "POUF_TEST_GCE_NATIVE_REBOOT", "POUF_GCE_AGENT_IMAGE"
	}
	path, binary, user := os.Getenv(imageEnv), os.Getenv("POUF_GVE_QEMU"), os.Getenv("POUF_CLOUD_INIT_USER")
	if os.Getenv(enableEnv) != "1" || path == "" || binary == "" || user == "" {
		t.Skipf("set %s, %s, POUF_CLOUD_INIT_USER and POUF_GVE_QEMU", enableEnv, imageEnv)
	}
	arch := os.Getenv("POUF_BOOT_ARCH")
	if arch == "" {
		arch = runtime.GOARCH
	}
	cfg := Config{Profile: "gce", RootDevice: "gce-pd", NetworkDevice: "gvnic", Arch: arch, Boot: "bios", Accel: "tcg", MemoryMiB: 1024, CPUs: 2, QEMUBinary: binary, VerifyReboot: true, VerifyStartupScript: true, SSHUser: user}
	cfg.VerifyGuestAgent = agent
	if arch == "arm64" {
		cfg.Boot, cfg.FirmwareCode, cfg.FirmwareVars = "uefi", os.Getenv("POUF_BOOT_UEFI_CODE"), os.Getenv("POUF_BOOT_UEFI_VARS")
		if cfg.FirmwareCode == "" || cfg.FirmwareVars == "" {
			t.Fatal("ARM64 test requires POUF_BOOT_UEFI_CODE and POUF_BOOT_UEFI_VARS")
		}
	}
	info, err := image.Inspect(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nset -eu\ncat /proc/sys/kernel/random/boot_id >> /var/tmp/pouf-gce-startup-boots\n"
	workload := `set -eu
boot=$(cat /proc/sys/kernel/random/boot_id)
test "$(tail -n 1 /var/tmp/pouf-gce-startup-boots)" = "$boot"
test "$(grep -Fxc "$boot" /var/tmp/pouf-gce-startup-boots)" = 1`
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	r, err := Run(ctx, RunOptions{Image: info, Config: cfg, OutputRoot: t.TempDir(), GCEMetadata: gce.Config{Initial: gce.Update{InstanceAttributes: map[string]*string{"startup-script": &script}}}, AssertCommands: []string{workload}})
	if r == nil {
		t.Fatalf("missing report: %v", err)
	}
	if err != nil || r.Status != report.Passed {
		serial, _ := os.ReadFile(filepath.Join(r.Directory, "serial.log"))
		t.Fatalf("GCE startup reboot: %v, status %s, checks %+v\n%s", err, r.Status, r.Checks, serial[max(0, len(serial)-6000):])
	}
	wantScope := "gce-reboot"
	if agent {
		wantScope = "gce-guest-agent-reboot"
	}
	if r.Scope != wantScope || len(r.Boots) != 2 || r.Boots[0].BootID == r.Boots[1].BootID || r.Boots[0].SSHHostKeyFingerprint == "" || r.Boots[0].SSHHostKeyFingerprint != r.Boots[1].SSHHostKeyFingerprint {
		t.Fatalf("invalid boot evidence: %+v", r.Boots)
	}
	if r.StartupScriptEvidence != "startup-script-evidence.json" || r.RebootStartupScriptEvidence != "reboot/startup-script-evidence.json" {
		t.Fatalf("startup evidence paths: %+v", r)
	}
	for i, path := range []string{r.StartupScriptEvidence, r.RebootStartupScriptEvidence} {
		data, err := os.ReadFile(filepath.Join(r.Directory, path))
		if err != nil {
			t.Fatal(err)
		}
		var evidence verify.StartupEvidence
		if err := json.Unmarshal(data, &evidence); err != nil || evidence.BootID != r.Boots[i].BootID || evidence.Successes != 1 || len(evidence.Failures) != 0 {
			t.Fatalf("startup evidence %d: %+v: %v", i, evidence, err)
		}
	}
	required := map[string]bool{"gce-startup-script": false, "reboot-gce-startup-script": false, "workload-1": false, "reboot-workload-1": false, "source-unchanged": false}
	if agent {
		if r.GuestAgentEvidence != "guest-agent-evidence.json" || r.RebootGuestAgentEvidence != "reboot/guest-agent-evidence.json" || r.GuestEvidence != "" || r.RebootEvidence != "" {
			t.Fatalf("native agent evidence paths: %+v", r)
		}
		for i, path := range []string{r.GuestAgentEvidence, r.RebootGuestAgentEvidence} {
			data, err := os.ReadFile(filepath.Join(r.Directory, path))
			if err != nil {
				t.Fatal(err)
			}
			var evidence verify.AgentEvidence
			if err := json.Unmarshal(data, &evidence); err != nil || evidence.BootID != r.Boots[i].BootID || evidence.InstanceID != r.InstanceID || !evidence.AgentProcess || !evidence.ManagedKey || !evidence.CloudInitChecked || evidence.CloudInitRan {
				t.Fatalf("agent evidence %d: %+v: %v", i, evidence, err)
			}
		}
		required["gce-agent-key"] = false
		required["reboot-gce-agent-key"] = false
		required["reboot-gce-agent-cloud-init-inactive"] = false
	}
	for _, c := range r.Checks {
		if _, ok := required[c.Name]; ok && c.Required && c.Status == report.Passed {
			required[c.Name] = true
		}
	}
	for name, ok := range required {
		if !ok {
			t.Errorf("missing passing %s check", name)
		}
	}
	trace, err := os.ReadFile(filepath.Join(r.Directory, "metadata.jsonl"))
	if err != nil || strings.Count(string(trace), "/computeMetadata/v1/instance/attributes/") < 2 {
		t.Fatalf("missing metadata attribute requests: %v", err)
	}
	qmp, err := os.ReadFile(filepath.Join(r.Directory, "qmp.jsonl"))
	if err != nil || !strings.Contains(string(qmp), `"event":"RESET"`) {
		t.Fatalf("missing QMP reset: %v", err)
	}
}
