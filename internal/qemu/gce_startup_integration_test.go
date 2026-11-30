// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"pouf/internal/image"
	"pouf/internal/provider/gce"
	"pouf/internal/report"
)

func startupIntegrationConfig(t *testing.T, user string) Config {
	t.Helper()
	cfg := Config{Profile: "gce", Arch: runtime.GOARCH, Accel: "tcg", MemoryMiB: 1024, CPUs: 2, VerifyProvisioning: true, SSHUser: user}
	switch cfg.Arch {
	case "arm64":
		cfg.Boot = "uefi"
		cfg.FirmwareCode = "/usr/share/AAVMF/AAVMF_CODE.fd"
		cfg.FirmwareVars = "/usr/share/AAVMF/AAVMF_VARS.fd"
		for _, path := range []string{cfg.FirmwareCode, cfg.FirmwareVars} {
			if _, err := os.Stat(path); err != nil {
				t.Skip("AAVMF is not installed")
			}
		}
	case "amd64":
		cfg.Boot = "bios"
	default:
		t.Skip("unsupported integration ISA")
	}
	for _, name := range []string{cfg.Binary(), "qemu-img"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skipf("%s is not installed", name)
		}
	}
	return cfg
}

// Explicit fixture preparation only. Installs the caller-supplied, pinned
// package in a disposable guest, enables its native startup unit, powers off,
// and captures the disk. Product validation never installs guest software.
func TestPrepareGCEStartupFixture(t *testing.T) {
	if os.Getenv("POUF_PREPARE_GCE_STARTUP") != "1" {
		t.Skip("explicit fixture preparation is disabled")
	}
	base, user, deb, expected, output := os.Getenv("POUF_CLOUD_INIT_IMAGE"), os.Getenv("POUF_CLOUD_INIT_USER"), os.Getenv("POUF_GCE_AGENT_DEB"), os.Getenv("POUF_GCE_AGENT_SHA256"), os.Getenv("POUF_GCE_FIXTURE_OUTPUT")
	if base == "" || user == "" || deb == "" || len(expected) != 64 || output == "" {
		t.Fatal("set image, user, package, package SHA-256, and fixture output environment variables")
	}
	if _, err := os.Lstat(output); !os.IsNotExist(err) {
		t.Fatal("fixture output must not exist")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	info, err := image.Inspect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := image.Digest(ctx, deb)
	if err != nil || digest != expected {
		t.Fatalf("fixture package digest mismatch: %v %s", err, digest)
	}
	stat, err := os.Stat(deb)
	if err != nil || !stat.Mode().IsRegular() || stat.Size() > 8*1024*1024 {
		t.Fatal("fixture requires a regular package of at most 8 MiB")
	}
	data, err := os.ReadFile(deb)
	if err != nil {
		t.Fatal(err)
	}
	// Transfer the test package after ordinary cloud-init completion. Keeping
	// multi-megabyte package data out of YAML avoids excessive parsing in TCG.
	commands := []string{"umask 077; : > /var/tmp/pouf-google-agent.deb.b64"}
	encoded := base64.StdEncoding.EncodeToString(data)
	for offset := 0; offset < len(encoded); offset += 16384 {
		end := min(offset+16384, len(encoded))
		commands = append(commands, "printf '%s' '"+encoded[offset:end]+"' >> /var/tmp/pouf-google-agent.deb.b64")
	}
	commands = append(commands, `sudo -n /bin/sh <<'POUF_FIXTURE'
set -eu
base64 -d /var/tmp/pouf-google-agent.deb.b64 > /var/tmp/pouf-google-agent.deb
printf '%s\n' '#!/bin/sh' 'exit 101' > /usr/sbin/policy-rc.d
chmod 755 /usr/sbin/policy-rc.d
dpkg -i /var/tmp/pouf-google-agent.deb
rm /var/tmp/pouf-google-agent.deb /var/tmp/pouf-google-agent.deb.b64 /usr/sbin/policy-rc.d
systemctl disable --now google-guest-agent.service google-shutdown-scripts.service
systemctl enable google-startup-scripts.service
POUF_FIXTURE`, "test -x /usr/bin/google_metadata_script_runner", "systemctl is-enabled google-startup-scripts.service >/dev/null")
	r, err := Run(ctx, RunOptions{Image: info, Config: startupIntegrationConfig(t, user), OutputRoot: filepath.Join(filepath.Dir(output), "pouf-gce-fixture-runs"), poweroffAfterVerify: true,
		GCEMetadata:    gce.Config{UserData: []byte("#cloud-config\npackage_update: false\npackage_upgrade: false\n")},
		AssertCommands: commands,
	})
	if err != nil || r == nil || r.Status != report.Passed {
		t.Fatalf("fixture preparation: %v %+v", err, r)
	}
	captured, err := image.Flatten(ctx, filepath.Join(r.Directory, "overlay.qcow2"), output)
	if err != nil {
		t.Fatal(err)
	}
	manifest, _ := json.MarshalIndent(map[string]any{"source": info, "fixture": captured, "agent_deb_sha256": digest, "preparation_report": filepath.Join(r.Directory, "report.json"), "guest_agent_daemon": "disabled; this fixture isolates the native startup-script service"}, "", "  ")
	if err := os.WriteFile(output+".json", manifest, 0600); err != nil {
		t.Fatal(err)
	}
	t.Logf("Prepared explicit native-runner fixture: %s; source unchanged; package SHA-256=%s", output, digest)
}
