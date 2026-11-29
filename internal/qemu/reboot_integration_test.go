package qemu

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"testing"
	"time"

	"pouf/internal/image"
	"pouf/internal/provider/ec2"
	"pouf/internal/report"
	"pouf/internal/verify"
)

func TestEC2RebootIntegration(t *testing.T) {
	path, user := os.Getenv("POUF_CLOUD_INIT_IMAGE"), os.Getenv("POUF_CLOUD_INIT_USER")
	if os.Getenv("POUF_INTEGRATION") != "1" || path == "" || user == "" {
		t.Skip("set POUF_INTEGRATION, POUF_CLOUD_INIT_IMAGE, and POUF_CLOUD_INIT_USER")
	}
	cfg := Config{Arch: runtime.GOARCH, Accel: "tcg", MemoryMiB: 1024, CPUs: 2, VerifyReboot: true, SSHUser: user}
	switch cfg.Arch {
	case "arm64":
		cfg.Boot = "uefi"
		cfg.FirmwareCode = "/usr/share/AAVMF/AAVMF_CODE.fd"
		cfg.FirmwareVars = "/usr/share/AAVMF/AAVMF_VARS.fd"
		for _, path := range []string{cfg.FirmwareCode, cfg.FirmwareVars} {
			if _, err := os.Stat(path); err != nil {
				t.Skip("AAVMF firmware not installed")
			}
		}
	case "amd64":
		cfg.Boot = "bios"
	default:
		t.Skip("unsupported integration ISA")
	}
	for _, binary := range []string{cfg.Binary(), "qemu-img"} {
		if _, err := exec.LookPath(binary); err != nil {
			t.Skipf("%s not installed", binary)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	info, err := image.Inspect(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	const userData = "#cloud-config\npackage_update: false\npackage_upgrade: false\nwrite_files:\n  - path: /var/tmp/pouf-reboot-persistent\n    permissions: '0644'\n    content: persisted\nruncmd:\n  - [sh, -c, 'echo once >> /var/tmp/pouf-instance-runs; echo POUF_REBOOT_READY > /dev/console']\n"
	r, err := Run(ctx, RunOptions{
		Image: info, Config: cfg, OutputRoot: t.TempDir(), ExpectSerial: regexp.MustCompile("POUF_REBOOT_READY"),
		Metadata:       ec2.Config{UserData: []byte(userData), RequireToken: true},
		AssertCommands: []string{"test \"$(cat /var/tmp/pouf-reboot-persistent)\" = persisted", "test \"$(wc -l < /var/tmp/pouf-instance-runs)\" -eq 1"},
	})
	if err != nil || r == nil || r.Status != report.Passed {
		t.Fatalf("reboot validation: %v %+v", err, r)
	}
	if r.Scope != "ec2-reboot" || len(r.Boots) != 2 {
		t.Fatalf("reboot evidence missing: %+v", r)
	}
	if r.Boots[0].BootID == r.Boots[1].BootID || r.Boots[0].BootID == "" || r.Boots[1].BootID == "" {
		t.Fatal("kernel boot ID did not change")
	}
	if r.Boots[0].SSHHostKeyFingerprint != r.Boots[1].SSHHostKeyFingerprint {
		t.Fatal("SSH identity changed")
	}
	for _, boot := range r.Boots {
		data, err := os.ReadFile(filepath.Join(r.Directory, boot.Evidence))
		if err != nil {
			t.Fatal(err)
		}
		var e verify.Evidence
		if err := json.Unmarshal(data, &e); err != nil {
			t.Fatal(err)
		}
		if !e.Complete || !e.CurrentBoot || e.InstanceID != r.InstanceID || e.UUID != r.MachineIdentity.UUID {
			t.Fatalf("stale or incorrect evidence: %+v", e)
		}
	}
	for _, name := range []string{"workload-1", "workload-2", "reboot-boot-id", "reboot-cloud-init", "reboot-workload-1", "reboot-workload-2", "source-unchanged"} {
		found := false
		for _, check := range r.Checks {
			if check.Name == name && check.Status == report.Passed {
				found = true
			}
		}
		if !found {
			t.Errorf("required passing check missing: %s", name)
		}
	}
	t.Logf("Real reboot passed: %s -> %s; instance=%s; persistent file and once-per-instance user data verified", r.Boots[0].BootID, r.Boots[1].BootID, r.InstanceID)
}
