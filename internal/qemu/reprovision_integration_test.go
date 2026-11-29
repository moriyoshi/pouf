package qemu

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"pouf/internal/image"
	"pouf/internal/provider/ec2"
	"pouf/internal/report"
)

func TestEC2ReprovisioningIntegration(t *testing.T) {
	path, user := os.Getenv("POUF_CLOUD_INIT_IMAGE"), os.Getenv("POUF_CLOUD_INIT_USER")
	if os.Getenv("POUF_INTEGRATION") != "1" || path == "" || user == "" {
		t.Skip("set POUF_INTEGRATION, POUF_CLOUD_INIT_IMAGE, and POUF_CLOUD_INIT_USER")
	}
	cfg := Config{Arch: runtime.GOARCH, Accel: "tcg", MemoryMiB: 1024, CPUs: 2, VerifyReprovisioning: true, SSHUser: user}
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
	for _, stale := range []bool{false, true} {
		name := "fresh-instance"
		if stale {
			name = "trusted-stale-cache"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer cancel()
			info, err := image.Inspect(ctx, path)
			if err != nil {
				t.Fatal(err)
			}
			first := "#cloud-config\npackage_update: false\npackage_upgrade: false\nwrite_files:\n  - path: /var/tmp/pouf-reprovision-value\n    content: initial\n"
			if stale {
				first += "  - path: /etc/cloud/cloud.cfg.d/99-pouf-cache.cfg\n    content: 'manual_cache_clean: true'\n"
			}
			first += "runcmd:\n  - [sh, -c, 'echo once >> /var/tmp/pouf-reprovision-runs']\n"
			second := strings.ReplaceAll(first, "content: initial", "content: replacement")
			r, err := Run(ctx, RunOptions{
				Image: info, Config: cfg, OutputRoot: t.TempDir(),
				Metadata:            ec2.Config{UserData: []byte(first), RequireToken: true},
				ReprovisionUserData: []byte(second),
				AssertCommands:      []string{"test -s /var/tmp/pouf-reprovision-value"},
				ReprovisionCommands: []string{"test \"$(cat /var/tmp/pouf-reprovision-value)\" = replacement", "test \"$(wc -l < /var/tmp/pouf-reprovision-runs)\" -eq 2"},
			})
			if r == nil {
				t.Fatal(err)
			}
			if stale {
				if err == nil || r.Status != report.Failed {
					t.Fatalf("stale cache accepted: %v %+v", err, r)
				}
			} else if err != nil || r.Status != report.Passed {
				t.Fatalf("reprovisioning: %v %+v", err, r)
			}
			if r.Scope != "ec2-reprovisioning" || len(r.Instances) != 2 || r.CachedImage == nil {
				t.Fatalf("missing scenario evidence: %+v", r)
			}
			var children [2]report.Report
			for i, instance := range r.Instances {
				data, err := os.ReadFile(filepath.Join(r.Directory, instance.Report))
				if err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(data, &children[i]); err != nil {
					t.Fatal(err)
				}
			}
			if children[0].InstanceID == children[1].InstanceID || children[0].MachineIdentity.UUID == children[1].MachineIdentity.UUID {
				t.Fatal("new instance identity was not supplied")
			}
			poweredOff := false
			for _, check := range children[0].Checks {
				if check.Name == "guest-poweroff" && check.Status == report.Passed {
					poweredOff = true
				}
			}
			if !poweredOff {
				t.Fatal("captured before verified poweroff")
			}
			if stale {
				found := false
				for _, check := range children[1].Checks {
					if check.Name == "cached-instance-state" && check.Status == report.Failed {
						found = true
					}
				}
				if !found {
					t.Fatalf("missing stale-cache diagnosis: %+v", children[1].Checks)
				}
			} else {
				if children[0].Boots[0].BootID == children[1].Boots[0].BootID {
					t.Fatal("boot ID did not change")
				}
			}
			t.Logf("scenario=%s result=%s instances=%s -> %s", name, r.Status, children[0].InstanceID, children[1].InstanceID)
		})
	}
}
