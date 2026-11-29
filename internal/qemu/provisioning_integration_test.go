package qemu

import (
	"context"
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

func TestEC2ProvisioningIntegration(t *testing.T) {
	path := os.Getenv("POUF_CLOUD_INIT_IMAGE")
	user := os.Getenv("POUF_CLOUD_INIT_USER")
	if os.Getenv("POUF_INTEGRATION") != "1" || path == "" || user == "" {
		t.Skip("set POUF_INTEGRATION, POUF_CLOUD_INIT_IMAGE, and POUF_CLOUD_INIT_USER")
	}
	cfg := Config{Arch: runtime.GOARCH, Accel: "tcg", MemoryMiB: 1024, CPUs: 2, VerifyProvisioning: true, SSHUser: user}
	if os.Getenv("POUF_TEST_NVME") == "1" {
		cfg.RootDevice = "nvme"
	}
	if os.Getenv("POUF_TEST_ENA") == "1" {
		cfg.QEMUBinary = os.Getenv("POUF_ENA_QEMU")
		if cfg.QEMUBinary == "" {
			t.Fatal("POUF_TEST_ENA requires POUF_ENA_QEMU")
		}
		cfg.Arch = "amd64"
		cfg.NetworkDevice = "ena"
	}
	switch cfg.Arch {
	case "arm64":
		cfg.Boot = "uefi"
		cfg.FirmwareCode = "/usr/share/AAVMF/AAVMF_CODE.fd"
		cfg.FirmwareVars = "/usr/share/AAVMF/AAVMF_VARS.fd"
		for _, p := range []string{cfg.FirmwareCode, cfg.FirmwareVars} {
			if _, err := os.Stat(p); err != nil {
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
	info, err := image.Inspect(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	_, userKey, keyErr := verify.Key()
	if keyErr != nil {
		t.Fatal(keyErr)
	}
	const userData = "#cloud-config\npackage_update: false\npackage_upgrade: false\nwrite_files:\n  - path: /var/tmp/pouf-provisioned\n    permissions: '0644'\n    content: ready\nruncmd:\n  - [sh, -c, 'echo POUF_USER_DATA_READY > /dev/console']\n"
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "success", true: "workload-failure"}[fail], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			command := "test \"$(cat /var/tmp/pouf-provisioned)\" = ready"
			if fail {
				command = "exit 7"
			}
			commands := []string{command, "grep -F '" + userKey + "' ~/.ssh/authorized_keys >/dev/null"}
			if cfg.RootDevice == "nvme" {
				commands = append(commands, "test -e /sys/class/nvme/nvme0 && test -b /dev/nvme0n1")
			}
			r, err := Run(ctx, RunOptions{
				Image: info, Config: cfg, OutputRoot: t.TempDir(),
				ExpectSerial:   regexp.MustCompile("POUF_USER_DATA_READY"),
				Metadata:       ec2.Config{UserData: []byte(userData), PublicKey: userKey, RequireToken: true},
				AssertCommands: commands,
			})
			if r == nil {
				t.Fatalf("missing report: %v", err)
			}
			want := report.Passed
			if fail {
				want = report.Failed
			}
			if r.Status != want || !fail && err != nil || fail && err == nil {
				if serial, readErr := os.ReadFile(filepath.Join(r.Directory, "serial.log")); readErr == nil {
					if len(serial) > 8192 {
						serial = serial[len(serial)-8192:]
					}
					t.Logf("guest serial tail: %s", serial)
				}
				t.Fatalf("expected %s; got %s, error %v, checks %+v", want, r.Status, err, r.Checks)
			}
			checks := map[string]report.Status{}
			for _, c := range r.Checks {
				checks[c.Name] = c.Status
			}
			for _, name := range []string{"ssh-key-delivery", "cloud-init", "datasource-selected", "machine-identity", "instance-identity", "serial-assertion", "source-unchanged"} {
				if checks[name] != report.Passed {
					t.Errorf("%s: %s", name, checks[name])
				}
			}
			if !fail && checks["workload-2"] != report.Passed {
				t.Fatal("user-supplied key was not preserved")
			}
			if checks["workload-1"] != want {
				t.Fatalf("workload status: %s", checks["workload-1"])
			}
			if r.Network.SSHAddress != "" {
				t.Fatal("verification exposed a host SSH listener")
			}
			if r.SSHHostKeyFingerprint == "" || r.GuestEvidence == "" {
				t.Fatal("missing authenticated guest evidence")
			}
			if _, err := os.Stat(filepath.Join(r.Directory, "guest-evidence.json")); err != nil {
				t.Fatal(err)
			}
			t.Logf("EC2 profile, IMDSv2, cloud-init, user data, serial marker, source preservation: %s; workload: %s", report.Passed, want)
		})
	}
}
