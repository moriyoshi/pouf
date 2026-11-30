// SPDX-License-Identifier: MIT OR Apache-2.0

package msvmx64

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"pouf/internal/report"
	"pouf/internal/repro"
	"pouf/internal/verify"
)

func TestReproducibleConfig(t *testing.T) {
	c, err := Config{}.reproducible()
	if err != nil || len(c.Seed) != 64 || !c.seedRandom {
		t.Fatalf("random seed: %+v %v", c, err)
	}
	// A child Config (reprovisioning) keeps the drawn seed and its source.
	again, err := c.reproducible()
	if err != nil || again.Seed != c.Seed || !again.seedRandom {
		t.Fatalf("child: %+v %v", again, err)
	}
	c, err = Config{Seed: "lab", Clock: "2030-01-01T09:00:00+09:00", ImageSHA256: strings.Repeat("AB", 32), InstanceID: "cd593f1f-b307-4477-bb4e-e9143c8892fb"}.reproducible()
	if err != nil || c.Seed != "lab" || c.seedRandom || c.Clock != "2030-01-01T00:00:00Z" || c.ImageSHA256 != strings.Repeat("ab", 32) {
		t.Fatalf("pinned: %+v %v", c, err)
	}
	for _, tc := range []struct {
		c    Config
		want string
	}{
		{Config{Seed: "a\nb"}, "--seed"},
		{Config{InstanceID: "i-0123abcd"}, "Azure --instance-id"},
		{Config{InstanceID: "CD593F1F-B307-4477-BB4E-E9143C8892FB"}, "Azure --instance-id"},
		{Config{Clock: "2030-01-01T00:00:00.5Z"}, "whole seconds"},
		{Config{ImageSHA256: "abc"}, "--image-sha256"},
	} {
		if _, err := tc.c.reproducible(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: %v", tc.c, err)
		}
		// Run rejects the option before any other work.
		if _, err := Run(context.Background(), tc.c); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("Run %+v: %v", tc.c, err)
		}
	}
}

// The Azure VM ID matches internal/qemu's golden vectors for the seed.
func TestVMIDDerivation(t *testing.T) {
	for _, tc := range []struct {
		c          Config
		want, from string
	}{
		{Config{Seed: "0123456789abcdef"}, "cd593f1f-b307-4477-bb4e-e9143c8892fb", repro.IdentitySourceSeed},
		{Config{Seed: "0123456789abcdef", identityKind: repro.KindReprovisionedInstanceID}, "b73acbfa-38e1-48f9-a924-76ae9aac6bdb", repro.IdentitySourceSeed},
		{Config{Seed: "0123456789abcdef", InstanceID: "00000000-0000-4000-8000-000000000001"}, "00000000-0000-4000-8000-000000000001", repro.IdentitySourceExplicit},
	} {
		id, from, err := tc.c.vmID()
		if err != nil || id != tc.want || from != tc.from {
			t.Errorf("%+v: %q %q %v", tc.c, id, from, err)
		}
	}
}

// Without --clock the QEMU command line gains nothing; with it, -rtc base=
// in internal/qemu's format, continued across guest-reboot relaunches.
func TestRTCArgsOnlyWithClock(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	if got := (Config{}).rtcArgs(now); got != nil {
		t.Fatalf("unpinned: %q", got)
	}
	if got := (Config{clockOrigin: now.Add(-time.Hour)}).rtcArgs(now); got != nil {
		t.Fatalf("unpinned relaunch: %q", got)
	}
	c, err := Config{Clock: "2030-01-01T09:00:00+09:00"}.reproducible()
	if err != nil {
		t.Fatal(err)
	}
	if got := c.rtcArgs(now); !slices.Equal(got, []string{"-rtc", "base=2030-01-01T00:00:00"}) {
		t.Fatalf("pinned: %q", got)
	}
	c.clockOrigin = now.Add(-90*time.Second - 400*time.Millisecond)
	if got := c.rtcArgs(now); !slices.Equal(got, []string{"-rtc", "base=2030-01-01T00:01:30"}) {
		t.Fatalf("relaunch: %q", got)
	}
}

func digestFixture(t *testing.T) (dir, disk, actual string) {
	t.Helper()
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img is required to inspect the source image")
	}
	dir = t.TempDir()
	disk = filepath.Join(dir, "disk.raw")
	data := make([]byte, 4096)
	if err := os.WriteFile(disk, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "data"), 0700); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return dir, disk, hex.EncodeToString(sum[:])
}

// A digest mismatch fails with a required image-digest check before the
// firmware is read and before QEMU, the network or any disk copy exists, in
// the single-boot, guest-reboot and reprovisioning paths.
func TestImageDigestMismatchFailsBeforeLaunch(t *testing.T) {
	dir, disk, actual := digestFixture(t)
	wrong := strings.Repeat("ab", 32)
	base := Config{Image: disk, Firmware: filepath.Join(dir, "missing.fd"), QEMU: filepath.Join(dir, "missing-qemu"), QEMUData: filepath.Join(dir, "data"), Plugin: filepath.Join(dir, "missing.so"), ExpectSerial: "login:", Serial: io.Discard, ProvisioningMedia: true, ImageSHA256: wrong, Clock: "2030-01-01T00:00:00Z"}
	reboot := base
	reboot.AllowGuestReboot = true
	reprov := base
	reprov.VerifyReprovisioning, reprov.VerifyProvisioning, reprov.ExpectSerial = true, true, ""
	for name, c := range map[string]Config{"single": base, "reboot": reboot, "reprovision": reprov} {
		result, err := Run(context.Background(), c)
		if err == nil || !strings.Contains(err.Error(), "--image-sha256") {
			t.Fatalf("%s: %v", name, err)
		}
		if result.FirmwareSHA256 != "" || result.VMID != "" || result.QEMUSHA256 != "" {
			t.Fatalf("%s: work after mismatch: %+v", name, result)
		}
		if len(result.Checks) != 1 || result.Checks[0].Name != "image-digest" || !result.Checks[0].Required || result.Checks[0].Status != report.Failed {
			t.Fatalf("%s: checks %+v", name, result.Checks)
		}
		if result.Invocation == nil || result.Invocation.SeedSource != repro.SeedSourceRandom || len(result.Invocation.Seed) != 64 || result.Invocation.Reproduce == "" || result.Clock != "2030-01-01T00:00:00Z" {
			t.Fatalf("%s: reproducibility record %+v %q", name, result.Invocation, result.Clock)
		}
	}
	// A matching digest passes and the run continues to the missing firmware.
	base.ImageSHA256, base.Seed = strings.ToUpper(actual), "0123456789abcdef"
	result, err := Run(context.Background(), base)
	if err == nil || strings.Contains(err.Error(), "--image-sha256") || result.SourceSHA256 != actual {
		t.Fatalf("match: %v %+v", err, result)
	}
	if len(result.Checks) != 1 || result.Checks[0].Status != report.Passed {
		t.Fatalf("match checks %+v", result.Checks)
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"invocation":{"seed":"0123456789abcdef","seed_source":"flag","reproduce":`, `"clock":"2030-01-01T00:00:00Z"`, `"checks":[{"name":"image-digest","status":"passed"`} {
		if !strings.Contains(string(encoded), field) {
			t.Errorf("result lacks %s: %s", field, encoded)
		}
	}
}

// Reprovisioning checks the source digest once, gives the fresh instance a
// VM ID derived from its own kind even when --instance-id pinned the first,
// and carries the check into the parent result.
func TestReprovisionDigestAndFreshIdentity(t *testing.T) {
	_, disk, actual := digestFixture(t)
	cfg, err := Config{Image: disk, ProvisioningMedia: true, VerifyReprovisioning: true, Seed: "0123456789abcdef", InstanceID: "00000000-0000-4000-8000-000000000001", ImageSHA256: actual}.reproducible()
	if err != nil {
		t.Fatal(err)
	}
	var children []Config
	runner := func(_ context.Context, c Config) (Result, error) {
		children = append(children, c)
		id, from, err := c.vmID()
		if err != nil {
			return Result{}, err
		}
		if len(children) == 1 {
			if err := os.WriteFile(c.captureShutdownPath, []byte("captured"), 0600); err != nil {
				t.Fatal(err)
			}
			return Result{VMID: id, InstanceID: id, IdentitySource: from, SourceUnchanged: true, shutdownSnapshotReady: true, GuestPoweredOff: true, ShutdownAcknowledged: true,
				Provisioning: &ProvisioningResult{Verified: true, Evidence: &verify.Evidence{InstanceID: id, UUID: id, BootID: "boot-one"}}}, nil
		}
		return Result{VMID: id, InstanceID: id, IdentitySource: from, SourceUnchanged: true, Provisioning: &ProvisioningResult{Verified: true, Evidence: &verify.Evidence{InstanceID: id, UUID: id, BootID: "boot-two"}}}, nil
	}
	result, err := reprovision(context.Background(), cfg, runner)
	if err != nil {
		t.Fatal(err)
	}
	if len(children) != 2 || children[0].ImageSHA256 != "" || children[1].ImageSHA256 != "" || children[0].InstanceID != cfg.InstanceID || children[1].InstanceID != "" || children[1].identityKind != repro.KindReprovisionedInstanceID {
		t.Fatalf("children %+v", children)
	}
	if result.Reprovisioning.Initial.VMID != "00000000-0000-4000-8000-000000000001" || result.VMID != "b73acbfa-38e1-48f9-a924-76ae9aac6bdb" || result.InstanceID != result.VMID || result.IdentitySource != repro.IdentitySourceSeed {
		t.Fatalf("identities %+v", result)
	}
	if len(result.Checks) != 1 || result.Checks[0].Name != "image-digest" || result.Checks[0].Status != report.Passed {
		t.Fatalf("checks %+v", result.Checks)
	}
}
