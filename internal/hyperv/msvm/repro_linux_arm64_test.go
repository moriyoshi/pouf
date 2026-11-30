// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package msvm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"pouf/internal/report"
	"pouf/internal/repro"
)

// The Azure VM ID follows pouf run's derivation for the same seed.
func TestResolveVMIDPrecedence(t *testing.T) {
	const golden = "cd593f1f-b307-4477-bb4e-e9143c8892fb"
	const explicit = "00000000-0000-4000-8000-000000000001"
	for _, tc := range []struct {
		pins           repro.Pins
		preset         string
		want, wantFrom string
	}{
		{repro.Pins{Seed: "0123456789abcdef"}, "", golden, repro.IdentitySourceSeed},
		{repro.Pins{Seed: "0123456789abcdef", InstanceID: explicit}, "", explicit, repro.IdentitySourceExplicit},
		{repro.Pins{Seed: "0123456789abcdef"}, explicit, explicit, repro.IdentitySourceExplicit},
		{repro.Pins{Seed: "0123456789abcdef", InstanceID: golden}, explicit, golden, repro.IdentitySourceExplicit},
	} {
		id, from, err := resolveVMID(tc.pins, tc.preset)
		if err != nil || id != tc.want || from != tc.wantFrom {
			t.Errorf("%+v preset %q: %q %q %v", tc.pins, tc.preset, id, from, err)
		}
	}
	if _, _, err := resolveVMID(repro.Pins{}, ""); err == nil {
		t.Fatal("derivation without a seed must fail")
	}
}

func TestRunRejectsInvalidPinsBeforeImageWork(t *testing.T) {
	for _, tc := range []struct {
		cfg  Config
		want string
	}{
		{Config{Seed: "a\x00b"}, "--seed"},
		{Config{InstanceID: "i-0123abcd"}, "Azure --instance-id"},
		{Config{Clock: "2030-01-01"}, "--clock"},
		{Config{ImageSHA256: "zz"}, "--image-sha256"},
	} {
		tc.cfg.Image, tc.cfg.Firmware, tc.cfg.ExpectSerial = "missing.img", "missing.fd", "ready"
		result, err := Run(context.Background(), tc.cfg)
		if err == nil || !strings.Contains(err.Error(), tc.want) || result.SourceSHA256 != "" {
			t.Errorf("%+v: %v (source %q)", tc.cfg, err, result.SourceSHA256)
		}
	}
}

// A digest mismatch fails with a required image-digest check before the
// firmware is read or any VM resource exists; the result records the seed,
// its source and the pinned clock.
func TestRunImageDigestMismatchFailsBeforeLaunch(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img is required to inspect the source image")
	}
	dir := t.TempDir()
	disk := filepath.Join(dir, "disk.raw")
	data := make([]byte, 4096)
	if err := os.WriteFile(disk, data, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	actual := hex.EncodeToString(sum[:])
	wrong := strings.Repeat("ab", 32)
	cfg := Config{Image: disk, Firmware: filepath.Join(dir, "missing.fd"), ExpectSerial: "ready", TempRoot: dir, Clock: "2030-01-01T09:00:00+09:00", ImageSHA256: strings.ToUpper(wrong)}
	result, err := Run(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "--image-sha256") {
		t.Fatalf("mismatch: %v", err)
	}
	if result.SourceSHA256 != actual || result.FirmwareSHA256 != "" || result.VMID != "" {
		t.Fatalf("work after mismatch: %+v", result)
	}
	if len(result.Checks) != 1 || result.Checks[0].Name != "image-digest" || !result.Checks[0].Required || result.Checks[0].Status != report.Failed {
		t.Fatalf("checks %+v", result.Checks)
	}
	if result.Invocation == nil || len(result.Invocation.Seed) != 64 || result.Invocation.SeedSource != repro.SeedSourceRandom || result.Invocation.Reproduce == "" || result.Clock != "2030-01-01T00:00:00Z" {
		t.Fatalf("reproducibility record %+v clock %q", result.Invocation, result.Clock)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("run left files: %v", entries)
	}

	// A matching digest passes the check and the run proceeds to the
	// firmware, which is missing here.
	cfg.ImageSHA256, cfg.Seed = actual, "0123456789abcdef"
	result, err = Run(context.Background(), cfg)
	if err == nil || strings.Contains(err.Error(), "--image-sha256") {
		t.Fatalf("match: %v", err)
	}
	if len(result.Checks) != 1 || result.Checks[0].Status != report.Passed || result.Invocation.Seed != cfg.Seed || result.Invocation.SeedSource != repro.SeedSourceFlag {
		t.Fatalf("match result %+v", result)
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
