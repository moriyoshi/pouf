// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"pouf/internal/report"
)

func readyRun(t *testing.T, configure func(*RunOptions)) (*report.Report, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, r, err := fakeLifecycleRun(t, ctx, "ready", func(opts *RunOptions) {
		opts.ExpectSerial = regexp.MustCompile("READY")
		opts.Config.Profile = "ec2"
		if configure != nil {
			configure(opts)
		}
	})
	return r, err
}

func commandHas(command []string, pair ...string) bool {
	for i := range command {
		if i+len(pair) <= len(command) && slices.Equal(command[i:i+len(pair)], pair) {
			return true
		}
	}
	return false
}

// Without --seed a run draws a seed, records it, and derives its identities
// from it; rerunning with the recorded seed reproduces them exactly.
func TestRandomSeedIsRecordedAndReproducesIdentity(t *testing.T) {
	first, err := readyRun(t, nil)
	if err != nil || first.Status != report.Passed {
		t.Fatalf("first run: report=%s error=%v", summary(first), err)
	}
	inv := first.Invocation
	if inv == nil || len(inv.Seed) != 64 || inv.SeedSource != SeedSourceRandom || inv.Reproduce == "" {
		t.Fatalf("invocation %+v", inv)
	}
	want, _ := DeriveInstanceID(inv.Seed, "ec2", KindInstanceID, "")
	if first.InstanceID != want || first.IdentitySource != IdentitySourceSeed || first.MachineIdentity == nil {
		t.Fatalf("first identity %q (%s), want %q", first.InstanceID, first.IdentitySource, want)
	}
	if slices.Contains(first.Command, "-rtc") || first.Clock != "" {
		t.Fatalf("-rtc without --clock: %q", first.Command)
	}
	for _, check := range first.Checks {
		if check.Name == "image-digest" {
			t.Fatalf("image-digest check without --image-sha256: %+v", check)
		}
	}
	// The seed never reaches the guest: not in the QEMU command line.
	if strings.Contains(strings.Join(first.Command, " "), inv.Seed) {
		t.Fatal("the seed appears in the QEMU command line")
	}

	second, err := readyRun(t, func(opts *RunOptions) { opts.Config.Seed = inv.Seed })
	if err != nil || second.Status != report.Passed {
		t.Fatalf("second run: report=%s error=%v", summary(second), err)
	}
	if second.InstanceID != first.InstanceID || *second.MachineIdentity != *first.MachineIdentity || second.Invocation.SeedSource != SeedSourceFlag || second.Invocation.Seed != inv.Seed {
		t.Fatalf("rerun with the recorded seed did not reproduce the identity: %+v %+v", second.MachineIdentity, first.MachineIdentity)
	}
	smbios := first.MachineIdentity.Args()
	if !commandHas(first.Command, smbios...) || !commandHas(second.Command, smbios...) {
		t.Fatalf("SMBIOS identity args differ: %q vs %q", first.Command, second.Command)
	}

	// The report on disk carries the same record.
	data, err := os.ReadFile(filepath.Join(first.Directory, "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var saved struct {
		Invocation     map[string]any `json:"invocation"`
		IdentitySource string         `json:"identity_source"`
	}
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Invocation["seed"] != inv.Seed || saved.Invocation["seed_source"] != "random" || saved.IdentitySource != "seed" {
		t.Fatalf("report.json %s", data)
	}
}

func TestPinnedRunRecordsClockIdentityAndDigest(t *testing.T) {
	r, err := readyRun(t, func(opts *RunOptions) {
		opts.Config.Seed = "lab"
		opts.Config.InstanceID = "i-0123abcd"
		opts.Config.Clock = "2026-11-30T09:00:00+09:00"
		opts.Config.ImageSHA256 = strings.ToUpper(opts.Image.SHA256)
	})
	if err != nil || r.Status != report.Passed {
		t.Fatalf("report=%s error=%v", summary(r), err)
	}
	if r.InstanceID != "i-0123abcd" || r.IdentitySource != IdentitySourceExplicit || r.MachineIdentity.InstanceID != "i-0123abcd" {
		t.Fatalf("explicit ID %q (%s)", r.InstanceID, r.IdentitySource)
	}
	if r.Clock != "2026-11-30T00:00:00Z" || !commandHas(r.Command, "-rtc", "base=2026-11-30T00:00:00") {
		t.Fatalf("clock %q, command %q", r.Clock, r.Command)
	}
	if r.Invocation.Seed != "lab" || r.Invocation.SeedSource != SeedSourceFlag {
		t.Fatalf("invocation %+v", r.Invocation)
	}
	found := false
	for _, check := range r.Checks {
		if check.Name == "image-digest" {
			found = check.Required && check.Status == report.Passed
		}
	}
	if !found {
		t.Fatalf("image-digest check: %+v", r.Checks)
	}
}

// A pinned digest that does not match fails the run before QEMU is queried
// or started.
func TestImageDigestMismatchFailsBeforeQEMU(t *testing.T) {
	r, err := readyRun(t, func(opts *RunOptions) {
		opts.Config.ImageSHA256 = strings.Repeat("0", 64)
	})
	if err == nil || !strings.Contains(err.Error(), "--image-sha256") || r == nil || r.Status != report.Failed {
		t.Fatalf("report=%s error=%v", summary(r), err)
	}
	var digest *report.Check
	for i := range r.Checks {
		switch r.Checks[i].Name {
		case "image-digest":
			digest = &r.Checks[i]
		case "execution":
			t.Fatalf("execution was attempted: %+v", r.Checks[i])
		}
	}
	if digest == nil || !digest.Required || digest.Status != report.Failed {
		t.Fatalf("image-digest check: %+v", r.Checks)
	}
	if r.QEMUVersion != "" || len(r.Command) != 0 || r.InstanceID != "" {
		t.Fatalf("QEMU was queried or prepared: version=%q command=%q", r.QEMUVersion, r.Command)
	}
	for _, name := range []string{"serial.log", "overlay.qcow2", "qmp.jsonl"} {
		if _, err := os.Stat(filepath.Join(r.Directory, name)); !os.IsNotExist(err) {
			t.Fatalf("%s exists: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(r.Directory, "report.json")); err != nil {
		t.Fatalf("the failed report must be saved: %v", err)
	}
}
