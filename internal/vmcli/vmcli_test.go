// SPDX-License-Identifier: MIT OR Apache-2.0

package vmcli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pouf/internal/cliconfig"
)

func TestStandaloneParseBuildsRunOptions(t *testing.T) {
	inv, err := Parse("check", []string{"--arch", "amd64", "--verify-provisioning", "--ssh-user", "debian", "--output", "/out", "--timeout", "90s", "disk.raw"}, &bytes.Buffer{}, cliconfig.Inputs{NoUserConfig: true}, nil)
	if err != nil || inv == nil {
		t.Fatalf("%v %v", inv, err)
	}
	o := inv.Opts
	if inv.Image != "disk.raw" || inv.Timeout.Seconds() != 90 || o.OutputRoot != "/out" || !o.Config.VerifyProvisioning || o.Config.SSHUser != "debian" {
		t.Fatalf("invocation %+v", inv)
	}
	if o.Invocation == nil {
		t.Fatal("the reproducibility record is missing")
	}
}

func TestStandaloneParseAppliesProfilesAndConfigFiles(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "pouf.toml")
	// A section of another command is accepted by the partial schema.
	body := "[network.up]\negress = \"public\"\n[profiles.lab]\nextends = \"ec2\"\nverify-provisioning = true\nssh-user = \"cfg\"\ncpus = 3\n"
	if err := os.WriteFile(cfg, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	inv, err := Parse("check", []string{"--arch", "amd64", "x.raw"}, &bytes.Buffer{}, cliconfig.Inputs{Files: []string{cfg}, NoUserConfig: true, Profile: "lab"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c := inv.Opts.Config; c.CPUs != 3 || c.SSHUser != "cfg" || !c.VerifyProvisioning {
		t.Fatalf("config %+v", c)
	}
	if got := inv.Opts.Invocation.ProfileChain; len(got) == 0 || got[len(got)-1] != "lab" {
		t.Fatalf("profile chain %v", got)
	}
}

func TestParseValidationAndHelp(t *testing.T) {
	in := cliconfig.Inputs{NoUserConfig: true}
	if _, err := Parse("check", []string{"--arch", "amd64", "x.raw"}, &bytes.Buffer{}, in, nil); err == nil || !strings.Contains(err.Error(), "check requires") {
		t.Fatalf("check without a verification mode: %v", err)
	}
	if _, err := Parse("run", []string{"--arch", "amd64"}, &bytes.Buffer{}, in, nil); err == nil || !strings.Contains(err.Error(), "usage: pouf run") {
		t.Fatalf("missing image: %v", err)
	}
	var help bytes.Buffer
	inv, err := Parse("check", []string{"--help"}, &help, in, nil)
	if inv != nil || err != nil || !strings.Contains(help.String(), "--verify-provisioning") {
		t.Fatalf("help: %v %v %q", inv, err, help.String())
	}
}

func TestOverlayFabricConfig(t *testing.T) {
	if c := OverlayFabricConfig("lab", "azure", 1400, nil); !c.Metadata || !c.WireServer || !c.HostPlugin || c.Provider != "azure" || c.MTU != 1400 {
		t.Fatalf("azure %+v", c)
	}
	if c := OverlayFabricConfig("lab", "none", 0, nil); c.Metadata || c.Provider != "" {
		t.Fatalf("none %+v", c)
	}
	if _, err := EgressOptions("denied", []string{"10.0.0.0/8"}, nil); err == nil {
		t.Fatal("allow without public")
	}
	if e, err := EgressOptions("", nil, nil); e != nil || err != nil {
		t.Fatalf("%v %v", e, err)
	}
}

func TestAzureUserDataFlag(t *testing.T) {
	in := cliconfig.Inputs{NoUserConfig: true}
	dir := t.TempDir()
	data := filepath.Join(dir, "imds-user-data")
	custom := filepath.Join(dir, "custom-data")
	if err := os.WriteFile(data, []byte("imds user data\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(custom, []byte("#cloud-config\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	base := []string{"--arch", "amd64", "--verify-provisioning", "--ssh-user", "debian"}
	for _, selector := range [][]string{{"--metadata", "azure"}, {"--profile", "azure"}} {
		args := append(append(append([]string(nil), base...), selector...), "--user-data", custom, "--azure-user-data", data, "disk.raw")
		inv, err := Parse("check", args, &bytes.Buffer{}, in, nil)
		if err != nil {
			t.Fatalf("%v: %v", selector, err)
		}
		a := inv.Opts.AzureMetadata
		if string(a.IMDSUserData) != "imds user data\n" || string(a.UserData) != "#cloud-config\n" {
			t.Fatalf("%v: custom data %q, IMDS user data %q", selector, a.UserData, a.IMDSUserData)
		}
	}
	// Without the flag the IMDS user data stays empty; --user-data is custom data only.
	inv, err := Parse("check", append(append([]string(nil), base...), "--metadata", "azure", "--user-data", custom, "disk.raw"), &bytes.Buffer{}, in, nil)
	if err != nil || inv.Opts.AzureMetadata.IMDSUserData != nil {
		t.Fatalf("default: %v %q", err, inv.Opts.AzureMetadata.IMDSUserData)
	}
	for _, metadata := range []string{"ec2", "gce", "none"} {
		args := []string{"--arch", "amd64", "--metadata", metadata, "--azure-user-data", data, "disk.raw"}
		if _, err := Parse("run", args, &bytes.Buffer{}, in, nil); err == nil || !strings.Contains(err.Error(), "--azure-user-data requires --metadata azure") {
			t.Fatalf("%s accepted --azure-user-data: %v", metadata, err)
		}
	}
	big := filepath.Join(dir, "big")
	if err := os.WriteFile(big, make([]byte, 64*1024+1), 0o644); err != nil {
		t.Fatal(err)
	}
	limit := filepath.Join(dir, "limit")
	if err := os.WriteFile(limit, make([]byte, 64*1024), 0o644); err != nil {
		t.Fatal(err)
	}
	args := append(append([]string(nil), base...), "--metadata", "azure", "--azure-user-data", limit, "disk.raw")
	if inv, err := Parse("check", args, &bytes.Buffer{}, in, nil); err != nil || len(inv.Opts.AzureMetadata.IMDSUserData) != 64*1024 {
		t.Fatalf("64 KiB user data: %v", err)
	}
	args = append(append([]string(nil), base...), "--metadata", "azure", "--azure-user-data", big, "disk.raw")
	if _, err := Parse("check", args, &bytes.Buffer{}, in, nil); err == nil || !strings.Contains(err.Error(), "exceeds 65536 bytes") {
		t.Fatalf("oversized user data: %v", err)
	}
}

func TestReproducibilityFlags(t *testing.T) {
	in := cliconfig.Inputs{NoUserConfig: true}
	digest := strings.Repeat("AB", 32)
	inv, err := Parse("run", []string{"--arch", "amd64", "--profile", "ec2", "--seed", "lab seed", "--instance-id", "i-0123abcd", "--clock", "2026-11-30T09:00:00+09:00", "--image-sha256", digest, "disk.raw"}, &bytes.Buffer{}, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := inv.Opts.Config
	if c.Seed != "lab seed" || c.InstanceID != "i-0123abcd" || c.Clock != "2026-11-30T00:00:00Z" || c.ImageSHA256 != strings.ToLower(digest) {
		t.Fatalf("config %+v", c)
	}
	opts := inv.Opts.Invocation.Options
	if opts["seed"] != "lab seed" || opts["instance-id"] != "i-0123abcd" || opts["clock"] != "2026-11-30T09:00:00+09:00" || opts["image-sha256"] != digest {
		t.Fatalf("invocation options %v", opts)
	}
	// None of the options is set by default.
	inv, err = Parse("run", []string{"--arch", "amd64", "disk.raw"}, &bytes.Buffer{}, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c := inv.Opts.Config; c.Seed != "" || c.InstanceID != "" || c.Clock != "" || c.ImageSHA256 != "" {
		t.Fatalf("defaults %+v", c)
	}
	for _, key := range []string{"seed", "instance-id", "clock", "image-sha256"} {
		if _, ok := inv.Opts.Invocation.Options[key]; ok {
			t.Fatalf("%s recorded without being set", key)
		}
	}
}

func TestReproducibilityFlagsFromConfigFile(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "pouf.toml")
	body := "[profiles.pinned]\nextends = \"gce\"\nseed = \"file seed\"\ninstance-id = \"42\"\nclock = \"2030-01-01T00:00:00Z\"\n"
	if err := os.WriteFile(cfg, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	inv, err := Parse("run", []string{"--arch", "amd64", "x.raw"}, &bytes.Buffer{}, cliconfig.Inputs{Files: []string{cfg}, NoUserConfig: true, Profile: "pinned"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c := inv.Opts.Config; c.Seed != "file seed" || c.InstanceID != "42" || c.Clock != "2030-01-01T00:00:00Z" || c.Profile != "gce" {
		t.Fatalf("config %+v", c)
	}
}

func TestReproducibilityFlagsRejectInvalidValues(t *testing.T) {
	in := cliconfig.Inputs{NoUserConfig: true}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--profile", "ec2", "--instance-id", "i-123"}, "EC2 --instance-id"},
		{[]string{"--profile", "ec2", "--instance-id", "i-0123456789ABCDEF0"}, "EC2 --instance-id"},
		{[]string{"--profile", "gce", "--instance-id", "0"}, "GCE --instance-id"},
		{[]string{"--profile", "gce", "--instance-id", "i-0123abcd"}, "GCE --instance-id"},
		{[]string{"--profile", "azure", "--instance-id", "not-a-uuid"}, "Azure --instance-id"},
		{[]string{"--network", "none", "--instance-id", "i-0123abcd"}, "--instance-id requires"},
		{[]string{"--clock", "2026-11-30"}, "--clock"},
		{[]string{"--clock", "2026-11-30T00:00:00"}, "--clock"},
		{[]string{"--clock", "2026-11-30T00:00:00.25Z"}, "whole seconds"},
		{[]string{"--image-sha256", "abc"}, "--image-sha256"},
		{[]string{"--image-sha256", strings.Repeat("z", 64)}, "--image-sha256"},
		{[]string{"--seed", "two\nlines"}, "--seed"},
		{[]string{"--seed", strings.Repeat("s", 257)}, "--seed"},
	} {
		args := append(append([]string{"--arch", "amd64"}, tc.args...), "disk.raw")
		if _, err := Parse("run", args, &bytes.Buffer{}, in, nil); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: error %v, want %q", tc.args, err, tc.want)
		}
	}
}
