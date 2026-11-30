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
