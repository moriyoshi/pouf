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
