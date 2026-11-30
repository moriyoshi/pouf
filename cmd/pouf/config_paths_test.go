// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func showJSON(t *testing.T, args ...string) map[string]any {
	t.Helper()
	var out bytes.Buffer
	if err := run(context.Background(), append([]string{"config", "show", "--no-user-config", "--json"}, args...), &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Options []struct {
			Name  string
			Value any
		}
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	m := map[string]any{}
	for _, o := range doc.Options {
		m[o.Name] = o.Value
	}
	return m
}

func TestConfigEgressAllowListFromTOML(t *testing.T) {
	f := writeFile(t, t.TempDir(), "e.toml", "[defaults]\negress = \"public\"\negress-allow = [\"10.1.0.0/16\", \"192.168.7.0/24\"]\negress-dns = [\"9.9.9.9\"]\n")
	inv, err := parseCheck(t, "--config", f, "--expect-serial", "x")
	if err != nil {
		t.Fatal(err)
	}
	cfg := inv.Opts.Config
	if cfg.Egress != "public" || !reflect.DeepEqual(cfg.EgressAllow, []string{"10.1.0.0/16", "192.168.7.0/24"}) || !reflect.DeepEqual(cfg.EgressDNS, []string{"9.9.9.9"}) {
		t.Fatalf("%+v", cfg)
	}
	// network up takes the same keys.
	m := showJSON(t, "--config", f, "network.up")
	if !reflect.DeepEqual(m["egress-allow"], []any{"10.1.0.0/16", "192.168.7.0/24"}) || m["egress"] != "public" {
		t.Fatalf("network.up: %v", m)
	}
	// A scalar where a list is required is a configuration error.
	bad := writeFile(t, t.TempDir(), "b.toml", "[defaults]\negress-allow = \"10.1.0.0/16\"\n")
	if _, err := parseCheck(t, "--config", bad, "--expect-serial", "x"); err == nil || !strings.Contains(err.Error(), "requires a list") {
		t.Fatalf("scalar egress-allow: %v", err)
	}
}

func TestConfigUnknownProfile(t *testing.T) {
	dir := t.TempDir()
	const base = `unknown profile "nosuch": not a preset (ec2, gce, azure, generic) or a profile in the configuration files`

	// No files: no "defined" suffix. The error precedes the other validation
	// failure (a missing guest check, an invalid architecture).
	_, err := parseVMArgs("check", []string{"--no-user-config", "--arch", "bogus", "--profile", "nosuch", "x.raw"}, io.Discard)
	if err == nil || err.Error() != base {
		t.Fatalf("no profiles: %v", err)
	}

	f := writeFile(t, dir, "p.toml", "[profiles.zeta]\nextends = \"ec2\"\n[profiles.alpha]\nextends = \"gce\"\n")
	_, err = parseVMArgs("check", []string{"--no-user-config", "--config", f, "--arch", "bogus", "--profile", "nosuch", "x.raw"}, io.Discard)
	if err == nil || err.Error() != base+" (defined: alpha, zeta)" {
		t.Fatalf("with profiles: %v", err)
	}

	// A configured profile key is checked too, before its other values.
	g := writeFile(t, dir, "k.toml", "[check]\nprofile = \"nosuch\"\nexpect-serial = \"(\"\n")
	_, err = parseVMArgs("check", []string{"--no-user-config", "--config", g, "x.raw"}, io.Discard)
	if err == nil || !strings.HasPrefix(err.Error(), "unknown profile \"nosuch\"") {
		t.Fatalf("configured profile: %v", err)
	}
	h := writeFile(t, dir, "d.toml", "[defaults]\nprofile = \"nosuch\"\n")
	if err := run(context.Background(), []string{"config", "show", "--no-user-config", "--config", h, "check"}, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "unknown profile") {
		t.Fatalf("config show: %v", err)
	}

	// Presets and defined profiles stay accepted.
	for _, p := range []string{"ec2", "gce", "azure", "generic", "alpha"} {
		if _, err := parseVMArgs("check", []string{"--no-user-config", "--config", f, "--arch", "amd64", "--profile", p, "--expect-serial", "x", "x.raw"}, io.Discard); err != nil {
			t.Errorf("profile %s: %v", p, err)
		}
	}
}

func TestConfigRelativePathsResolveAgainstFileDirectory(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	dir := t.TempDir()
	sub := filepath.Join(dir, "conf")
	f := writeFile(t, sub, "paths.toml", `
[check]
ssh-key = "keys/id.pub"
user-data = "../ud.yaml"
startup-script = "./s.sh"
gce-metadata = "m.json"
reprovision-user-data = "r.yaml"
firmware-code = "fw/code.fd"
firmware-vars = "~/vars.fd"
nitro-uefi-chainloader = "/abs/chain.efi"
output = "runs"
azure-arm64-tcg-plugin = "plug.so"
azure-arm64-tcg-efi-boot = "boot.raw"
qemu-binary = "qemu-system-x86_64"

[network.up]
egress-trace = "trace.jsonl"
`)
	m := showJSON(t, "--config", f, "check")
	want := map[string]string{
		"ssh-key":                  filepath.Join(sub, "keys/id.pub"),
		"user-data":                filepath.Join(dir, "ud.yaml"),
		"startup-script":           filepath.Join(sub, "s.sh"),
		"gce-metadata":             filepath.Join(sub, "m.json"),
		"reprovision-user-data":    filepath.Join(sub, "r.yaml"),
		"firmware-code":            filepath.Join(sub, "fw/code.fd"),
		"firmware-vars":            filepath.Join(home, "vars.fd"),
		"nitro-uefi-chainloader":   "/abs/chain.efi",
		"output":                   filepath.Join(sub, "runs"),
		"azure-arm64-tcg-plugin":   filepath.Join(sub, "plug.so"),
		"azure-arm64-tcg-efi-boot": filepath.Join(sub, "boot.raw"),
		"qemu-binary":              "qemu-system-x86_64", // a bare command name is not a path
	}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("%s = %v, want %s", k, m[k], v)
		}
	}
	if m := showJSON(t, "--config", f, "network.up"); m["egress-trace"] != filepath.Join(sub, "trace.jsonl") {
		t.Errorf("egress-trace = %v", m["egress-trace"])
	}

	// qemu-binary with a slash is a path.
	g := writeFile(t, sub, "q.toml", "[check]\nqemu-binary = \"bin/qemu\"\n")
	if m := showJSON(t, "--config", g, "check"); m["qemu-binary"] != filepath.Join(sub, "bin/qemu") {
		t.Errorf("qemu-binary = %v", m["qemu-binary"])
	}

	// The run sees the resolved value, and so does the report invocation.
	ud := writeFile(t, sub, "ud.yaml", "#cloud-config\n")
	key := writeFile(t, sub, "id.pub", "ssh-ed25519 AAAA pouf\n")
	h := writeFile(t, sub, "run.toml", "[check]\nuser-data = \"ud.yaml\"\nssh-key = \"id.pub\"\noutput = \"out\"\nexpect-serial = \"x\"\n")
	inv, err := parseCheck(t, "--config", h)
	if err != nil {
		t.Fatal(err)
	}
	if inv.Opts.OutputRoot != filepath.Join(sub, "out") {
		t.Errorf("output root %q", inv.Opts.OutputRoot)
	}
	opts := inv.Opts.Invocation.Options
	if opts["user-data"] != ud || opts["ssh-key"] != key || opts["output"] != filepath.Join(sub, "out") {
		t.Errorf("invocation options %v", opts)
	}
}

func TestConfigCommandLinePathsStayRelativeToCwd(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "conf"), "cfg-ud", "#cloud-config\n")
	f := writeFile(t, filepath.Join(dir, "conf"), "p.toml", "[check]\nuser-data = \"cfg-ud\"\noutput = \"cfgout\"\n")
	inv, err := parseCheck(t, "--config", f, "--expect-serial", "x", "--output", "cli-out", "--ssh-key", "")
	if err != nil {
		t.Fatal(err)
	}
	if inv.Opts.OutputRoot != "cli-out" {
		t.Errorf("command-line output rewritten to %q", inv.Opts.OutputRoot)
	}
	// config show carries no command-line values, but the flag wins in a parse.
	_, err = parseCheck(t, "--config", f, "--expect-serial", "x", "--user-data", "rel-ud")
	if err == nil || !strings.Contains(err.Error(), "rel-ud") || strings.Contains(err.Error(), "cfg-ud") {
		t.Errorf("the relative command-line path must be read from the cwd: %v", err)
	}
	if _, statErr := os.Stat("rel-ud"); statErr == nil {
		t.Skip("unexpected file in the test directory")
	}
}

func TestConfigPathsInMsvmAndMetadataSections(t *testing.T) {
	dir := t.TempDir()
	f := writeFile(t, dir, "m.toml", `
[msvm-x64]
bundle = "b"
image = "i.img"
firmware = "fw.fd"
qemu = "qemu/bin"
qemu-data = "qdata"
plugin = "p.so"
user-data = "ud"
[msvm]
image = "arm.img"
firmware = "armfw.fd"
temp-root = "tmp"
[metadata.gce]
control-socket = "ctl.sock"
startup-script = "ss"
[metadata.update]
socket = "s.sock"
file = "u.json"
`)
	for cmd, keys := range map[string]map[string]string{
		"msvm-x64":        {"bundle": "b", "image": "i.img", "firmware": "fw.fd", "qemu": "qemu/bin", "qemu-data": "qdata", "plugin": "p.so", "user-data": "ud"},
		"msvm":            {"image": "arm.img", "firmware": "armfw.fd", "temp-root": "tmp"},
		"metadata.gce":    {"control-socket": "ctl.sock", "startup-script": "ss"},
		"metadata.update": {"socket": "s.sock", "file": "u.json"},
	} {
		m := showJSON(t, "--config", f, cmd)
		for k, rel := range keys {
			if m[k] != filepath.Join(dir, rel) {
				t.Errorf("%s %s = %v, want %s", cmd, k, m[k], filepath.Join(dir, rel))
			}
		}
	}
}
