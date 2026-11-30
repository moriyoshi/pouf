// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"pouf/internal/cliconfig"
	"pouf/internal/report"
)

// TestMain keeps every test away from the developer's real user
// configuration file.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "pouf-xdg")
	if err != nil {
		panic(err)
	}
	os.Setenv("XDG_CONFIG_HOME", dir)
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func parseCheck(t *testing.T, args ...string) (*vmInvocation, error) {
	t.Helper()
	return parseVMArgs("check", append([]string{"--no-user-config", "--arch", "amd64"}, append(args, "x.raw")...), io.Discard)
}

// The ladder: default < [defaults] < [check] < profile chain < flag, one key
// per level plus keys that are overridden level by level.
func TestConfigPrecedenceLadder(t *testing.T) {
	dir := t.TempDir()
	f := writeFile(t, dir, "c.toml", `
[defaults]
accel = "tcg"
memory = 2000
cpus = 3
ssh-port = 2201
listen = "ignored-by-check"

[check]
expect-serial = "login:"
memory = 3000
cpus = 4
ssh-port = 2202
profile = "mine"

[profiles.mine]
extends = "ec2"
cpus = 5
ssh-port = 2203

[profiles.other]
extends = "gce"
cpus = 9
`)
	inv, err := parseCheck(t, "--config", f)
	if err != nil {
		t.Fatal(err)
	}
	cfg := inv.Opts.Config
	if cfg.Accel != "tcg" { // [defaults] only
		t.Errorf("accel = %q", cfg.Accel)
	}
	if cfg.MemoryMiB != 3000 { // [check] beats [defaults]
		t.Errorf("memory = %d", cfg.MemoryMiB)
	}
	if cfg.CPUs != 5 || cfg.SSHPort != 2203 { // profile beats [check]
		t.Errorf("cpus = %d ssh-port = %d", cfg.CPUs, cfg.SSHPort)
	}
	if cfg.Profile != "ec2" { // user profile resolves to its preset
		t.Errorf("profile = %q", cfg.Profile)
	}
	if cfg.Boot != "bios" || cfg.Network != "isolated" { // untouched defaults
		t.Errorf("boot = %q network = %q", cfg.Boot, cfg.Network)
	}
	if inv.Opts.ExpectSerial == nil || inv.Opts.ExpectSerial.String() != "login:" {
		t.Errorf("expect-serial = %v", inv.Opts.ExpectSerial)
	}

	// The command line beats everything, including --profile selection.
	inv, err = parseCheck(t, "--config", f, "--cpus", "6", "--profile", "other", "--memory", "512")
	if err != nil {
		t.Fatal(err)
	}
	cfg = inv.Opts.Config
	if cfg.CPUs != 6 || cfg.MemoryMiB != 512 || cfg.Profile != "gce" || cfg.SSHPort != 2202 {
		t.Errorf("flags: cpus %d memory %d profile %q ssh-port %d", cfg.CPUs, cfg.MemoryMiB, cfg.Profile, cfg.SSHPort)
	}
}

func TestConfigRepeatableListsAreReplacedNotMerged(t *testing.T) {
	dir := t.TempDir()
	base := "[defaults]\nverify-provisioning = true\nssh-user = \"u\"\n"
	steps := []struct {
		name, doc string
		flags     []string
		want      []string
	}{
		{"defaults", base + "assert-command = [\"d1\", \"d2\"]\n", nil, []string{"d1", "d2"}},
		{"command", base + "assert-command = [\"d1\", \"d2\"]\n[check]\nassert-command = [\"c1\"]\n", nil, []string{"c1"}},
		{"profile", base + "assert-command = [\"d1\"]\n[check]\nassert-command = [\"c1\"]\nprofile = \"p\"\n[profiles.p]\nextends = \"ec2\"\nassert-command = [\"p1\", \"p2\", \"p3\"]\n", nil, []string{"p1", "p2", "p3"}},
		{"flag", base + "[check]\nassert-command = [\"c1\"]\nprofile = \"p\"\n[profiles.p]\nextends = \"ec2\"\nassert-command = [\"p1\", \"p2\"]\n", []string{"--assert-command", "f1"}, []string{"f1"}},
		{"flags", base + "assert-command = [\"d1\"]\n", []string{"--assert-command", "f1", "--assert-command", "f2"}, []string{"f1", "f2"}},
		{"unsplit", base + "assert-command = [\"a,b c\", \"--odd\"]\n", nil, []string{"a,b c", "--odd"}},
	}
	for _, s := range steps {
		f := writeFile(t, dir, s.name+".toml", s.doc)
		inv, err := parseCheck(t, append([]string{"--config", f}, s.flags...)...)
		if err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		if !reflect.DeepEqual(inv.Opts.AssertCommands, s.want) {
			t.Errorf("%s: assert-command %q, want %q", s.name, inv.Opts.AssertCommands, s.want)
		}
	}
}

func TestConfigDefaultsIgnoredAndSectionStrict(t *testing.T) {
	dir := t.TempDir()
	// "listen" belongs to metadata.ec2 only; check ignores it.
	f := writeFile(t, dir, "ok.toml", "[defaults]\nlisten = \"127.0.0.1:1\"\nexpect-serial = \"x\"\n")
	if _, err := parseCheck(t, "--config", f); err != nil {
		t.Fatal(err)
	}
	// An unknown key anywhere is rejected, and [check] only takes check options.
	for name, doc := range map[string]string{
		"unk.toml":  "[defaults]\nnonsense = 1\n",
		"sec.toml":  "[check]\nlisten = \"x\"\n",
		"list.toml": "[check]\nexpect-serial = [\"x\"]\n",
	} {
		_, err := parseCheck(t, "--config", writeFile(t, dir, name, doc))
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The same key is honored where it exists.
	f = writeFile(t, dir, "meta.toml", "[defaults]\nlisten = \"127.0.0.1:7\"\n[metadata.ec2]\nregion = \"eu-west-1\"\n")
	var out bytes.Buffer
	if err := run(context.Background(), []string{"config", "show", "--no-user-config", "--config", f, "metadata.ec2"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`listen`, `"127.0.0.1:7"`, `"eu-west-1"`} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("metadata.ec2 output lacks %s:\n%s", want, out.String())
		}
	}
}

func TestConfigValidationRunsOnMergedValues(t *testing.T) {
	dir := t.TempDir()
	f := writeFile(t, dir, "v.toml", "[run]\nverify-guest-network = true\n")
	_, fileErr := parseVMArgs("run", []string{"--no-user-config", "--arch", "amd64", "--config", f, "x.raw"}, io.Discard)
	_, flagErr := parseVMArgs("run", []string{"--no-user-config", "--arch", "amd64", "--verify-guest-network", "x.raw"}, io.Discard)
	if fileErr == nil || flagErr == nil || fileErr.Error() != flagErr.Error() || !strings.Contains(fileErr.Error(), "requires --expect-serial") {
		t.Fatalf("file %v, flag %v", fileErr, flagErr)
	}
	// ...and a flag can supply what the file lacks.
	if _, err := parseVMArgs("run", []string{"--no-user-config", "--arch", "amd64", "--config", f, "--expect-serial", "ok", "x.raw"}, io.Discard); err != nil {
		t.Fatal(err)
	}
}

func TestConfigUserFileAndNoUserConfig(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	writeFile(t, xdg, "pouf/config.yaml", "defaults:\n  cpus: 7\n  expect-serial: ready\n")
	inv, err := parseVMArgs("check", []string{"--arch", "amd64", "x.raw"}, io.Discard)
	if err != nil || inv.Opts.Config.CPUs != 7 {
		t.Fatalf("user file: %v %+v", err, inv)
	}
	extra := writeFile(t, t.TempDir(), "x.json", `{"check":{"cpus":8}}`)
	inv, err = parseVMArgs("check", []string{"--arch", "amd64", "--config", extra, "x.raw"}, io.Discard)
	if err != nil || inv.Opts.Config.CPUs != 8 {
		t.Fatalf("--config must override the user file: %v", err)
	}
	if _, err = parseVMArgs("check", []string{"--arch", "amd64", "--no-user-config", "x.raw"}, io.Discard); err == nil {
		t.Fatal("--no-user-config must skip the user file (check then lacks a guest check)")
	}
	writeFile(t, xdg, "pouf/config.toml", "")
	if _, err = parseVMArgs("check", []string{"x.raw"}, io.Discard); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("two user files: %v", err)
	}
}

func TestConfigShowTextAndJSON(t *testing.T) {
	dir := t.TempDir()
	f := writeFile(t, dir, "s.toml", `
[defaults]
accel = "kvm"
[check]
timeout = "10m"
assert-command = ["x"]
[profiles.mine]
extends = "ec2"
memory = 4096
`)
	args := []string{"config", "show", "--no-user-config", "--config", f, "--profile", "mine", "check"}
	var out bytes.Buffer
	if err := run(context.Background(), args, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	rows := map[string][]string{}
	for _, line := range strings.Split(out.String(), "\n") {
		if fields := strings.Fields(line); len(fields) >= 3 {
			rows[fields[0]] = fields[1:]
		}
	}
	for opt, want := range map[string][]string{
		"accel":          {`"kvm"`, "defaults"},
		"timeout":        {`"10m0s"`, "[check]"},
		"memory":         {"4096", "profile:mine"},
		"cpus":           {"2", "default"},
		"profile":        {`"mine"`, "flag"},
		"assert-command": {`["x"]`, "[check]"},
	} {
		if got := rows[opt]; len(got) < 2 || got[0] != want[0] || got[len(got)-1] != want[1] {
			t.Errorf("%s: %v, want %v", opt, got, want)
		}
	}
	if !strings.Contains(out.String(), "profile chain: ec2 -> mine") || !strings.Contains(out.String(), f) {
		t.Errorf("header missing:\n%s", out.String())
	}

	out.Reset()
	if err := run(context.Background(), append(args[:len(args)-1:len(args)-1], "--json", "check"), &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Command string
		Files   []struct{ Path, SHA256 string }
		Chain   []string `json:"profile_chain"`
		Options []struct {
			Name   string
			Value  any
			Source string
		}
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	sources := map[string]string{}
	for _, o := range doc.Options {
		sources[o.Name] = o.Source
	}
	if doc.Command != "check" || len(doc.Files) != 1 || doc.Files[0].Path != f || !reflect.DeepEqual(doc.Chain, []string{"ec2", "mine"}) ||
		sources["accel"] != "defaults" || sources["memory"] != "profile:mine" || sources["timeout"] != "[check]" || sources["arch"] != "default" {
		t.Fatalf("%+v", doc)
	}
	if err := run(context.Background(), []string{"config", "show", "--no-user-config", "version"}, io.Discard, io.Discard); err == nil {
		t.Fatal("version is not configurable")
	}
	if err := run(context.Background(), []string{"config", "show", "--no-user-config"}, io.Discard, io.Discard); err == nil {
		t.Fatal("COMMAND is required")
	}
}

func TestConfigAppliesToOtherCommands(t *testing.T) {
	dir := t.TempDir()
	f := writeFile(t, dir, "o.toml", "[msvm-x64]\ntimeout = \"0s\"\n[defaults]\nmemory-mib = 1024\n")
	err := run(context.Background(), []string{"msvm-x64", "--no-user-config", "--config", f}, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "positive timeout") {
		t.Fatalf("msvm-x64 must read [msvm-x64]: %v", err)
	}
	f = writeFile(t, dir, "m.toml", "[msvm]\nbogus = 1\n")
	err = run(context.Background(), []string{"msvm", "--no-user-config", "--config", f}, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "msvm.bogus") {
		t.Fatalf("msvm section is strict: %v", err)
	}
}

const clusterTOML = `
overlay = "lab"
provider = "ec2"
report_dir = %q

[[instances]]
name = "a"
profile = "deb"
args = ["--assert-command", "getent hosts b.pouf.internal", "a.qcow2"]

[[instances]]
name = "b"
args = ["--expect-serial", "login:", "b.qcow2"]
`

const clusterYAML = `
overlay: lab
provider: ec2
report_dir: %q
instances:
  - name: a
    profile: deb
    args: [--assert-command, getent hosts b.pouf.internal, a.qcow2]
  - name: b
    args: [--expect-serial, "login:", b.qcow2]
`

func TestClusterSpecFormatsWithProfiles(t *testing.T) {
	dir := t.TempDir()
	cfg := writeFile(t, dir, "p.toml", `
[defaults]
arch = "amd64"
[profiles.deb]
extends = "ec2"
ssh-user = "debian"
verify-provisioning = true
assert-command = ["from-profile"]
memory = 2048
`)
	for name, tmpl := range map[string]string{"spec.toml": clusterTOML, "spec.yaml": clusterYAML} {
		path := writeFile(t, dir, name, strings.Replace(tmpl, "%q", `"`+filepath.Join(dir, "out-"+name)+`"`, 1))
		data, _ := os.ReadFile(path)
		spec, err := parseClusterSpecFile(path, data)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		invs, err := prepareInstancesConfig(spec, io.Discard, cliconfig.Inputs{Files: []string{cfg}, NoUserConfig: true})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		a, b := invs[0].Opts, invs[1].Opts
		if a.Config.SSHUser != "debian" || a.Config.MemoryMiB != 2048 || a.Config.Profile != "ec2" || a.Config.InstanceName != "a" {
			t.Errorf("%s: instance a config %+v", name, a.Config)
		}
		// The instance's args apply at command-line level, replacing the profile's list.
		if !reflect.DeepEqual(a.AssertCommands, []string{"getent hosts b.pouf.internal"}) {
			t.Errorf("%s: assert %q", name, a.AssertCommands)
		}
		if b.Config.SSHUser != "" || b.Config.MemoryMiB != 1024 || a.Invocation == nil || !reflect.DeepEqual(a.Invocation.ProfileChain, []string{"ec2", "deb"}) || len(b.Invocation.ProfileChain) != 0 {
			t.Errorf("%s: instance b %+v / invocation %+v", name, b.Config, a.Invocation)
		}
	}
	// Unknown fields stay rejected in every format.
	bad := writeFile(t, dir, "bad.toml", "provider = \"ec2\"\nreport_dir = \"x\"\nbogus = 1\n[[instances]]\nname = \"a\"\n")
	data, _ := os.ReadFile(bad)
	if _, err := parseClusterSpecFile(bad, data); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("%v", err)
	}
	// The cluster's guards still hold with profiles in play.
	clash := writeFile(t, dir, "clash.toml", "provider = \"ec2\"\nreport_dir = \""+filepath.Join(dir, "o2")+"\"\n[[instances]]\nname = \"a\"\nargs = [\"--expect-serial\", \"x\", \"--network\", \"none\", \"a.img\"]\n")
	data, _ = os.ReadFile(clash)
	spec, err := parseClusterSpecFile(clash, data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prepareInstancesConfig(spec, io.Discard, cliconfig.Inputs{NoUserConfig: true}); err == nil || !strings.Contains(err.Error(), "--network") {
		t.Fatalf("network override: %v", err)
	}
}

func TestReportInvocationRecord(t *testing.T) {
	dir := t.TempDir()
	key := writeFile(t, dir, "id.pub", "ssh-ed25519 AAAASECRETKEYMATERIAL pouf\n")
	data := writeFile(t, dir, "user-data", "#cloud-config\nSECRETUSERDATA: 1\n")
	doc := "[defaults]\nverify-provisioning = true\nssh-user = \"u\"\nssh-key = " + `"` + key + `"` + "\nuser-data = " + `"` + data + `"` + "\n[check]\nexpect-serial = \"login:\"\nassert-command = [\"a\"]\n[profiles.p]\nextends = \"ec2\"\nmemory = 3072\n"
	cfgPath := writeFile(t, dir, "r.toml", doc)
	inv, err := parseVMArgs("check", []string{"--no-user-config", "--arch", "amd64", "--config", cfgPath, "--profile", "p", "--cpus", "4", "x.raw"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	rec := inv.Opts.Invocation
	if rec == nil {
		t.Fatal("no invocation")
	}
	sum := sha256.Sum256([]byte(doc))
	if len(rec.ConfigFiles) != 1 || rec.ConfigFiles[0].Path != cfgPath || rec.ConfigFiles[0].SHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("files %+v", rec.ConfigFiles)
	}
	if !reflect.DeepEqual(rec.ProfileChain, []string{"ec2", "p"}) {
		t.Errorf("chain %v", rec.ProfileChain)
	}
	opts := rec.Options
	if opts["memory"] != int64(3072) || opts["cpus"] != int64(4) || opts["expect-serial"] != "login:" || opts["ssh-key"] != key || opts["user-data"] != data ||
		!reflect.DeepEqual(opts["assert-command"], []string{"a"}) || opts["profile"] != "ec2" {
		t.Errorf("options %+v", opts)
	}
	for _, name := range []string{"accel", "timeout", "boot", "network", "config", "no-user-config", "require-token"} {
		if _, ok := opts[name]; ok {
			t.Errorf("option %s equals its built-in default or is not an option, yet is recorded", name)
		}
	}
	encoded, err := json.Marshal(&report.Report{Invocation: rec})
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"SECRETKEYMATERIAL", "SECRETUSERDATA", "cloud-config"} {
		if strings.Contains(string(encoded), secret) {
			t.Errorf("report leaks %q: %s", secret, encoded)
		}
	}
	if !strings.Contains(string(encoded), `"invocation"`) || !strings.Contains(string(encoded), key) {
		t.Errorf("report lacks invocation or paths: %s", encoded)
	}
}
