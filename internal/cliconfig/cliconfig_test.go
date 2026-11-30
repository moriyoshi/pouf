// SPDX-License-Identifier: MIT OR Apache-2.0

package cliconfig

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// testSchema is a small grammar: check (the profile command) and metadata.ec2.
func testSchema() *Schema {
	return &Schema{Commands: map[string][]Option{
		"check": {
			{Name: "accel", Kind: KindString, Default: "auto"},
			{Name: "memory", Kind: KindInt, Default: int64(1024)},
			{Name: "timeout", Kind: KindDuration, Default: "1m0s"},
			{Name: "verify-provisioning", Kind: KindBool, Default: false},
			{Name: "assert-command", Kind: KindList, Default: []string(nil)},
			{Name: "profile", Kind: KindString, Default: ""},
		},
		"metadata.ec2": {
			{Name: "listen", Kind: KindString, Default: "127.0.0.1:8000"},
		},
	}}
}

const tomlDoc = `
[defaults]
accel = "kvm"

[check]
timeout = "10m"
memory = 2048

[metadata.ec2]
listen = "127.0.0.1:9"

[profiles.deb]
extends = "ec2"
verify-provisioning = true
assert-command = ["a b", "c"]
`

const yamlDoc = `
defaults:
  accel: kvm
check:
  timeout: 10m
  memory: 2048
metadata.ec2:
  listen: 127.0.0.1:9
profiles:
  deb:
    extends: ec2
    verify-provisioning: true
    assert-command: ["a b", "c"]
`

const jsonDoc = `{
 "defaults": {"accel": "kvm"},
 "check": {"timeout": "10m", "memory": 2048},
 "metadata": {"ec2": {"listen": "127.0.0.1:9"}},
 "profiles": {"deb": {"extends": "ec2", "verify-provisioning": true, "assert-command": ["a b", "c"]}}
}`

func write(t *testing.T, dir, name, content string) string {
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

func TestFormatsShareOneModel(t *testing.T) {
	dir := t.TempDir()
	var files []*File
	for name, doc := range map[string]string{"c.toml": tomlDoc, "c.yaml": yamlDoc, "c.yml": yamlDoc, "c.json": jsonDoc} {
		f, err := ReadFile(write(t, dir, name, doc), testSchema())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		files = append(files, f)
	}
	ref := files[0]
	for _, f := range files[1:] {
		if !reflect.DeepEqual(ref.Defaults, f.Defaults) || !reflect.DeepEqual(ref.Sections, f.Sections) || !reflect.DeepEqual(ref.Profiles, f.Profiles) {
			t.Fatalf("%s differs from %s:\n%+v\n%+v", f.Path, ref.Path, f, ref)
		}
	}
	if ref.Sections["metadata.ec2"]["listen"] != "127.0.0.1:9" || ref.Sections["check"]["memory"] != int64(2048) {
		t.Fatalf("unexpected model %+v", ref.Sections)
	}
	if len(ref.SHA256) != 64 {
		t.Fatalf("sha256 %q", ref.SHA256)
	}
}

func TestStrictErrorsNameFileAndKey(t *testing.T) {
	dir := t.TempDir()
	tests := []struct {
		name, doc string
		want      []string
	}{
		{"s1.toml", "[bogus]\nx = 1\n", []string{"s1.toml", `unknown section "bogus"`}},
		{"s2.toml", "[metadata.nope]\nx = 1\n", []string{"s2.toml", `unknown section "metadata.nope"`}},
		{"k1.toml", "[check]\nnope = 1\n", []string{"k1.toml", "check.nope", "unknown key"}},
		{"k2.yaml", "defaults:\n  nope: 1\n", []string{"k2.yaml", "defaults.nope", "unknown key"}},
		{"k3.json", `{"profiles":{"p":{"extends":"ec2","nope":1}}}`, []string{"k3.json", "profiles.p.nope"}},
		{"t1.toml", "[check]\nmemory = \"big\"\n", []string{"t1.toml", "check.memory", "integer"}},
		{"t2.toml", "[check]\ntimeout = 90\n", []string{"t2.toml", "check.timeout", "duration"}},
		{"t3.toml", "[check]\ntimeout = \"soon\"\n", []string{"t3.toml", "check.timeout", "duration"}},
		{"t4.yaml", "check:\n  verify-provisioning: \"yes\"\n", []string{"t4.yaml", "check.verify-provisioning", "boolean"}},
		{"l1.toml", "[check]\naccel = [\"kvm\"]\n", []string{"l1.toml", "check.accel", "not repeatable"}},
		{"l2.toml", "[check]\nassert-command = \"x\"\n", []string{"l2.toml", "check.assert-command", "requires a list"}},
		{"l3.toml", "[check]\nassert-command = [1]\n", []string{"l3.toml", "check.assert-command", "element 1"}},
		{"d1.toml", "[defaults]\nmemory = true\n", []string{"d1.toml", "defaults.memory"}},
		{"p1.toml", "[profiles.ec2]\nextends = \"gce\"\n", []string{"p1.toml", "profiles.ec2", "preset"}},
		{"p2.toml", "[profiles.x]\nextends = 3\n", []string{"p2.toml", "profiles.x.extends"}},
		{"e1.txt", "x", []string{"e1.txt", "unsupported extension"}},
		{"e2.json", "{} {}", []string{"e2.json", "trailing"}},
		{"e3.toml", "[check\n", []string{"e3.toml"}},
	}
	for _, tc := range tests {
		_, err := ReadFile(write(t, dir, tc.name, tc.doc), testSchema())
		if err == nil {
			t.Errorf("%s: want error", tc.name)
			continue
		}
		for _, w := range tc.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: error %q lacks %q", tc.name, err, w)
			}
		}
	}
}

func TestPartialSchemaToleratesForeignSections(t *testing.T) {
	s := &Schema{Partial: true, Commands: map[string][]Option{"msvm": {{Name: "cpus", Kind: KindInt, Default: int64(1)}}}}
	dir := t.TempDir()
	if _, err := ReadFile(write(t, dir, "ok.toml", "[check]\nanything = 1\n[defaults]\nzzz = 1\n[msvm]\ncpus = 2\n"), s); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(write(t, dir, "bad.toml", "[msvm]\ncpus = \"x\"\n"), s); err == nil {
		t.Fatal("msvm section must still be checked")
	}
	if _, err := ReadFile(write(t, dir, "bad2.toml", "[bogus]\n"), s); err == nil {
		t.Fatal("unknown section must still be rejected")
	}
}

func TestUserFileDiscovery(t *testing.T) {
	root := t.TempDir()
	if p, err := FindUserFile(filepath.Join(root, "missing")); err != nil || p != "" {
		t.Fatalf("none: %q %v", p, err)
	}
	dir := filepath.Join(root, "pouf")
	one := write(t, dir, "config.yml", "defaults: {accel: tcg}\n")
	if p, err := FindUserFile(dir); err != nil || p != one {
		t.Fatalf("one: %q %v", p, err)
	}
	write(t, dir, "config.toml", "")
	if _, err := FindUserFile(dir); err == nil || !strings.Contains(err.Error(), "ambiguous") || !strings.Contains(err.Error(), "config.toml") {
		t.Fatalf("ambiguous: %v", err)
	}
}

func TestDefaultUserDirXDGAndHome(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "/x/cfg")
	if got := DefaultUserDir(); got != "/x/cfg/pouf" {
		t.Fatalf("xdg: %q", got)
	}
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "/h/user")
	if got := DefaultUserDir(); got != "/h/user/.config/pouf" {
		t.Fatalf("home: %q", got)
	}
}

func TestLoadOrderAndNoUserConfig(t *testing.T) {
	root := t.TempDir()
	userDir := filepath.Join(root, "pouf")
	write(t, userDir, "config.toml", "[defaults]\naccel = \"user\"\nmemory = 1\n")
	a := write(t, root, "a.toml", "[defaults]\naccel = \"a\"\nmemory = 2\n")
	b := write(t, root, "b.json", `{"defaults":{"accel":"b"}}`)
	s := testSchema()

	cfg, err := Load(s, userDir, false, []string{a, b})
	if err != nil {
		t.Fatal(err)
	}
	res, err := cfg.Resolve("check", "")
	if err != nil {
		t.Fatal(err)
	}
	get := func(n string) Resolved { o, _ := res.get(n); return *o }
	if get("accel").Value != "b" || get("accel").File != b || get("memory").Value != int64(2) || get("memory").File != a {
		t.Fatalf("later file must win key by key: %+v", res.Options)
	}
	if len(res.Files) != 3 || res.Files[0].Path != filepath.Join(userDir, "config.toml") || res.Files[1].Path != a || res.Files[2].Path != b {
		t.Fatalf("files %+v", res.Files)
	}

	cfg, err = Load(s, userDir, true, []string{a})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Files) != 1 || cfg.Files[0].Path != a {
		t.Fatalf("no-user-config must skip the user file: %+v", cfg.Files)
	}
	cfg, _ = Load(s, userDir, false, []string{b, a})
	res, _ = cfg.Resolve("check", "")
	if o, _ := res.get("accel"); o.Value != "a" {
		t.Fatalf("order must matter: %+v", o)
	}
	if _, err := Load(s, userDir, false, []string{filepath.Join(root, "missing.toml")}); err == nil || !strings.Contains(err.Error(), "missing.toml") {
		t.Fatalf("missing file: %v", err)
	}
}

func TestProfileChainsAndSources(t *testing.T) {
	dir := t.TempDir()
	p := write(t, dir, "p.toml", `
[defaults]
memory = 1
[check]
memory = 2
accel = "sec"
[profiles.a]
extends = "gce"
memory = 3
assert-command = ["a1"]
[profiles.b]
extends = "a"
assert-command = ["b1", "b2"]
`)
	cfg, err := Load(testSchema(), "", true, []string{p})
	if err != nil {
		t.Fatal(err)
	}
	res, err := cfg.Resolve("check", "b")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(res.Chain, []string{"gce", "a", "b"}) || res.Preset != "gce" {
		t.Fatalf("chain %v preset %q", res.Chain, res.Preset)
	}
	want := map[string]struct {
		v any
		s string
	}{
		"memory":         {int64(3), "profile:a"},
		"accel":          {"sec", "[check]"},
		"assert-command": {[]string{"b1", "b2"}, "profile:b"},
		"timeout":        {"1m0s", "default"},
		"profile":        {"b", "flag"},
	}
	for n, w := range want {
		o, _ := res.get(n)
		if !reflect.DeepEqual(o.Value, w.v) || o.Source != w.s {
			t.Errorf("%s = %v from %s, want %v from %s", n, o.Value, o.Source, w.v, w.s)
		}
	}
	// A command with no profile option cannot take a profile.
	if _, err := cfg.Resolve("metadata.ec2", "b"); err == nil {
		t.Fatal("metadata.ec2 must reject a profile")
	}
}

func TestProfileGraphErrors(t *testing.T) {
	dir := t.TempDir()
	tests := []struct{ name, doc, want string }{
		{"cycle.toml", "[profiles.a]\nextends = \"b\"\n[profiles.b]\nextends = \"a\"\n", "cycle"},
		{"self.toml", "[profiles.a]\nextends = \"a\"\n", "cycle"},
		{"unknown.toml", "[profiles.a]\nextends = \"nope\"\n", `unknown profile "nope"`},
		{"noext.toml", "[profiles.a]\nmemory = 1\n", "extends is required"},
	}
	for _, tc := range tests {
		_, err := Load(testSchema(), "", true, []string{write(t, dir, tc.name, tc.doc)})
		if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), tc.name) {
			t.Errorf("%s: %v, want %q naming the file", tc.name, err, tc.want)
		}
	}
	// Profiles in different files extend each other.
	a := write(t, dir, "x.toml", "[profiles.a]\nextends = \"ec2\"\n")
	b := write(t, dir, "y.toml", "[profiles.b]\nextends = \"a\"\nmemory = 5\n")
	cfg, err := Load(testSchema(), "", true, []string{a, b})
	if err != nil {
		t.Fatal(err)
	}
	res, _ := cfg.Resolve("check", "b")
	if !reflect.DeepEqual(res.Chain, []string{"ec2", "a", "b"}) {
		t.Fatalf("chain %v", res.Chain)
	}
}

func TestProfileKeyInDefaultsAndSection(t *testing.T) {
	dir := t.TempDir()
	p := write(t, dir, "p.toml", "[defaults]\nprofile = \"a\"\n[check]\nprofile = \"b\"\n[profiles.a]\nextends = \"ec2\"\n[profiles.b]\nextends = \"azure\"\n")
	cfg, err := Load(testSchema(), "", true, []string{p})
	if err != nil {
		t.Fatal(err)
	}
	res, _ := cfg.Resolve("check", "")
	if res.Preset != "azure" || res.Selected != "b" {
		t.Fatalf("section must beat defaults: %+v", res)
	}
	res, _ = cfg.Resolve("check", "a")
	if res.Preset != "ec2" {
		t.Fatalf("flag must beat section: %+v", res)
	}
}

func TestResolvePathKinds(t *testing.T) {
	t.Setenv("HOME", "/home/u")
	file := "/etc/pouf/conf/c.toml"
	for _, tc := range []struct {
		kind    PathKind
		in, out string
	}{
		{PathAlways, "a/b", "/etc/pouf/conf/a/b"},
		{PathAlways, "../x", "/etc/pouf/x"},
		{PathAlways, "/abs/p", "/abs/p"},
		{PathAlways, "~/k", "/home/u/k"},
		{PathAlways, "", ""},
		{PathIfSlash, "qemu-system-x86_64", "qemu-system-x86_64"},
		{PathIfSlash, "bin/qemu", "/etc/pouf/conf/bin/qemu"},
		{PathIfSlash, "~/qemu", "/home/u/qemu"},
		{NotPath, "a/b", "a/b"},
	} {
		if got := resolvePaths(Option{Path: tc.kind}, tc.in, file); got != tc.out {
			t.Errorf("kind %d %q: got %v, want %q", tc.kind, tc.in, got, tc.out)
		}
	}
}
