// SPDX-License-Identifier: MIT OR Apache-2.0

package clusterspec

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"pouf/internal/provider/gce"
)

const testKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq1Z3V4a5n9o1m8Qm2b8y0l0b8m6m0kq2b3c4d5e6f7 pouf"

const specYAML = `
version: 1
overlay: lab
provider: gce
subnet: 172.31.16.0/20
report_dir: out
seed: lab-seed
clock: "2030-01-02T03:04:05+01:00"
defaults:
  image: images/base.qcow2
  image_sha256: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
  profile: gce
  args: [--arch, amd64, --firmware-code, fw/code.fd]
project:
  attributes: {enable-oslogin: "false"}
  ssh_keys: ["admin:` + testKey + `"]
instances:
  - name: web
    ip: 172.31.16.10
    args: [--memory, "2048"]
    user_data: |
      #cloud-config
      hostname: web
    ssh_keys: ["` + testKey + `"]
    metadata:
      attributes: {role: web}
      tags: [http]
    identity: {instance_id: "1234567890"}
  - name: db
    image: images/db.qcow2
    clock: 2031-01-01T00:00:00Z
    user_data_file: db-user-data
    startup_script: echo db
`

const specTOML = `
version = 1
overlay = "lab"
provider = "gce"
subnet = "172.31.16.0/20"
report_dir = "out"
seed = "lab-seed"
clock = "2030-01-02T03:04:05+01:00"

[defaults]
image = "images/base.qcow2"
image_sha256 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
profile = "gce"
args = ["--arch", "amd64", "--firmware-code", "fw/code.fd"]

[project]
attributes = { enable-oslogin = "false" }
ssh_keys = ["admin:` + testKey + `"]

[[instances]]
name = "web"
ip = "172.31.16.10"
args = ["--memory", "2048"]
user_data = """
#cloud-config
hostname: web
"""
ssh_keys = ["` + testKey + `"]
identity = { instance_id = "1234567890" }
[instances.metadata]
attributes = { role = "web" }
tags = ["http"]

[[instances]]
name = "db"
image = "images/db.qcow2"
clock = 2031-01-01T00:00:00Z
user_data_file = "db-user-data"
startup_script = "echo db"
`

func specJSON(t *testing.T) string {
	t.Helper()
	g, err := DecodeGeneric("s.yaml", []byte(specYAML))
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// writeSpec lays out a spec directory: the spec file, its file inputs and
// an images directory.
func writeSpec(t *testing.T, name, doc string) (dir, path string) {
	t.Helper()
	dir = t.TempDir()
	for p, body := range map[string]string{"db-user-data": "#cloud-config\nhostname: db\n", "images/base.qcow2": "base", "images/db.qcow2": "db", "fw/code.fd": "fw"} {
		full := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	path = filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, path
}

func load(t *testing.T, path string, opts Options) (*Plan, error) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	g, err := DecodeGeneric(path, data)
	if err != nil {
		return nil, err
	}
	if !Versioned(g) {
		t.Fatalf("%s is not versioned", path)
	}
	spec, err := Decode(g)
	if err != nil {
		return nil, err
	}
	opts.SpecPath, opts.SpecData = path, data
	return Resolve(spec, opts)
}

func TestEveryFormatDecodesTheSameSpec(t *testing.T) {
	var specs []*Spec
	for name, doc := range map[string]string{"s.yaml": specYAML, "s.yml": specYAML, "s.toml": specTOML, "s.json": specJSON(t)} {
		g, err := DecodeGeneric(name, []byte(doc))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		spec, err := Decode(g)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		specs = append(specs, spec)
	}
	for _, s := range specs[1:] {
		a, b := *specs[0], *s
		// TOML has its own datetime type; it decodes to the same instant.
		a.Instances = append([]Instance(nil), a.Instances...)
		b.Instances = append([]Instance(nil), b.Instances...)
		a.Instances[1].Clock, b.Instances[1].Clock = "", ""
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("formats differ:\n%+v\n%+v", a, b)
		}
	}
	s := specs[0]
	if s.Version != 1 || s.Subnet != "172.31.16.0/20" || s.Defaults.Profile != "gce" || s.Instances[0].Metadata.Attributes["role"] != "web" ||
		*s.Instances[0].UserData != "#cloud-config\nhostname: web\n" || s.Instances[1].UserDataFile != "db-user-data" {
		t.Fatalf("decoded %+v", s)
	}
}

func TestUnknownKeysNamePath(t *testing.T) {
	for doc, want := range map[string]string{
		`{"version":1,"bogus":1}`:                "unknown key bogus",
		`{"version":1,"defaults":{"imgae":"x"}}`: "unknown key defaults.imgae",
		`{"version":1,"instances":[{"name":"a"},{"name":"b","metadata":{"colour":1}}]}`: "unknown key instances[1].metadata.colour",
		`{"version":1,"instances":[{"name":"a","identity":{"id":"x"}}]}`:                "unknown key instances[0].identity.id",
		`{"version":1,"project":{"tags":[]}}`:                                           "unknown key project.tags",
		`{"version":2}`:                                                                 "version 2 is not supported",
		`{"version":"1"}`:                                                               "version 1 is not supported",
	} {
		g, err := DecodeGeneric("s.json", []byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Decode(g); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", doc, err, want)
		}
	}
	// Free-form maps and the informational resolved block are not checked.
	g, _ := DecodeGeneric("s.json", []byte(`{"version":1,"provider":"gce","project":{"attributes":{"any-key":"v"}},"resolved":{"whatever":{"x":1}},"instances":[{"name":"a"}]}`))
	if _, err := Decode(g); err != nil {
		t.Fatal(err)
	}
	if Versioned(map[string]any{"provider": "ec2"}) || !Versioned(map[string]any{"version": 1.0}) {
		t.Fatal("Versioned")
	}
}

func TestResolveDefaultsPathsAndArgs(t *testing.T) {
	dir, path := writeSpec(t, "lab.yaml", specYAML)
	// Paths resolve against the spec's directory, not the current one.
	t.Chdir(t.TempDir())
	p, err := load(t, path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if p.ReportDir != filepath.Join(dir, "out") || p.Seed != "lab-seed" || p.SeedGenerated || p.Subnet.String() != "172.31.16.0/20" || p.Clock != "2030-01-02T02:04:05Z" {
		t.Fatalf("plan %+v", p)
	}
	web, db := p.Instances[0], p.Instances[1]
	if web.Image != filepath.Join(dir, "images/base.qcow2") || web.ImageSHA256 != strings.Repeat("a", 64) || web.Profile != "gce" || web.IP.String() != "172.31.16.10" || web.Clock != p.Clock {
		t.Fatalf("web %+v", web)
	}
	// An instance image does not inherit the default digest.
	if db.Image != filepath.Join(dir, "images/db.qcow2") || db.ImageSHA256 != "" || db.IP.IsValid() || db.Clock != "2031-01-01T00:00:00Z" || db.OwnClock != db.Clock {
		t.Fatalf("db %+v", db)
	}
	inputs := filepath.Join(dir, "out", "web", "inputs")
	want := []string{
		"--network", "overlay:lab", "--instance-name", "web", "--output", filepath.Join(dir, "out", "web"), "--metadata", "gce", "--seed", "lab-seed",
		"--instance-id", "1234567890", "--clock", "2030-01-02T02:04:05Z", "--image-sha256", strings.Repeat("a", 64),
		"--user-data", filepath.Join(inputs, "user-data"), "--ssh-key", filepath.Join(inputs, "ssh-key.pub"), "--gce-metadata", filepath.Join(inputs, "gce-metadata.json"),
		"--arch", "amd64", "--firmware-code", filepath.Join(dir, "fw/code.fd"), "--memory", "2048", filepath.Join(dir, "images/base.qcow2"),
	}
	if !reflect.DeepEqual(web.Args, want) {
		t.Fatalf("web args\n%q\nwant\n%q", web.Args, want)
	}
	dbIn := filepath.Join(dir, "out", "db", "inputs")
	if got := strings.Join(db.Args, " "); !strings.Contains(got, "--user-data "+filepath.Join(dir, "db-user-data")) ||
		!strings.Contains(got, "--startup-script "+filepath.Join(dbIn, "startup-script")) || !strings.Contains(got, "--gce-metadata "+filepath.Join(dbIn, "gce-metadata.json")) ||
		strings.Contains(got, "--memory") || !strings.HasSuffix(got, filepath.Join(dir, "images/db.qcow2")) {
		t.Fatalf("db args %s", got)
	}
	if len(db.Files) != 1 || db.Files[0].Key != "user_data_file" || db.Files[0].SHA256 == "" {
		t.Fatalf("db files %+v", db.Files)
	}
	// --report-dir replaces report_dir and is relative to the current directory.
	cwd, _ := os.Getwd()
	p2, err := load(t, path, Options{ReportDir: "again"})
	if err != nil || p2.ReportDir != filepath.Join(cwd, "again") || !strings.Contains(strings.Join(p2.Instances[0].Args, " "), filepath.Join(cwd, "again", "web")) {
		t.Fatalf("report dir override %v %+v", err, p2)
	}
}

func TestInlineInputsArePrivateAndProjectMerges(t *testing.T) {
	dir, path := writeSpec(t, "lab.yaml", specYAML)
	p, err := load(t, path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(p.ReportDir, 0o755); err != nil {
		t.Fatal(err)
	}
	created, err := p.WriteInputs()
	if err != nil {
		t.Fatal(err)
	}
	if len(created) != 2+3+2+2 {
		t.Fatalf("created %q", created)
	}
	inputs := filepath.Join(dir, "out", "web", "inputs")
	if fi, err := os.Stat(inputs); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("inputs dir %v %v", fi, err)
	}
	for file, want := range map[string]string{"user-data": "#cloud-config\nhostname: web\n", "ssh-key.pub": testKey + "\n"} {
		fi, err := os.Stat(filepath.Join(inputs, file))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", file, fi, err)
		}
		if data, _ := os.ReadFile(filepath.Join(inputs, file)); string(data) != want {
			t.Fatalf("%s = %q", file, data)
		}
	}
	// Project metadata reaches every instance's --gce-metadata.
	for _, name := range []string{"web", "db"} {
		f, err := os.Open(filepath.Join(dir, "out", name, "inputs", "gce-metadata.json"))
		if err != nil {
			t.Fatal(err)
		}
		u, err := gce.DecodeUpdate(f)
		f.Close()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if *u.ProjectAttributes["enable-oslogin"] != "false" || *u.ProjectAttributes["ssh-keys"] != "admin:"+testKey {
			t.Fatalf("%s project attributes %+v", name, u.ProjectAttributes)
		}
		if name == "web" && (*u.InstanceAttributes["role"] != "web" || u.Tags == nil || (*u.Tags)[0] != "http") {
			t.Fatalf("web metadata %+v", u)
		}
		if name == "db" && (u.InstanceAttributes != nil || u.Tags != nil) {
			t.Fatalf("db metadata %+v", u)
		}
	}
	// Writing again refuses to replace an input.
	if _, err := p.WriteInputs(); err == nil {
		t.Fatal("inputs overwritten")
	}
}

func TestSeedGeneratedWhenAbsent(t *testing.T) {
	_, path := writeSpec(t, "s.json", `{"version":1,"provider":"ec2","report_dir":"out","instances":[{"name":"a","image":"images/base.qcow2"}]}`)
	p, err := load(t, path, Options{NewSeed: func() (string, error) { return "drawn", nil }})
	if err != nil {
		t.Fatal(err)
	}
	if p.Seed != "drawn" || !p.SeedGenerated || !strings.Contains(strings.Join(p.Instances[0].Args, " "), "--seed drawn") {
		t.Fatalf("plan %+v", p)
	}
	p, err = load(t, path, Options{})
	if err != nil || len(p.Seed) != 64 {
		t.Fatalf("random seed %q %v", p.Seed, err)
	}
	lock := p.Lock(nil, LockInfo{})
	if lock.Seed != p.Seed || lock.Resolved.SeedSource != "generated" || lock.Subnet != DefaultSubnet || !lock.Resolved.Hermetic {
		t.Fatalf("lock %+v %+v", lock, lock.Resolved)
	}
}

func TestResolveRejects(t *testing.T) {
	img := `"image":"images/base.qcow2"`
	ok := `{"name":"a",` + img + `}`
	spec := func(top, inst string) string {
		return `{"version":1,"report_dir":"out"` + top + `,"instances":[` + inst + `]}`
	}
	ec2 := `,"provider":"ec2"`
	gceP := `,"provider":"gce"`
	for name, tc := range map[string]struct{ doc, want string }{
		"provider":          {spec(`,"provider":"aws"`, ok), "provider"},
		"overlay":           {spec(ec2+`,"overlay":"Bad"`, ok), "overlay name"},
		"mtu":               {spec(ec2+`,"mtu":20`, ok), "mtu"},
		"egress":            {spec(ec2+`,"egress":"open"`, ok), "--egress must be"},
		"subnet":            {spec(ec2+`,"subnet":"nope"`, ok), "subnet"},
		"subnet v6":         {spec(ec2+`,"subnet":"fd00::/64"`, ok), "subnet"},
		"seed":              {spec(ec2+`,"seed":"a\u0001b"`, ok), "seed"},
		"clock":             {spec(ec2+`,"clock":"tomorrow"`, ok), "clock"},
		"instance clock":    {spec(ec2, `{"name":"a",`+img+`,"clock":"2030-01-01T00:00:00.5Z"}`), "whole seconds"},
		"report_dir":        {`{"version":1,"provider":"ec2","instances":[` + ok + `]}`, "report_dir is required"},
		"no instances":      {spec(ec2, ``), "0 instances"},
		"name":              {spec(ec2, `{"name":"A",`+img+`}`), "DNS label"},
		"reserved":          {spec(ec2, `{"name":"gateway",`+img+`}`), "reserved"},
		"duplicate":         {spec(ec2, ok+","+ok), "duplicate"},
		"ip":                {spec(ec2, `{"name":"a",`+img+`,"ip":"10.0.2"}`), "IPv4 address"},
		"no image":          {spec(ec2, `{"name":"a"}`), "no image"},
		"two images":        {spec(ec2, `{"name":"a","image":"x","args":["y"]}`), "args must not name an image"},
		"default and arg":   {spec(ec2+`,"defaults":{"image":"x"}`, `{"name":"a","args":["y"]}`), "defaults.image is set"},
		"args two images":   {spec(ec2, `{"name":"a","args":["x","y"]}`), "2 images"},
		"defaults image":    {spec(ec2+`,"defaults":{"args":["x"]}`, ok), "defaults.args must not name an image"},
		"default digest":    {spec(ec2+`,"defaults":{"image_sha256":"`+strings.Repeat("a", 64)+`"}`, ok), "requires defaults.image"},
		"digest":            {spec(ec2, `{"name":"a",`+img+`,"image_sha256":"xyz"}`), "64 hexadecimal"},
		"owned network":     {spec(ec2, `{"name":"a",`+img+`,"args":["--network","none"]}`), "--network is set by the cluster"},
		"owned seed":        {spec(ec2, `{"name":"a",`+img+`,"args":["--seed","x"]}`), "--seed is set by the spec's seed key"},
		"owned user-data":   {spec(ec2+`,"defaults":{"args":["--user-data","x"]}`, ok), "defaults.args: --user-data is set by user_data"},
		"owned profile":     {spec(ec2, `{"name":"a",`+img+`,"args":["--profile=ec2"]}`), "--profile is set by the profile key"},
		"unknown option":    {spec(ec2, `{"name":"a",`+img+`,"args":["--bogus"]}`), "unknown option --bogus"},
		"instance id ec2":   {spec(ec2, `{"name":"a",`+img+`,"identity":{"instance_id":"123"}}`), "EC2 --instance-id"},
		"instance id none":  {spec(`,"provider":"none"`, `{"name":"a",`+img+`,"identity":{"instance_id":"i-0123456789abcdef0"}}`), "identity.instance_id"},
		"inline and file":   {spec(ec2, `{"name":"a",`+img+`,"user_data":"x","user_data_file":"db-user-data"}`), "set user_data or user_data_file, not both"},
		"digest inline":     {spec(ec2, `{"name":"a",`+img+`,"user_data":"x","user_data_sha256":"`+strings.Repeat("a", 64)+`"}`), "user_data_sha256 requires user_data_file"},
		"digest alone":      {spec(ec2, `{"name":"a",`+img+`,"ssh_key_sha256":"`+strings.Repeat("a", 64)+`"}`), "ssh_key_sha256 requires ssh_key_file"},
		"missing file":      {spec(ec2, `{"name":"a",`+img+`,"user_data_file":"absent"}`), "user_data_file"},
		"file mismatch":     {spec(ec2, `{"name":"a",`+img+`,"user_data_file":"db-user-data","user_data_sha256":"`+strings.Repeat("b", 64)+`"}`), "the input changed"},
		"startup on ec2":    {spec(ec2, `{"name":"a",`+img+`,"startup_script":"x"}`), "startup_script requires provider gce"},
		"azure data on gce": {spec(gceP, `{"name":"a",`+img+`,"azure_user_data":"x"}`), "azure_user_data requires provider azure"},
		"user data on none": {spec(`,"provider":"none"`, `{"name":"a",`+img+`,"user_data":"x"}`), "user_data requires provider"},
		"keys on none":      {spec(`,"provider":"none"`, `{"name":"a",`+img+`,"ssh_keys":["`+testKey+`"]}`), "ssh_keys and ssh_key_file require"},
		"two keys":          {spec(ec2, `{"name":"a",`+img+`,"ssh_keys":["`+testKey+`","`+testKey+`"]}`), "holds 2 keys"},
		"bad key":           {spec(ec2, `{"name":"a",`+img+`,"ssh_keys":["nope"]}`), "not an SSH public key"},
		"key and file":      {spec(ec2, `{"name":"a",`+img+`,"ssh_keys":["`+testKey+`"],"ssh_key_file":"x"}`), "not both"},
		"metadata on ec2":   {spec(ec2, `{"name":"a",`+img+`,"metadata":{"tags":["x"]}}`), "metadata requires provider gce"},
		"metadata on azure": {spec(`,"provider":"azure"`, `{"name":"a",`+img+`,"metadata":{"tags":["x"]}}`), "metadata requires provider gce"},
		"project on ec2":    {spec(ec2+`,"project":{"attributes":{"a":"b"}}`, ok), "project requires provider gce"},
		"project key":       {spec(gceP+`,"project":{"ssh_keys":["`+testKey+`"]}`, ok), "USER:KEY"},
		"project both keys": {spec(gceP+`,"project":{"attributes":{"ssh-keys":"x"},"ssh_keys":["u:`+testKey+`"]}`, ok), "not both"},
	} {
		t.Run(name, func(t *testing.T) {
			_, path := writeSpec(t, "s.json", tc.doc)
			_, err := load(t, path, Options{})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestLockRoundTrip(t *testing.T) {
	dir, path := writeSpec(t, "lab.yaml", specYAML)
	p, err := load(t, path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	lock := p.Lock([]Outcome{
		{Name: "web", IP: "172.31.16.10", InstanceID: "1234567890", ImageSHA256: strings.Repeat("a", 64), MAC: "02:00:ac:1f:10:0a", Status: "passed", QEMUBinary: "/q", QEMUVersion: "11"},
		{Name: "db", IP: "172.31.16.4", InstanceID: "42", ImageSHA256: strings.Repeat("c", 64), MAC: "02:00:ac:1f:10:04", Status: "failed"},
	}, LockInfo{PoufVersion: "pouf dev", Subnet: "172.31.16.0/20", Gateway: "172.31.16.1", Egress: "denied", Verdict: "1 of 2 instances did not pass"})
	out := filepath.Join(dir, "out")
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	lockPath, err := WriteLock(out, lock)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(lockPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("lockfile mode %v %v", fi, err)
	}
	data, _ := os.ReadFile(lockPath)
	text := string(data)
	for _, want := range []string{"version: 1", "seed: lab-seed", "ip: 172.31.16.4", "instance_id: \"42\"", "user_data_sha256: ", "hermetic: true", "mac: 02:00:ac:1f:10:04", "qemu_binary: /q", "hostname: web"} {
		if !strings.Contains(text, want) {
			t.Errorf("lockfile lacks %q:\n%s", want, text)
		}
	}
	// File contents are never copied, only digests.
	if strings.Contains(text, "hostname: db") {
		t.Fatalf("lockfile copies a file input:\n%s", text)
	}
	// Loading the lockfile from elsewhere reproduces the same arguments,
	// with the leases, IDs and digests now explicit.
	t.Chdir(t.TempDir())
	p2, err := load(t, lockPath, Options{ReportDir: out})
	if err != nil {
		t.Fatal(err)
	}
	for i, in := range p2.Instances {
		orig := p.Instances[i]
		if in.IP.String() != lock.Instances[i].IP || in.InstanceID != lock.Instances[i].Identity.InstanceID || in.ImageSHA256 != lock.Instances[i].ImageSHA256 || in.Image != orig.Image || in.Clock != orig.Clock {
			t.Errorf("%s: %+v", in.Name, in)
		}
		strip := func(args []string) []string {
			var out []string
			for j := 0; j < len(args); j++ {
				if args[j] == "--instance-id" || args[j] == "--image-sha256" {
					j++
					continue
				}
				out = append(out, args[j])
			}
			return out
		}
		if !reflect.DeepEqual(strip(in.Args), strip(orig.Args)) {
			t.Errorf("%s args\n%q\n%q", in.Name, in.Args, orig.Args)
		}
		if !reflect.DeepEqual(in.Inputs, orig.Inputs) {
			t.Errorf("%s inputs differ", in.Name)
		}
	}
	// A lockfile is a fixed point.
	lock2 := p2.Lock([]Outcome{
		{Name: "web", IP: "172.31.16.10", InstanceID: "1234567890", ImageSHA256: strings.Repeat("a", 64), MAC: "02:00:ac:1f:10:0a", Status: "passed", QEMUBinary: "/q", QEMUVersion: "11"},
		{Name: "db", IP: "172.31.16.4", InstanceID: "42", ImageSHA256: strings.Repeat("c", 64), MAC: "02:00:ac:1f:10:04", Status: "failed"},
	}, LockInfo{PoufVersion: "pouf dev", Subnet: "172.31.16.0/20", Gateway: "172.31.16.1", Egress: "denied", Verdict: "1 of 2 instances did not pass"})
	lock2.Resolved.Spec, lock2.Resolved.SpecSHA256 = lock.Resolved.Spec, lock.Resolved.SpecSHA256
	if !reflect.DeepEqual(lock, lock2) {
		t.Fatalf("lock of a lock differs:\n%+v\n%+v", lock, lock2)
	}
	// A changed file input fails resolution, so nothing can boot.
	if err := os.WriteFile(filepath.Join(dir, "db-user-data"), []byte("changed"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := load(t, lockPath, Options{ReportDir: out}); err == nil || !strings.Contains(err.Error(), "the input changed") {
		t.Fatalf("changed input: %v", err)
	}
}
