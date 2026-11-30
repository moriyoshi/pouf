// SPDX-License-Identifier: MIT OR Apache-2.0

package clusterspec

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// argSpec names a file through every path-valued option a version 1 spec
// accepts in args.
const argSpec = `
version: 1
provider: ec2
report_dir: out
seed: s
defaults:
  image: images/base.qcow2
  args: [--arch, amd64, --firmware-code, fw/code.fd, --firmware-vars=fw/vars.fd, --config, c.toml]
instances:
  - name: a
    args: [--verify-reprovisioning, --reprovision-user-data, r.yaml, --azure-arm64-tcg-plugin, plug.so,
           --azure-arm64-tcg-efi-boot, boot.raw, --nitro-uefi-chainloader, chain.efi, --qemu-binary, bin/qemu]
  - name: b
`

var argFiles = map[string]string{
	"fw/code.fd": "code", "fw/vars.fd": "vars", "c.toml": "", "r.yaml": "#cloud-config\n",
	"plug.so": "plugin", "boot.raw": "boot", "chain.efi": "chain", "bin/qemu": "qemu",
}

func writeArgSpec(t *testing.T, doc string) (dir, path string) {
	t.Helper()
	dir, path = writeSpec(t, "s.yaml", doc)
	for p, body := range argFiles {
		write(t, filepath.Join(dir, p), body)
	}
	return dir, path
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

// The lockfile pins every file that a path-valued option in defaults.args
// or an instance's args names, and a rerun with a changed one fails.
func TestLockPinsEveryPathValuedArg(t *testing.T) {
	dir, path := writeArgSpec(t, argSpec)
	p, err := load(t, path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	abs := func(p string) string { return filepath.Join(dir, p) }
	wantDefaults := map[string]string{abs("fw/code.fd"): sum("code"), abs("fw/vars.fd"): sum("vars"), abs("c.toml"): sum("")}
	wantA := map[string]string{abs("r.yaml"): sum("#cloud-config\n"), abs("plug.so"): sum("plugin"), abs("boot.raw"): sum("boot"), abs("chain.efi"): sum("chain"), abs("bin/qemu"): sum("qemu")}
	if !reflect.DeepEqual(p.DefaultArgDigests, wantDefaults) || !reflect.DeepEqual(p.Instances[0].ArgDigests, wantA) || p.Instances[1].ArgDigests != nil {
		t.Fatalf("digests\n%v\n%v\n%v", p.DefaultArgDigests, p.Instances[0].ArgDigests, p.Instances[1].ArgDigests)
	}
	lock := p.Lock(nil, LockInfo{})
	if !reflect.DeepEqual(lock.Defaults.ArgDigests, wantDefaults) || !reflect.DeepEqual(lock.Instances[0].ArgDigests, wantA) || lock.Instances[1].ArgDigests != nil {
		t.Fatalf("lock %+v %+v", lock.Defaults, lock.Instances)
	}
	out := filepath.Join(dir, "out")
	write(t, filepath.Join(out, "x"), "")
	lockPath, err := WriteLock(out, lock)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(lockPath)
	if !strings.Contains(string(data), "arg_digests:\n") || !strings.Contains(string(data), abs("chain.efi")+": "+sum("chain")) {
		t.Fatalf("lockfile:\n%s", data)
	}
	// The lockfile loads from anywhere and is a fixed point.
	t.Chdir(t.TempDir())
	again := filepath.Join(t.TempDir(), "again")
	p2, err := load(t, lockPath, Options{ReportDir: again})
	if err != nil {
		t.Fatal(err)
	}
	if lock2 := p2.Lock(nil, LockInfo{}); !reflect.DeepEqual(lock2.Defaults, lock.Defaults) || !reflect.DeepEqual(lock2.Instances[0].ArgDigests, wantA) {
		t.Fatalf("lock of the lock %+v %+v", lock2.Defaults, lock2.Instances[0])
	}
	// A changed file fails resolution, which precedes any write or boot,
	// and the error names the option and the path.
	for file, want := range map[string]string{
		"fw/vars.fd": "cluster spec: defaults.args: --firmware-vars " + abs("fw/vars.fd") + " has SHA-256 " + sum("changed") + ", but arg_digests pins " + sum("vars") + "; the input changed",
		"r.yaml":     "cluster spec: instances[0] (a): args: --reprovision-user-data " + abs("r.yaml") + " has SHA-256 " + sum("changed") + ", but arg_digests pins",
		"bin/qemu":   "args: --qemu-binary " + abs("bin/qemu") + " has SHA-256",
	} {
		write(t, abs(file), "changed")
		if _, err := load(t, lockPath, Options{ReportDir: again}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", file, err, want)
		}
		write(t, abs(file), argFiles[file])
	}
	// So does a missing one.
	if err := os.Remove(abs("plug.so")); err != nil {
		t.Fatal(err)
	}
	if _, err := load(t, lockPath, Options{ReportDir: again}); err == nil || !strings.Contains(err.Error(), "args: --azure-arm64-tcg-plugin: open "+abs("plug.so")) {
		t.Fatalf("missing: %v", err)
	}
	if _, err := os.Stat(again); !os.IsNotExist(err) {
		t.Fatalf("resolution wrote %s: %v", again, err)
	}
}

// A spec may pin args itself: keys resolve like the options they pin.
func TestHandWrittenArgDigests(t *testing.T) {
	pinned := func(defaults, inst string) string {
		doc := strings.Replace(argSpec, "  args: [--arch", "  arg_digests: {"+defaults+"}\n  args: [--arch", 1)
		return strings.Replace(doc, "  - name: b\n", "  - name: b\n    args: [--firmware-code, fw/code.fd]\n    arg_digests: {"+inst+"}\n", 1)
	}
	// A wrong pin fails.
	_, path := writeArgSpec(t, pinned(`fw/code.fd: `+sum("other"), ``))
	if _, err := load(t, path, Options{}); err == nil || !strings.Contains(err.Error(), "defaults.args: --firmware-code") || !strings.Contains(err.Error(), "but arg_digests pins "+sum("other")) {
		t.Fatalf("wrong pin: %v", err)
	}
	// Matching pins are honored and normalized; the lockfile keys are the
	// resolved values.
	dir, path := writeArgSpec(t, pinned(`fw/code.fd: `+strings.ToUpper(sum("code"))+`, "./c.toml": `+sum(""), `fw/code.fd: `+sum("code")))
	p, err := load(t, path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	lock := p.Lock(nil, LockInfo{})
	if lock.Defaults.ArgDigests[filepath.Join(dir, "fw/code.fd")] != sum("code") || lock.Defaults.ArgDigests[filepath.Join(dir, "c.toml")] != sum("") ||
		!reflect.DeepEqual(lock.Instances[1].ArgDigests, map[string]string{filepath.Join(dir, "fw/code.fd"): sum("code")}) {
		t.Fatalf("lock %+v %+v", lock.Defaults.ArgDigests, lock.Instances[1].ArgDigests)
	}
}

func TestArgDigestsRejects(t *testing.T) {
	good := sum("code")
	for name, tc := range map[string]struct{ defaults, inst, want string }{
		"unknown path":        {`nothing.bin: ` + good, ``, `defaults.arg_digests: "nothing.bin" is not the value of a path-valued option in args`},
		"image":               {``, `images/base.qcow2: ` + good, `instances[1] (b): arg_digests: "images/base.qcow2" is not the value`},
		"defaults path":       {``, `fw/vars.fd: ` + sum("vars"), `instances[1] (b): arg_digests: "fw/vars.fd" is not the value`},
		"not a path option":   {`amd64: ` + good, ``, `"amd64" is not the value`},
		"empty key":           {`"": ` + good, ``, `"" is not the value`},
		"malformed digest":    {`fw/code.fd: abc`, ``, `defaults.arg_digests: "fw/code.fd" must be 64 hexadecimal digits`},
		"non-hex digest":      {`fw/code.fd: ` + strings.Repeat("z", 64), ``, `must be 64 hexadecimal digits`},
		"same file twice":     {`fw/code.fd: ` + good + `, ./fw/code.fd: ` + good, ``, `both pin`},
		"bare name not found": {``, `qemu-not-in-path-xyz: ` + good, `"qemu-not-in-path-xyz" is not the value`},
	} {
		t.Run(name, func(t *testing.T) {
			doc := strings.Replace(argSpec, "  args: [--arch", "  arg_digests: {"+tc.defaults+"}\n  args: [--arch", 1)
			doc = strings.Replace(doc, "  - name: b\n", "  - name: b\n    args: [--firmware-code, fw/code.fd]\n    arg_digests: {"+tc.inst+"}\n", 1)
			_, path := writeArgSpec(t, doc)
			if _, err := load(t, path, Options{}); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
	// Type errors come from the decoder.
	for doc, want := range map[string]string{
		`{"version":1,"instances":[{"name":"a","arg_digests":["x"]}]}`:            "cannot unmarshal",
		`{"version":1,"instances":[{"name":"a","arg_digests":{"x":1}}]}`:          "cannot unmarshal",
		`{"version":1,"defaults":{"arg_digests":{"x":{"y":"z"}}},"instances":[]}`: "cannot unmarshal",
	} {
		g, err := DecodeGeneric("s.json", []byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Decode(g); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", doc, err, want)
		}
	}
	// An unpinned file must exist, or there is nothing to pin.
	doc := strings.Replace(argSpec, "nitro-uefi-chainloader, chain.efi", "nitro-uefi-chainloader, absent.efi", 1)
	dir, path := writeArgSpec(t, doc)
	if _, err := load(t, path, Options{}); err == nil || !strings.Contains(err.Error(), "instances[0] (a): args: --nitro-uefi-chainloader: open "+filepath.Join(dir, "absent.efi")) {
		t.Fatalf("absent: %v", err)
	}
	// A directory is not a file input.
	doc = strings.Replace(argSpec, "nitro-uefi-chainloader, chain.efi", "nitro-uefi-chainloader, fw", 1)
	_, path = writeArgSpec(t, doc)
	if _, err := load(t, path, Options{}); err == nil || !strings.Contains(err.Error(), "is not a regular file") {
		t.Fatalf("directory: %v", err)
	}
}

// A bare --qemu-binary command name is found in PATH at run time, so the
// lockfile pins the executable the run reported, under the command name,
// and a rerun checks what PATH finds then.
func TestLockPinsReportedQEMUCommand(t *testing.T) {
	bin := t.TempDir()
	exe := filepath.Join(bin, "qemu-pouf-test")
	write(t, exe, "qemu v1")
	t.Setenv("PATH", bin)
	doc := strings.Replace(argSpec, "--qemu-binary, bin/qemu]", "--qemu-binary, qemu-pouf-test]", 1)
	// Defaults name another command, which only b runs with.
	doc = strings.Replace(doc, "--config, c.toml]", "--config, c.toml, --qemu-binary, qemu-default]", 1)
	dir, path := writeArgSpec(t, doc)
	write(t, filepath.Join(bin, "qemu-default"), "default")
	p, err := load(t, path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := p.Instances[0].ArgDigests["qemu-pouf-test"]; ok {
		t.Fatal("an unpinned command was digested at load")
	}
	// Without a reported binary nothing is pinned.
	if lock := p.Lock(nil, LockInfo{}); lock.Instances[0].ArgDigests["qemu-pouf-test"] != "" || lock.Defaults.ArgDigests["qemu-default"] != "" {
		t.Fatalf("pinned without a report: %+v", lock.Instances[0].ArgDigests)
	}
	lock := p.Lock([]Outcome{{Name: "a", QEMUBinary: exe}, {Name: "b", QEMUBinary: filepath.Join(bin, "qemu-default")}}, LockInfo{})
	if lock.Instances[0].ArgDigests["qemu-pouf-test"] != sum("qemu v1") || lock.Defaults.ArgDigests["qemu-default"] != sum("default") || lock.Instances[1].ArgDigests != nil {
		t.Fatalf("lock %+v %+v %+v", lock.Defaults.ArgDigests, lock.Instances[0].ArgDigests, lock.Instances[1].ArgDigests)
	}
	out := filepath.Join(dir, "out")
	write(t, filepath.Join(out, "x"), "")
	lockPath, err := WriteLock(out, lock)
	if err != nil {
		t.Fatal(err)
	}
	again := filepath.Join(t.TempDir(), "again")
	p2, err := load(t, lockPath, Options{ReportDir: again})
	if err != nil {
		t.Fatal(err)
	}
	// Pins survive a lock of the lock without reports.
	if lock2 := p2.Lock(nil, LockInfo{}); lock2.Instances[0].ArgDigests["qemu-pouf-test"] != sum("qemu v1") || lock2.Defaults.ArgDigests["qemu-default"] != sum("default") {
		t.Fatalf("lock of the lock %+v", lock2.Instances[0].ArgDigests)
	}
	write(t, exe, "qemu v2")
	if _, err := load(t, lockPath, Options{ReportDir: again}); err == nil || !strings.Contains(err.Error(), "instances[0] (a): args: --qemu-binary qemu-pouf-test ("+exe+") has SHA-256 "+sum("qemu v2")) {
		t.Fatalf("changed binary: %v", err)
	}
	t.Setenv("PATH", t.TempDir())
	if _, err := load(t, lockPath, Options{ReportDir: again}); err == nil || !strings.Contains(err.Error(), "args: --qemu-binary qemu-default") {
		t.Fatalf("not in PATH: %v", err)
	}
}
