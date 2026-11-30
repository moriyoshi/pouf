// SPDX-License-Identifier: MIT OR Apache-2.0

package e2e

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

// runSource runs scenario source in a fresh harness and returns its error and
// log output.
func runSource(t *testing.T, src string, mutate func(*Options)) (error, string, *Harness) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "s.star")
	if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	opts := Options{Dir: filepath.Join(dir, "art"), Out: &out}
	if err := os.MkdirAll(opts.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(&opts)
	}
	h := New(opts)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return h.RunFile(ctx, path), out.String(), h
}

func TestAssertBuiltins(t *testing.T) {
	cases := []struct {
		name, src, wantErr string
	}{
		{"eq pass", `assert_eq([1, "a"], [1, "a"], "same")`, ""},
		{"eq fail", `assert_eq(1, 2, "numbers")`, "assert_eq failed: got 1, want 2: numbers"},
		{"true pass", `assert_true(1 == 1)`, ""},
		{"true fail", `assert_true("" , "empty is false")`, "assert_true failed: empty is false"},
		{"contains pass", `assert_contains("hello world", "o w")`, ""},
		{"contains fail", `assert_contains("hello", "xyz", "needle")`, `"hello" does not contain "xyz": needle`},
		{"fail", `fail("boom")`, "scenario failed: boom"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err, _, _ := runSource(t, tc.src, nil)
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected error %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("error %v, want %q", err, tc.wantErr)
			}
			if _, skipped := SkipReason(err); skipped {
				t.Fatalf("an assertion is not a skip: %v", err)
			}
		})
	}
}

func TestErrorsCarryTheStarlarkCallStack(t *testing.T) {
	err, _, _ := runSource(t, "def check(x):\n    assert_eq(x, 2, \"deep\")\n\ncheck(1)\n", nil)
	var se *ScenarioError
	if !errors.As(err, &se) {
		t.Fatalf("error %T %v is not a ScenarioError", err, err)
	}
	for _, want := range []string{"in check", "in <toplevel>", "assert_eq"} {
		if !strings.Contains(se.Backtrace, want) {
			t.Errorf("backtrace lacks %q:\n%s", want, se.Backtrace)
		}
	}
	if !strings.Contains(err.Error(), "deep") {
		t.Errorf("message lost: %v", err)
	}
}

func TestRequireEnvSkipsTheScenario(t *testing.T) {
	env := map[string]string{"SET": "value", "EMPTY": ""}
	mutate := func(o *Options) {
		o.Getenv = func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	}
	err, _, _ := runSource(t, `v = require_env("SET")
assert_eq(v, "value")
log("reached")
require_env("UNSET")
fail("not reached")`, mutate)
	reason, skipped := SkipReason(err)
	if !skipped || !strings.Contains(reason, "UNSET") {
		t.Fatalf("err %v, want a skip naming UNSET", err)
	}
	err, _, _ = runSource(t, `require_env("EMPTY")`, mutate)
	if _, skipped := SkipReason(err); !skipped {
		t.Fatalf("an empty variable must count as unset: %v", err)
	}
	err, _, _ = runSource(t, `skip("no hardware")`, mutate)
	if r, skipped := SkipReason(err); !skipped || r != "no hardware" {
		t.Fatalf("skip(): %v", err)
	}
}

func TestGetenvLogAndHostValues(t *testing.T) {
	err, out, _ := runSource(t, `assert_eq(getenv("SET", "d"), "value")
assert_eq(getenv("UNSET", "d"), "d")
assert_eq(getenv("UNSET"), "")
assert_eq(host_ipv4(), "192.0.2.7")
assert_true(HOST_ARCH in ["amd64", "arm64"], HOST_ARCH)
log("hello")`, func(o *Options) {
		o.Getenv = func(k string) (string, bool) { return "value", k == "SET" }
		o.HostIPv4 = func() string { return "192.0.2.7" }
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "hello") {
		t.Fatalf("log output %q", out)
	}
}

func TestReadFileAndTempDir(t *testing.T) {
	data := filepath.Join(t.TempDir(), "data.txt")
	if err := os.WriteFile(data, []byte("contents\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err, _, h := runSource(t, `
assert_eq(read_file("`+data+`"), "contents\n")
assert_eq(read_file("`+data+`.missing", "fallback"), "fallback")
assert_eq(read_file("`+data+`.missing", ""), "")
a = temp_dir()
b = temp_dir()
assert_true(a != b, "distinct directories")
assert_eq(read_file(a + "/nothing", None), None)
`, nil)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Join(h.opts.Dir, "tmp"))
	if err != nil || len(entries) != 2 {
		t.Fatalf("temp dirs under the artifact dir: %v %v", entries, err)
	}
	err, _, _ = runSource(t, `read_file("`+data+`.missing")`, nil)
	if err == nil || !strings.Contains(err.Error(), "no such file") {
		t.Fatalf("missing file without a default must fail: %v", err)
	}
}

func TestSleepHonorsCancellation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "s.star")
	os.WriteFile(path, []byte(`sleep(30)`), 0o644)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := New(Options{Dir: dir}).RunFile(ctx, path)
	if err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("sleep ignored cancellation: %v after %s", err, time.Since(start))
	}
}

func TestCheckReportsResolveErrors(t *testing.T) {
	dir := t.TempDir()
	write := func(name, src string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if err := Check(write("ok.star", "for i in range(2):\n    if i:\n        log('x')\nx = 1\nx = 2\n")); err != nil {
		t.Fatalf("top-level control flow and reassignment are allowed: %v", err)
	}
	for name, src := range map[string]string{
		"undefined.star": "starrt(vm1)\n",
		"syntax.star":    "x = (\n",
		"typo.star":      "assert_equal(1, 1)\n",
	} {
		if err := Check(write(name, src)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if err := Check(filepath.Join(dir, "missing.star")); err == nil {
		t.Error("a missing file must be an error")
	}
}

func TestPredeclaredNamesInSync(t *testing.T) {
	var got []string
	for name := range New(Options{}).predeclared() {
		got = append(got, name)
	}
	var want []string
	for name := range predeclaredNames() {
		want = append(want, name)
	}
	sort.Strings(got)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("predeclared() keys %v != predeclaredNames() %v", got, want)
	}
}

func TestScenariosParse(t *testing.T) {
	matches, err := filepath.Glob("../../e2e/scenarios/*.star")
	libs, _ := filepath.Glob("../../e2e/scenarios/lib/*.star")
	matches = append(matches, libs...)
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) == 0 {
		t.Fatal("no scenarios found under e2e/scenarios")
	}
	for _, path := range matches {
		t.Run(filepath.Base(path), func(t *testing.T) {
			if err := Check(path); err != nil {
				t.Fatal(err)
			}
			src, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := scanScenario(path, src); err != nil {
				t.Fatalf("preflight scan: %v", err)
			}
		})
	}
}

func TestFileAndHostHelpers(t *testing.T) {
	src := `d = temp_dir()
p = write_file(d + "/sub/user-data", "#cloud-config\n", mode = 0o600)
assert_eq(read_file(p), "#cloud-config\n")
assert_true(path_exists(p))
assert_true(not path_exists(d + "/absent"))
assert_eq(file_sha256(p), "88c95955b024402aa9572b663f7eeb134f01343bb92af27b50e97e72b22c565f")
assert_true(which("sh") != "")
assert_eq(which("pouf-no-such-tool"), "")
k = ssh_public_key()
assert_true(k.startswith("ssh-ed25519 "), k)
assert_true(k != ssh_public_key(), "keys must be fresh")
`
	err, out, h := runSource(t, src, nil)
	if err != nil {
		t.Fatalf("scenario: %v\n%s", err, out)
	}
	info, err := os.Stat(filepath.Join(h.opts.Dir, "tmp", "001", "sub", "user-data"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("written file: %v %v", info, err)
	}
	for name, tc := range map[string]struct{ src, want string }{
		"outside":   {`write_file("/tmp/pouf-e2e-escape", "x")`, "outside the scenario directory"},
		"traversal": {`write_file(temp_dir() + "/../../../escape", "x")`, "outside the scenario directory"},
		"root":      {`write_file(temp_dir() + "/../..", "x")`, "outside the scenario directory"},
		"bad mode":  {`write_file(temp_dir() + "/f", "x", mode = 0o4755)`, "not a permission mode"},
	} {
		t.Run(name, func(t *testing.T) {
			err, _, _ := runSource(t, tc.src, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want %q", err, tc.want)
			}
		})
	}
}

func TestLoadSharesHelpers(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "lib"), 0o755)
	os.WriteFile(filepath.Join(dir, "lib", "a.star"), []byte(`load("b.star", "base")
def args(user):
    return base + ["--ssh-user", user]
ARCH = HOST_ARCH
`), 0o644)
	os.WriteFile(filepath.Join(dir, "lib", "b.star"), []byte(`base = ["--verify-provisioning", "--arch", "amd64", "--boot", "bios"]
FIRMWARE = "/fw/CODE.fd"  # only scanned by preflight
`), 0o644)
	main := filepath.Join(dir, "s.star")
	os.WriteFile(main, []byte(`load("lib/a.star", "args", "ARCH")
assert_eq(args("u"), ["--verify-provisioning", "--arch", "amd64", "--boot", "bios", "--ssh-user", "u"])
assert_eq(ARCH, HOST_ARCH)
vm("g", "img", args = args("u"))
`), 0o644)
	if err := Check(main); err != nil {
		t.Fatalf("check: %v", err)
	}
	art := filepath.Join(dir, "art")
	os.MkdirAll(art, 0o755)
	f := newFakeRunner(t)
	opts := Options{Dir: art}
	f.options(&opts)
	if err := New(opts).RunFile(context.Background(), main); err != nil {
		t.Fatalf("run: %v", err)
	}
	// Preflight sees the firmware literal in the loaded module.
	src, _ := os.ReadFile(main)
	sc, err := scanScenario(main, src)
	if err != nil {
		t.Fatal(err)
	}
	if !sc.usesVM || len(sc.firmware) != 1 || sc.firmware[0] != "/fw/CODE.fd" || len(sc.archs) == 0 || sc.archs[0] != "amd64" {
		t.Fatalf("scan of loaded modules: %+v", sc)
	}

	for name, tc := range map[string]struct{ src, want string }{
		"missing name":   {`load("lib/b.star", "nope")`, "does not define nope"},
		"missing module": {`load("lib/none.star", "x")`, "no such file"},
		"absolute":       {`load("/etc/x.star", "x")`, "relative path"},
		"not star":       {`load("lib/b.txt", "x")`, ".star file"},
	} {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(dir, "bad.star")
			os.WriteFile(p, []byte(tc.src+"\n"), 0o644)
			if err := Check(p); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("check error %v, want %q", err, tc.want)
			}
		})
	}
}

func TestLoadCycle(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.star"), []byte("load(\"b.star\", \"y\")\nx = 1\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "b.star"), []byte("load(\"a.star\", \"x\")\ny = 2\n"), 0o644)
	art := filepath.Join(dir, "art")
	os.MkdirAll(art, 0o755)
	err := New(Options{Dir: art}).RunFile(context.Background(), filepath.Join(dir, "a.star"))
	if err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("error %v, want a cycle", err)
	}
}
