// SPDX-License-Identifier: MIT OR Apache-2.0

package e2e

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeHost struct {
	paths map[string]bool // executables on PATH and readable files
	kvm   bool
	env   map[string]string
	arch  string
	inet  bool
}

func (f fakeHost) probes() Probes {
	return Probes{
		LookPath: func(n string) (string, error) {
			if f.paths[n] {
				return "/usr/bin/" + n, nil
			}
			return "", errors.New("not found")
		},
		Stat: func(p string) error {
			if f.paths[p] {
				return nil
			}
			return os.ErrNotExist
		},
		OpenKVM: func() error {
			if f.kvm {
				return nil
			}
			return os.ErrPermission
		},
		Getenv:        func(k string) (string, bool) { v, ok := f.env[k]; return v, ok },
		HostArch:      f.arch,
		AllowInternet: f.inet,
	}
}

func writeScenario(t *testing.T, name, src string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func reqSet(t *testing.T, results []CheckResult) map[string]CheckResult {
	t.Helper()
	m := map[string]CheckResult{}
	for _, r := range results {
		m[r.Req.String()] = r
	}
	return m
}

func TestScanFindsCapabilities(t *testing.T) {
	full := fakeHost{paths: map[string]bool{"qemu-system-x86_64": true, "qemu-system-aarch64": true, "qemu-img": true, "/usr/share/AAVMF/AAVMF_CODE.fd": true}, kvm: true, arch: "amd64"}
	cases := []struct {
		name string
		src  string
		env  map[string]string
		want []string // requirement strings
	}{
		{"no vm", `log("hi")`, nil, nil},
		{"vm on the host arch", `vm("a", "g")`, nil, []string{"qemu qemu-system-x86_64", "qemu-img qemu-img"}},
		{"literal arm64", `vm("a", "g", args = ["--arch", "arm64", "--firmware-code", "/usr/share/AAVMF/AAVMF_CODE.fd"])`, nil,
			[]string{"qemu qemu-system-aarch64", "qemu-img qemu-img", "firmware /usr/share/AAVMF/AAVMF_CODE.fd"}},
		{"arch=value form", `vm("a", "g", args = ["--arch=arm64"])`, nil, []string{"qemu qemu-system-aarch64", "qemu-img qemu-img"}},
		{"firmware is ignored for amd64", `vm("a", "g", args = ["--arch", "amd64", "--firmware-code", "/usr/share/AAVMF/AAVMF_CODE.fd"])`, nil,
			[]string{"qemu qemu-system-x86_64", "qemu-img qemu-img"}},
		{"arch from the environment", `arch = getenv("POUF_BOOT_ARCH", HOST_ARCH)
vm("a", "g", args = ["--arch", arch, "--firmware-code", "/usr/share/AAVMF/AAVMF_CODE.fd"])`, map[string]string{"POUF_BOOT_ARCH": "arm64"},
			[]string{"qemu qemu-system-aarch64", "qemu-img qemu-img", "firmware /usr/share/AAVMF/AAVMF_CODE.fd"}},
		{"arch from the environment is unset", `arch = getenv("POUF_BOOT_ARCH", HOST_ARCH)
vm("a", "g", args = ["--arch", arch])`, nil, []string{"qemu qemu-system-x86_64", "qemu-img qemu-img"}},
		{"explicit binary", `vm("a", "g", args = ["--qemu-binary", "/opt/qemu/bin/qemu-system-x86_64"])`, nil,
			[]string{"qemu /opt/qemu/bin/qemu-system-x86_64", "qemu-img qemu-img"}},
		{"explicit binary from the environment", `q = getenv("POUF_QEMU", "")
vm("a", "g", args = ["--qemu-binary", q])`, map[string]string{"POUF_QEMU": "/bazel/qemu"}, []string{"qemu /bazel/qemu", "qemu-img qemu-img"}},
		{"a computed binary is not mistaken for the next literal", `q = "x"
vm("a", "g", args = ["--qemu-binary", q, "--accel", "tcg"])`, nil, []string{"qemu-img qemu-img"}},
		{"kvm", `vm("a", "g", args = ["--accel", "kvm"])`, nil, []string{"qemu qemu-system-x86_64", "qemu-img qemu-img", "kvm /dev/kvm"}},
		{"tcg needs no kvm", `vm("a", "g", args = ["--accel", "tcg"])`, nil, []string{"qemu qemu-system-x86_64", "qemu-img qemu-img"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host := full
			host.env = tc.env
			sc, err := scanScenario("s.star", []byte(tc.src))
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, r := range sc.needs(host.probes()) {
				got = append(got, r.String())
			}
			if strings.Join(got, "|") != strings.Join(tc.want, "|") {
				t.Fatalf("needs %q, want %q", got, tc.want)
			}
		})
	}
}

func TestInternetCapabilityIsRequiredForEgressScenarios(t *testing.T) {
	forms := map[string]string{
		"keyword":    `o = overlay("lab", "ec2", egress = "public")`,
		"positional": `o = overlay("lab", "ec2", "public")`,
		"vm flag":    `vm("a", "g", args = ["--egress", "public"])`,
		"vm flag eq": `vm("a", "g", args = ["--egress=public"])`,
	}
	base := fakeHost{paths: map[string]bool{"qemu-system-x86_64": true, "qemu-img": true}, arch: "amd64"}
	for name, src := range forms {
		t.Run(name, func(t *testing.T) {
			path := writeScenario(t, "egress.star", src)
			// Without the opt-in, preflight fails with a legible message.
			results, err := Preflight([]string{path}, base.probes())
			if err != nil {
				t.Fatal(err)
			}
			r, ok := reqSet(t, results)["internet"]
			if !ok || r.OK || !strings.Contains(r.Detail, "--allow-internet") {
				t.Fatalf("internet requirement %+v in %+v", r, results)
			}
			if f := FirstFailure(results); f == nil || f.Req.Cap != CapInternet {
				t.Fatalf("first failure %+v", f)
			}
			text := FormatPreflight(results)
			if !strings.Contains(text, "FAIL") || !strings.Contains(text, "--allow-internet") || !strings.Contains(text, path) {
				t.Fatalf("message not legible:\n%s", text)
			}
			// With the flag it passes.
			opted := base
			opted.inet = true
			results, _ = Preflight([]string{path}, opted.probes())
			if r := reqSet(t, results)["internet"]; !r.OK {
				t.Fatalf("with --allow-internet: %+v", r)
			}
		})
	}
	// Denied egress needs no opt-in.
	path := writeScenario(t, "denied.star", `overlay("lab", "ec2", egress = "denied")`+"\n"+`overlay("lab2", "ec2")`)
	results, _ := Preflight([]string{path}, base.probes())
	if _, ok := reqSet(t, results)["internet"]; ok || len(results) != 0 {
		t.Fatalf("denied egress produced requirements: %+v", results)
	}
}

func TestPreflightProbesAndAttributes(t *testing.T) {
	a := writeScenario(t, "a.star", `vm("a", "g", args = ["--arch", "arm64", "--accel", "kvm", "--firmware-code", "/usr/share/AAVMF/AAVMF_CODE.fd"])`)
	b := writeScenario(t, "b.star", `vm("b", "g")`+"\n"+`o = overlay("x", "ec2", egress = "public")`)
	host := fakeHost{paths: map[string]bool{"qemu-system-x86_64": true, "qemu-img": true}, arch: "amd64"}
	results, err := Preflight([]string{a, b}, host.probes())
	if err != nil {
		t.Fatal(err)
	}
	got := reqSet(t, results)
	check := func(key string, ok bool, by ...string) {
		t.Helper()
		r, found := got[key]
		if !found {
			t.Fatalf("no result for %q in %v", key, got)
		}
		if r.OK != ok || strings.Join(r.RequiredBy, ",") != strings.Join(by, ",") {
			t.Errorf("%s: ok=%v by=%v, want ok=%v by=%v (%s)", key, r.OK, r.RequiredBy, ok, by, r.Detail)
		}
	}
	check("qemu qemu-system-aarch64", false, a)
	check("qemu qemu-system-x86_64", true, b)
	check("qemu-img qemu-img", true, a, b)
	check("firmware /usr/share/AAVMF/AAVMF_CODE.fd", false, a)
	check("kvm /dev/kvm", false, a)
	check("internet", false, b)
	text := FormatPreflight(results)
	for _, want := range []string{"[FAIL] qemu qemu-system-aarch64", "hint: install QEMU", "[ok  ] qemu-img qemu-img", "required by: " + a + ", " + b} {
		if !strings.Contains(text, want) {
			t.Errorf("formatted output lacks %q:\n%s", want, text)
		}
	}
	// Each distinct requirement is probed once, in a stable order.
	for i := 1; i < len(results); i++ {
		if results[i-1].Req.Cap > results[i].Req.Cap {
			t.Errorf("results not ordered: %v", results)
		}
	}
}

func TestPreflightReportsBadScenarios(t *testing.T) {
	if _, err := Preflight([]string{writeScenario(t, "bad.star", "x = (\n")}, fakeHost{arch: "amd64"}.probes()); err == nil {
		t.Fatal("a syntax error must be reported")
	}
	if _, err := Preflight([]string{filepath.Join(t.TempDir(), "missing.star")}, fakeHost{arch: "amd64"}.probes()); err == nil {
		t.Fatal("a missing file must be reported")
	}
}

func TestPreflightSkipsScenariosThatCertainlySkip(t *testing.T) {
	kvm := writeScenario(t, "kvm.star", `qemu = require_env("POUF_X_QEMU")
image = require_env("POUF_X_IMAGE")
g = vm("g", image, args = ["--accel", "kvm", "--egress", "public", "--qemu-binary", qemu])
run(g)
`)
	late := writeScenario(t, "late.star", `g = vm("g", "img", args = ["--accel", "kvm"])
image = require_env("POUF_X_IMAGE")
`)
	cond := writeScenario(t, "cond.star", `if HOST_ARCH == "amd64":
    require_env("POUF_X_IMAGE")
g = vm("g", "img", args = ["--accel", "kvm"])
`)
	host := fakeHost{paths: map[string]bool{"qemu-system-x86_64": true, "qemu-img": true}, arch: "amd64", env: map[string]string{"POUF_X_QEMU": "/opt/q"}}
	results, err := Preflight([]string{kvm}, host.probes())
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 0 {
		t.Fatalf("a scenario that skips on POUF_X_IMAGE was probed: %+v", results)
	}
	// A require_env after a vm() call, or inside an if, does not decide.
	for _, p := range []string{late, cond} {
		results, err := Preflight([]string{p}, host.probes())
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := reqSet(t, results)["kvm /dev/kvm"]; !ok {
			t.Errorf("%s: kvm not required: %+v", filepath.Base(p), results)
		}
	}
	host.env["POUF_X_IMAGE"] = "/img"
	results, err = Preflight([]string{kvm}, host.probes())
	if err != nil {
		t.Fatal(err)
	}
	got := reqSet(t, results)
	for _, want := range []string{"kvm /dev/kvm", "internet", "qemu-img qemu-img"} {
		if _, ok := got[want]; !ok {
			t.Errorf("with the variables set, %s is not required: %+v", want, results)
		}
	}
	// The emulator comes from POUF_X_QEMU at run time: the scan cannot see
	// it, and the default emulator is not the subject.
	if _, ok := got["qemu qemu-system-x86_64"]; ok {
		t.Errorf("the default emulator was probed for a computed --qemu-binary: %+v", results)
	}
}
