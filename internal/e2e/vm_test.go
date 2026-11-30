// SPDX-License-Identifier: MIT OR Apache-2.0

package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"pouf/internal/image"
	"pouf/internal/network"
	"pouf/internal/qemu"
	"pouf/internal/report"
)

// fakeGuest is a HeldGuest whose commands are answered from a table.
type fakeGuest struct {
	dir  string
	snap network.Snapshot
	mu   sync.Mutex
	ran  []string
	exec func(cmd string) qemu.ExecResult
}

func (g *fakeGuest) SSH() *ssh.Client          { return nil }
func (g *fakeGuest) Directory() string         { return g.dir }
func (g *fakeGuest) Network() network.Snapshot { return g.snap }
func (g *fakeGuest) Serial() string            { return filepath.Join(g.dir, "serial.log") }
func (g *fakeGuest) Exec(ctx context.Context, cmd string) qemu.ExecResult {
	g.mu.Lock()
	g.ran = append(g.ran, cmd)
	g.mu.Unlock()
	if g.exec != nil {
		return g.exec(cmd)
	}
	return qemu.ExecResult{Stdout: []byte("out:" + cmd)}
}

// fakeRunner stands in for qemu.Run: it makes a run directory with the logs a
// real run leaves, calls Hold like the verifier would, and writes report.json.
type fakeRunner struct {
	t  *testing.T
	mu sync.Mutex
	// failBoot names VMs whose run ends before Hold is called.
	failBoot map[string]bool
	// failAfter names VMs whose report is failed even though Hold returned nil.
	failAfter map[string]bool
	// exec overrides command answers per VM name.
	exec map[string]func(string) qemu.ExecResult
	// attach makes an overlay run reserve its lease through
	// RunOptions.AttachNetwork, as qemu.Run does, and report the lease IP.
	attach bool

	opts      map[string]qemu.RunOptions
	holdErr   map[string]error
	holdCalls map[string]int
	guests    map[string]*fakeGuest
	order     []string
}

func newFakeRunner(t *testing.T) *fakeRunner {
	return &fakeRunner{t: t, failBoot: map[string]bool{}, failAfter: map[string]bool{}, exec: map[string]func(string) qemu.ExecResult{},
		opts: map[string]qemu.RunOptions{}, holdErr: map[string]error{}, holdCalls: map[string]int{}, guests: map[string]*fakeGuest{}}
}

func (f *fakeRunner) run(ctx context.Context, opts qemu.RunOptions) (*report.Report, error) {
	name := opts.Config.InstanceName
	if name == "" {
		name = filepath.Base(opts.OutputRoot)
	}
	f.mu.Lock()
	f.opts[name] = opts
	f.order = append(f.order, name)
	f.mu.Unlock()
	dir := filepath.Join(opts.OutputRoot, "run-"+name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	os.WriteFile(filepath.Join(dir, "serial.log"), []byte("serial of "+name+"\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "qemu.log"), []byte("qemu log of "+name+"\n"), 0o644)
	r := &report.Report{Directory: dir, Profile: "ec2"}
	finish := func(err error) (*report.Report, error) {
		r.Complete()
		if err != nil {
			r.Error = err.Error()
			r.Status = report.Failed
		}
		data, _ := json.Marshal(r)
		os.WriteFile(filepath.Join(dir, "report.json"), data, 0o644)
		return r, err
	}
	if f.failBoot[name] {
		r.Add("ssh-key-delivery", report.Failed, true, "never authenticated")
		return finish(errors.New("guest never became reachable"))
	}
	r.Add("qemu-start", report.Passed, true, "started")
	if opts.Hold == nil {
		// run(): no held session; failAfter makes the report failed.
		if f.failAfter[name] {
			r.Add("workload-1", report.Failed, true, "exit status 7")
			return finish(errors.New("workload-1 failed"))
		}
		return finish(nil)
	}
	g := &fakeGuest{dir: dir, snap: network.Snapshot{GuestIP: "10.0.0." + fmt.Sprint(len(f.guests)+2), Overlay: opts.Config.Overlay}, exec: f.exec[name]}
	if f.attach && opts.AttachNetwork != nil {
		lease, err := opts.AttachNetwork.Reserve(ctx, qemu.NetworkReservation{Overlay: opts.Config.Overlay, InstanceName: name, Provider: opts.Config.Metadata})
		if err != nil {
			return finish(err)
		}
		defer lease.Release()
		g.snap.GuestIP, g.snap.GuestMAC, g.snap.Subnet, g.snap.Gateway = lease.IP(), lease.MAC(), lease.Subnet(), lease.Gateway()
	}
	f.mu.Lock()
	f.guests[name] = g
	f.holdCalls[name]++
	f.mu.Unlock()
	err := opts.Hold(ctx, g)
	f.mu.Lock()
	f.holdErr[name] = err
	f.mu.Unlock()
	switch {
	case err != nil && ctx.Err() != nil:
		r.Add(qemu.HoldCheck, report.Inconclusive, true, err.Error())
	case err != nil:
		r.Add(qemu.HoldCheck, report.Failed, true, err.Error())
	default:
		r.Add(qemu.HoldCheck, report.Passed, true, "ok")
	}
	if f.failAfter[name] {
		r.Add("source-unchanged", report.Failed, true, "digest changed")
	}
	return finish(err)
}

func (f *fakeRunner) options(o *Options) {
	o.Run = f.run
	o.Inspect = func(ctx context.Context, path string) (image.Info, error) { return image.Info{Path: path}, nil }
}

const vmList = `["--verify-provisioning", "--ssh-user", "debian", "--arch", "amd64", "--boot", "bios", "--accel", "tcg"]`

func TestVMLifecycleWithFakeRunner(t *testing.T) {
	f := newFakeRunner(t)
	f.exec["a"] = func(cmd string) qemu.ExecResult {
		switch cmd {
		case "false":
			return qemu.ExecResult{Stderr: []byte("nope"), ExitStatus: 1, Err: &ssh.ExitError{Waitmsg: ssh.Waitmsg{}}}
		case "uname -m":
			return qemu.ExecResult{Stdout: []byte("x86_64\n")}
		}
		return qemu.ExecResult{Stdout: []byte("out:" + cmd)}
	}
	err, out, h := runSource(t, `
ov = overlay("lab", "ec2")
a = vm("a", "/images/g.qcow2", args = `+vmList+`, overlay = ov)
assert_eq(a.name, "a")
start(a)
assert_eq(a.ip, "10.0.0.2")
assert_true(a.dir.endswith("run-a"), a.dir)
r = a.sh("uname -m")
assert_eq(r, {"code": 0, "stdout": "x86_64\n", "stderr": ""})
bad = a.sh("false")
assert_eq(bad["code"], 1)
assert_eq(bad["stderr"], "nope")
assert_contains(a.serial(), "serial of a")
stop(a)
rep = a.report()
assert_eq(rep["status"], "passed")
assert_contains(a.serial(), "serial of a")
snap = ov.snapshot()
assert_eq(snap["provider"], "ec2")
assert_eq(ov.trace(), [])
`, f.options)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	opts := f.opts["a"]
	if opts.Hold == nil || opts.AttachNetwork == nil || opts.Image.Path != "/images/g.qcow2" {
		t.Fatalf("run options %+v", opts)
	}
	cfg := opts.Config
	if cfg.Network != "overlay" || cfg.Overlay != "lab" || cfg.InstanceName != "a" || !cfg.VerifyProvisioning || cfg.SSHUser != "debian" {
		t.Fatalf("config %+v", cfg)
	}
	if want := filepath.Join(h.opts.Dir, "vms", "a"); opts.OutputRoot != want {
		t.Fatalf("output root %q, want %q", opts.OutputRoot, want)
	}
	if f.holdErr["a"] != nil {
		t.Fatalf("a clean stop must release Hold with nil, got %v", f.holdErr["a"])
	}
	if _, err := os.Stat(filepath.Join(h.opts.Dir, "overlays", "lab", "overlay.json")); err != nil {
		t.Fatalf("overlay.json: %v", err)
	}
}

func TestVMStateIsEnforced(t *testing.T) {
	f := newFakeRunner(t)
	def := `a = vm("a", "g.qcow2", args = ` + vmList + `)
`
	for name, tc := range map[string]struct{ src, want string }{
		"sh before start":     {def + `a.sh("id")`, "only between start() and stop()"},
		"ip before start":     {def + `a.ip`, "only between start() and stop()"},
		"dir before start":    {def + `a.dir`, "once the vm has been started"},
		"report before stop":  {def + "start(a)\na.report()", "after stop()"},
		"sh after stop":       {def + "start(a)\nstop(a)\na.sh('id')", "has been stopped"},
		"stop without start":  {def + "stop(a)", "never started"},
		"start twice":         {def + "start(a)\nstart(a)", "already started"},
		"start a non-vm":      {def + `start("a")`, "not a vm"},
		"start nothing":       {def + `start()`, "at least one vm"},
		"duplicate in a call": {def + `start(a, a)`, "listed twice"},
	} {
		t.Run(name, func(t *testing.T) {
			err, _, _ := runSource(t, tc.src, f.options)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want %q", err, tc.want)
			}
		})
	}
}

func TestVMDefinitionErrors(t *testing.T) {
	f := newFakeRunner(t)
	for name, tc := range map[string]struct{ src, want string }{
		"duplicate name": {`vm("a", "g", args = ` + vmList + `)
vm("a", "g", args = ` + vmList + `)`, "duplicate vm name"},
		"reserved name":   {`vm("gateway", "g", args = ` + vmList + `)`, "reserved"},
		"bad name":        {`vm("A_b", "g", args = ` + vmList + `)`, "DNS label"},
		"output override": {`vm("a", "g", args = ` + vmList + ` + ["--output", "/elsewhere"])`, "--output is set by the harness"},
		"network override": {`ov = overlay("lab", "ec2")
vm("a", "g", args = ` + vmList + ` + ["--network", "isolated"], overlay = ov)`, "require --network overlay"},
		"instance override": {`ov = overlay("lab", "ec2")
vm("a", "g", args = ` + vmList + ` + ["--instance-name", "x"], overlay = ov)`, "--instance-name is set by the harness"},
		"provider mismatch": {`ov = overlay("lab", "gce")
vm("a", "g", args = ` + vmList + `, overlay = ov)`, "does not match overlay provider"},
		"overlay without value": {`vm("a", "g", args = ` + vmList + ` + ["--network", "overlay:x"])`, "overlay run requires --instance-name"},
		"bad overlay type":      {`vm("a", "g", args = ` + vmList + `, overlay = "lab")`, "must be an overlay()"},
		"args as string":        {`vm("a", "g", args = "--verify-provisioning")`, "list of strings"},
		"help":                  {`vm("a", "g", args = ["--help"])`, "help is not available"},
		"unknown flag":          {`vm("a", "g", args = ["--no-such-flag"])`, "unknown flag"},
		"egress public":         {`vm("a", "g", args = ` + vmList + ` + ["--egress", "public"])`, "--allow-internet"},
	} {
		t.Run(name, func(t *testing.T) {
			err, _, _ := runSource(t, tc.src, f.options)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want %q", err, tc.want)
			}
		})
	}
}

func TestVMConfigAndProfile(t *testing.T) {
	f := newFakeRunner(t)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "pouf.toml")
	os.WriteFile(cfg, []byte("[profiles.lab]\nextends = \"ec2\"\nverify-provisioning = true\nssh-user = \"cfguser\"\nmemory = 1536\n"), 0o644)
	err, out, _ := runSource(t, `
a = vm("a", "g.raw", args = ["--arch", "amd64", "--boot", "bios", "--accel", "tcg"], profile = "lab", config = ["`+cfg+`"])
start(a)
stop(a)
`, f.options)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	c := f.opts["a"].Config
	if c.SSHUser != "cfguser" || c.MemoryMiB != 1536 || !c.VerifyProvisioning {
		t.Fatalf("profile and config were not applied: %+v", c)
	}
	if inv := f.opts["a"].Invocation; inv == nil || len(inv.ConfigFiles) != 1 {
		t.Fatalf("invocation record %+v", inv)
	}
}

func TestStartFailureBeforeReadinessStopsTheOthers(t *testing.T) {
	f := newFakeRunner(t)
	f.failBoot["b"] = true
	err, _, h := runSource(t, `
ov = overlay("lab", "ec2")
a = vm("a", "g", args = `+vmList+`, overlay = ov)
b = vm("b", "g", args = `+vmList+`, overlay = ov)
start(a, b)
fail("not reached")
`, f.options)
	if err == nil {
		t.Fatal("start must fail")
	}
	msg := err.Error()
	for _, want := range []string{`vm "b" failed before it was ready`, "report status failed", "guest never became reachable", "never authenticated", "qemu log of b", "serial of b"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error lacks %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "not reached") {
		t.Error("the scenario continued past a failed start")
	}
	if !h.TailsShown() {
		t.Error("the error carries tails, so the runner must not repeat them")
	}
	// a was either released while held or cancelled while booting; either way
	// its run ended and a held a never saw a clean release.
	if f.holdCalls["a"] > 0 && (f.holdErr["a"] == nil || !strings.Contains(f.holdErr["a"].Error(), "another vm failed")) {
		t.Errorf("a's hold ended with %v", f.holdErr["a"])
	}
}

func TestTeardownAfterFailedAssertionStopsHeldVMs(t *testing.T) {
	f := newFakeRunner(t)
	err, _, _ := runSource(t, `
a = vm("a", "g", args = `+vmList+`)
start(a)
assert_eq(a.sh("id")["code"], 99, "deliberately wrong")
stop(a)
`, f.options)
	if err == nil || !strings.Contains(err.Error(), "deliberately wrong") {
		t.Fatalf("error %v", err)
	}
	if got := f.holdErr["a"]; got == nil || !strings.Contains(got.Error(), "scenario failed") {
		t.Fatalf("the held session must be released with the scenario failure, got %v", got)
	}
}

func TestTeardownStopsVMsOfAPassingScenarioThatForgotStop(t *testing.T) {
	f := newFakeRunner(t)
	err, out, _ := runSource(t, `
a = vm("a", "g", args = `+vmList+`)
start(a)
`, f.options)
	if err != nil {
		t.Fatalf("a clean forgotten VM still passes: %v", err)
	}
	if f.holdErr["a"] != nil || !strings.Contains(out, "still running") {
		t.Fatalf("hold %v, log %q", f.holdErr["a"], out)
	}
	// A forgotten VM whose report is not passed fails the scenario.
	f = newFakeRunner(t)
	f.failAfter["a"] = true
	err, _, _ = runSource(t, `
a = vm("a", "g", args = `+vmList+`)
start(a)
`, f.options)
	if err == nil || !strings.Contains(err.Error(), `vm "a" did not pass`) {
		t.Fatalf("error %v", err)
	}
}

func TestStopFailsWhenAReportIsNotPassed(t *testing.T) {
	f := newFakeRunner(t)
	f.failAfter["a"] = true
	err, _, _ := runSource(t, `
a = vm("a", "g", args = `+vmList+`)
start(a)
stop(a)
`, f.options)
	if err == nil || !strings.Contains(err.Error(), "report status failed") || !strings.Contains(err.Error(), "source-unchanged") {
		t.Fatalf("error %v", err)
	}
}

func TestSkipAfterStartStillStopsVMs(t *testing.T) {
	f := newFakeRunner(t)
	err, _, _ := runSource(t, `
a = vm("a", "g", args = `+vmList+`)
start(a)
skip("changed my mind")
`, f.options)
	if _, skipped := SkipReason(err); !skipped {
		t.Fatalf("error %v", err)
	}
	if _, ok := f.guests["a"]; !ok || f.holdCalls["a"] != 1 {
		t.Fatal("vm was not started")
	}
	if f.holdErr["a"] != nil {
		t.Fatalf("hold %v", f.holdErr["a"])
	}
}

func TestShTimeoutAndTransportErrors(t *testing.T) {
	f := newFakeRunner(t)
	f.exec["a"] = func(cmd string) qemu.ExecResult {
		return qemu.ExecResult{ExitStatus: -1, Err: errors.New("connection reset")}
	}
	err, _, _ := runSource(t, `
a = vm("a", "g", args = `+vmList+`)
start(a)
a.sh("id")
`, f.options)
	if err == nil || !strings.Contains(err.Error(), "connection reset") {
		t.Fatalf("a transport error must raise: %v", err)
	}
	err, _, _ = runSource(t, `
a = vm("a", "g", args = `+vmList+`)
start(a)
a.sh("id", timeout = 0)
`, newFakeRunner(t).options)
	if err == nil || !strings.Contains(err.Error(), "timeout must be a positive") {
		t.Fatalf("error %v", err)
	}
}

func TestOverlayEgressRequiresAllowInternet(t *testing.T) {
	err, _, _ := runSource(t, `overlay("x", "ec2", egress = "public")`, nil)
	if err == nil || !strings.Contains(err.Error(), "--allow-internet") {
		t.Fatalf("error %v", err)
	}
	err, _, h := runSource(t, `
o = overlay("x", "ec2", egress = "public", egress_dns = ["192.0.2.53"])
assert_eq(o.trace(), [])
assert_eq(o.snapshot()["egress"], "public")
`, func(o *Options) { o.AllowInternet = true })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(h.opts.Dir, "overlays", "x", "egress.jsonl")); err != nil {
		t.Fatalf("trace file: %v", err)
	}
}

func TestOverlayValidation(t *testing.T) {
	for name, tc := range map[string]struct{ src, want string }{
		"bad name":     {`overlay("Bad_Name", "ec2")`, "DNS label"},
		"bad provider": {`overlay("x", "aws")`, "provider"},
		"bad mtu":      {`overlay("x", "ec2", mtu = 10)`, "mtu"},
		"allow denied": {`overlay("x", "ec2", egress_allow = ["10.0.0.0/8"])`, "require --egress public"},
		"bad egress":   {`overlay("x", "ec2", egress = "open")`, "denied or public"},
		"duplicate":    {`overlay("x", "ec2")` + "\n" + `overlay("x", "ec2")`, "duplicate overlay"},
		"allow string": {`overlay("x", "ec2", egress_allow = "10.0.0.0/8")`, "list of strings"},
	} {
		t.Run(name, func(t *testing.T) {
			err, _, _ := runSource(t, tc.src, func(o *Options) { o.AllowInternet = true })
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want %q", err, tc.want)
			}
		})
	}
}

func TestReadJSONLinesIgnoresAnUnterminatedRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "egress.jsonl")
	os.WriteFile(path, []byte(`{"instance":"a","verdict":"allowed","bytes_to_host":12}`+"\n"+`{"instance":"b","verdict":"denied"}`+"\n"+`{"instance":"c","ver`), 0o644)
	recs, err := readJSONLines(path)
	if err != nil || len(recs) != 2 {
		t.Fatalf("%v %v", recs, err)
	}
	if got := recs[0].String(); !strings.Contains(got, `"bytes_to_host": 12`) {
		t.Fatalf("numbers must be ints: %s", got)
	}
	if recs, err := readJSONLines(filepath.Join(t.TempDir(), "absent")); err != nil || len(recs) != 0 {
		t.Fatalf("missing trace: %v %v", recs, err)
	}
	os.WriteFile(path, []byte("not json\n"), 0o644)
	if _, err := readJSONLines(path); err == nil {
		t.Fatal("a corrupt record must be an error")
	}
}

func TestStartNeedsAHoldableRun(t *testing.T) {
	f := newFakeRunner(t)
	for name, tc := range map[string]struct{ src, want string }{
		"no verification": {`a = vm("a", "g", args = ["--arch", "amd64", "--expect-serial", "login:"])
start(a)`, "must enable it"},
		"reprovisioning": {`a = vm("a", "g", args = ["--verify-provisioning", "--verify-reprovisioning", "--ssh-user", "u", "--arch", "amd64"])
start(a)`, "use run()"},
	} {
		t.Run(name, func(t *testing.T) {
			err, _, _ := runSource(t, tc.src, f.options)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want %q", err, tc.want)
			}
		})
	}
	if len(f.order) != 0 {
		t.Fatalf("a rejected start() booted %v", f.order)
	}
}

func TestRunDoesNotJudgeTheOutcome(t *testing.T) {
	f := newFakeRunner(t)
	f.failAfter["bad"] = true
	src := `serial = vm("serial", "g", args = ["--arch", "amd64", "--expect-serial", "login:"])
bad = vm("bad", "g", args = ` + vmList + ` + ["--assert-command", "exit 7"])
run(serial, bad)
assert_eq(serial.report()["status"], "passed")
assert_eq(serial.error(), None)
assert_eq(bad.report()["status"], "failed")
assert_contains(bad.error(), "workload-1")
checks = {c["name"]: c["status"] for c in bad.report()["checks"]}
assert_eq(checks["workload-1"], "failed")
assert_true(bad.dir.endswith("run-bad"))
`
	err, out, _ := runSource(t, src, f.options)
	if err != nil {
		t.Fatalf("scenario: %v\n%s", err, out)
	}
	for _, name := range []string{"serial", "bad"} {
		if f.opts[name].Hold != nil {
			t.Errorf("%s: run() set Hold", name)
		}
		if f.holdCalls[name] != 0 {
			t.Errorf("%s: held %d times", name, f.holdCalls[name])
		}
	}
}

func TestRunErrors(t *testing.T) {
	f := newFakeRunner(t)
	def := `a = vm("a", "g", args = ` + vmList + `)
`
	for name, tc := range map[string]struct{ src, want string }{
		"run twice":       {def + "run(a)\nrun(a)", "already started"},
		"start after run": {def + "run(a)\nstart(a)", "already started"},
		"sh after run":    {def + "run(a)\na.sh(\"true\")", "has been stopped"},
		"error before":    {def + "a.error()", "after stop() or run()"},
		"metadata after":  {def + "run(a)\na.metadata_update({})", "has been stopped"},
	} {
		t.Run(name, func(t *testing.T) {
			err, _, _ := runSource(t, tc.src, f.options)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want %q", err, tc.want)
			}
		})
	}
}

func TestMetadataUpdateNeedsGCE(t *testing.T) {
	f := newFakeRunner(t)
	src := `a = vm("a", "g", args = ` + vmList + `)
start(a)
a.metadata_update({"instance_attributes": {"k": "v"}})
`
	err, _, _ := runSource(t, src, f.options)
	if err == nil || !strings.Contains(err.Error(), "needs GCE metadata") {
		t.Fatalf("error %v", err)
	}
}

// vm(args = ...) goes through vmcli, so the reproducibility flags reach the
// run options unchanged.
func TestVMPassesReproducibilityFlags(t *testing.T) {
	f := newFakeRunner(t)
	err, out, _ := runSource(t, `
a = vm("a", "g.raw", args = `+vmList+` + ["--profile", "ec2", "--seed", "lab", "--instance-id", "i-0123abcd", "--clock", "2026-11-30T00:00:00Z"])
start(a)
stop(a)
`, f.options)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	c := f.opts["a"].Config
	if c.Seed != "lab" || c.InstanceID != "i-0123abcd" || c.Clock != "2026-11-30T00:00:00Z" {
		t.Fatalf("reproducibility options were not passed through: %+v", c)
	}
	if o := f.opts["a"].Invocation.Options; o["seed"] != "lab" || o["instance-id"] != "i-0123abcd" {
		t.Fatalf("invocation options %v", o)
	}
}
