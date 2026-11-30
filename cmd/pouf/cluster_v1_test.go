// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"pouf/internal/clusterspec"
	"pouf/internal/image"
	"pouf/internal/network"
	"pouf/internal/qemu"
	"pouf/internal/report"
)

// fakeVMs stands in for image.Inspect and qemu.Run in cluster tests. Each
// run attaches through RunOptions.AttachNetwork as qemu.Run does, so the
// lease comes from the real fabric.
type fakeVMs struct {
	mu sync.Mutex
	// after makes a run wait until another instance has attached, to
	// reverse the order in which instances boot.
	after     map[string]string
	attached  map[string]chan struct{}
	digests   map[string]string
	opts      map[string]qemu.RunOptions
	snaps     map[string]network.Snapshot
	inspected []string
	runs      int
}

func useFakeVMs(t *testing.T, names ...string) *fakeVMs {
	t.Helper()
	f := &fakeVMs{after: map[string]string{}, attached: map[string]chan struct{}{}, digests: map[string]string{},
		opts: map[string]qemu.RunOptions{}, snaps: map[string]network.Snapshot{}}
	for _, n := range names {
		f.attached[n] = make(chan struct{})
	}
	old := clusterRunner
	clusterRunner.inspect, clusterRunner.run = f.inspect, f.run
	t.Cleanup(func() { clusterRunner = old })
	return f
}

func (f *fakeVMs) inspect(_ context.Context, path string) (image.Info, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inspected = append(f.inspected, path)
	d := f.digests[path]
	if d == "" {
		sum := sha256.Sum256([]byte(path))
		d = hex.EncodeToString(sum[:])
	}
	return image.Info{Path: path, Format: "qcow2", SHA256: d}, nil
}

type fakeHeld struct {
	dir  string
	snap network.Snapshot
}

func (g fakeHeld) SSH() *ssh.Client                             { return nil }
func (g fakeHeld) Exec(context.Context, string) qemu.ExecResult { return qemu.ExecResult{} }
func (g fakeHeld) Directory() string                            { return g.dir }
func (g fakeHeld) Network() network.Snapshot                    { return g.snap }
func (g fakeHeld) Serial() string                               { return filepath.Join(g.dir, "serial.log") }

func (f *fakeVMs) run(ctx context.Context, opts qemu.RunOptions) (*report.Report, error) {
	cfg := opts.Config
	name := cfg.InstanceName
	f.mu.Lock()
	f.opts[name] = opts
	f.runs++
	wait := f.after[name]
	f.mu.Unlock()
	if wait != "" {
		select {
		case <-f.attached[wait]:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	lease, err := opts.AttachNetwork.Reserve(ctx, qemu.NetworkReservation{Overlay: cfg.Overlay, InstanceName: name, Provider: cfg.Metadata, SSH: cfg.SSH})
	if err != nil {
		return nil, err
	}
	defer lease.Release()
	snap := network.Snapshot{GuestIP: lease.IP(), GuestMAC: lease.MAC(), Subnet: lease.Subnet(), Gateway: lease.Gateway(), Overlay: cfg.Overlay}
	if cfg.SSH {
		snap.SSHAddress = "127.0.0.1:2222"
	}
	f.mu.Lock()
	f.snaps[name] = snap
	if ch := f.attached[name]; ch != nil {
		close(ch)
	}
	f.mu.Unlock()
	opts.OnNetworkReady(snap)
	dir := filepath.Join(opts.OutputRoot, "run-1")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	id, src := cfg.InstanceID, qemu.IdentitySourceExplicit
	if id == "" && cfg.Metadata != "none" {
		id, _ = qemu.DeriveInstanceID(cfg.Seed, cfg.Metadata, qemu.KindInstanceID, name)
		src = qemu.IdentitySourceSeed
	}
	r := &report.Report{Directory: dir, Network: snap, Image: opts.Image, InstanceID: id, IdentitySource: src, Clock: cfg.Clock,
		QEMUBinaryPath: "/fake/qemu-system-x86_64", QEMUVersion: "11.0.0", StartedAt: time.Unix(0, 0).UTC()}
	var runErr error
	switch {
	case opts.Hold != nil:
		r.Add("provisioning", report.Passed, true, "fake")
		if err := opts.Hold(ctx, fakeHeld{dir, snap}); err != nil {
			r.Add(qemu.HoldCheck, report.Inconclusive, true, err.Error())
			runErr = err
		} else {
			r.Add(qemu.HoldCheck, report.Passed, true, "released")
		}
	case opts.ExpectSerial != nil || cfg.VerificationEnabled():
		r.Add("serial-assertion", report.Passed, true, "fake")
	default:
		// pouf run without an assertion: run until stopped.
		<-ctx.Done()
		r.Add("guest-observation", report.Inconclusive, true, ctx.Err().Error())
		runErr = ctx.Err()
	}
	r.Complete()
	return r, errors.Join(runErr, r.Save())
}

// effective is what an instance's run actually used, independent of where
// its report directory is.
type effective struct {
	IP, InstanceID, Image, ImageSHA256 string
	UserData                           string
	Config                             qemu.Config
}

func (f *fakeVMs) effective(t *testing.T) map[string]effective {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]effective{}
	for name, o := range f.opts {
		cfg := o.Config
		id := cfg.InstanceID
		if id == "" {
			id, _ = qemu.DeriveInstanceID(cfg.Seed, cfg.Metadata, qemu.KindInstanceID, name)
		}
		// A lockfile makes the ID and digest explicit; their values must
		// match what was derived and inspected.
		cfg.InstanceID, cfg.ImageSHA256 = "", ""
		out[name] = effective{IP: f.snaps[name].GuestIP, InstanceID: id, Image: o.Image.Path, ImageSHA256: o.Image.SHA256, UserData: string(o.Metadata.UserData), Config: cfg}
	}
	return out
}

func runPouf(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := run(context.Background(), append([]string(nil), args...), &out, io.Discard)
	return out.String(), err
}

const v1Spec = `
version: 1
overlay: lab
provider: ec2
report_dir: out
defaults:
  image: images/disk.qcow2
  args: [--no-user-config, --arch, amd64, --boot, bios, --accel, tcg, --expect-serial, "login:"]
instances:
  - name: a
    user_data_file: a-user-data
  - name: b
    user_data: |
      #cloud-config
      hostname: b
  - name: c
    ip: 10.0.2.40
    image: images/c.qcow2
`

func writeV1(t *testing.T, doc string) (dir, path string) {
	t.Helper()
	dir = t.TempDir()
	writeFile(t, dir, "a-user-data", "#cloud-config\nhostname: a\n")
	writeFile(t, dir, "images/disk.qcow2", "disk")
	writeFile(t, dir, "images/c.qcow2", "c")
	return dir, writeFile(t, dir, "lab.yaml", doc)
}

func TestClusterV1LeasesFollowSpecOrderAndLockfileReproduces(t *testing.T) {
	useNetworkBase(t)
	dir, path := writeV1(t, v1Spec)
	f := useFakeVMs(t, "a", "b", "c")
	// a boots only after b has attached; the leases still follow the spec.
	f.after["a"] = "b"
	t.Chdir(t.TempDir())
	out, err := runPouf(t, "cluster", path)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	first := f.effective(t)
	if first["a"].IP != "10.0.2.15" || first["b"].IP != "10.0.2.16" || first["c"].IP != "10.0.2.40" {
		t.Fatalf("leases %+v", first)
	}
	// Paths resolve against the spec, the seed is shared and recorded, and
	// IDs still differ per instance.
	if first["a"].Image != filepath.Join(dir, "images/disk.qcow2") || first["c"].Image != filepath.Join(dir, "images/c.qcow2") || first["a"].UserData != "#cloud-config\nhostname: a\n" || first["b"].UserData != "#cloud-config\nhostname: b\n" {
		t.Fatalf("inputs %+v", first)
	}
	seed := first["a"].Config.Seed
	if len(seed) != 64 || first["b"].Config.Seed != seed || first["a"].InstanceID == first["b"].InstanceID {
		t.Fatalf("seed %q ids %s %s", seed, first["a"].InstanceID, first["b"].InstanceID)
	}
	report := filepath.Join(dir, "out")
	for _, p := range []string{"overlay.json", "a.json", "b.json", "c.json", "resolved.yaml", "b/inputs/user-data"} {
		if _, err := os.Stat(filepath.Join(report, p)); err != nil {
			t.Errorf("missing %s: %v", p, err)
		}
	}
	lockPath := filepath.Join(report, clusterspec.LockfileName)
	data, _ := os.ReadFile(lockPath)
	lock := string(data)
	for _, want := range []string{"seed: " + seed, "subnet: 10.0.2.0/24", "ip: 10.0.2.15", "ip: 10.0.2.16", "instance_id: " + first["a"].InstanceID,
		"image_sha256: " + first["a"].ImageSHA256, "user_data_sha256: ", "seed_source: generated", "qemu_version: 11.0.0", "hermetic: true", `mac: "52:54:00:12:34:56"`} {
		if !strings.Contains(lock, want) {
			t.Errorf("lockfile lacks %q:\n%s", want, lock)
		}
	}
	if strings.Contains(lock, "hostname: a") {
		t.Fatalf("lockfile copies a file input:\n%s", lock)
	}

	// The lockfile reproduces every effective invocation, whatever order the
	// instances boot in this time.
	f2 := useFakeVMs(t, "a", "b", "c")
	f2.after["b"] = "c"
	again := filepath.Join(t.TempDir(), "again")
	if out, err := runPouf(t, "cluster", "--report-dir", again, lockPath); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if second := f2.effective(t); !reflect.DeepEqual(first, second) {
		t.Fatalf("lockfile run differs:\n%+v\n%+v", first, second)
	}
	// Rerunning into the used report directory is refused with a hint.
	if _, err := runPouf(t, "cluster", lockPath); err == nil || !strings.Contains(err.Error(), "--report-dir") {
		t.Fatalf("reused report_dir: %v", err)
	}

	// A changed input file fails before anything boots and leaves nothing.
	f3 := useFakeVMs(t, "a", "b", "c")
	writeFile(t, dir, "a-user-data", "#cloud-config\nhostname: changed\n")
	third := filepath.Join(t.TempDir(), "third")
	if _, err := runPouf(t, "cluster", "--report-dir", third, lockPath); err == nil || !strings.Contains(err.Error(), "the input changed") {
		t.Fatalf("changed input: %v", err)
	}
	if f3.runs != 0 || len(f3.inspected) != 0 {
		t.Fatalf("booted %d, inspected %v", f3.runs, f3.inspected)
	}
	if _, err := os.Stat(third); !os.IsNotExist(err) {
		t.Fatalf("report dir left behind: %v", err)
	}
	writeFile(t, dir, "a-user-data", "#cloud-config\nhostname: a\n")

	// So does a changed image: inspected, never booted, cleaned up.
	f4 := useFakeVMs(t, "a", "b", "c")
	f4.digests[filepath.Join(dir, "images/c.qcow2")] = strings.Repeat("0", 64)
	fourth := filepath.Join(t.TempDir(), "fourth")
	if _, err := runPouf(t, "cluster", "--report-dir", fourth, lockPath); err == nil || !strings.Contains(err.Error(), "no VM was started") {
		t.Fatalf("changed image: %v", err)
	}
	if f4.runs != 0 || len(f4.inspected) == 0 {
		t.Fatalf("booted %d, inspected %v", f4.runs, f4.inspected)
	}
	if _, err := os.Stat(fourth); !os.IsNotExist(err) {
		t.Fatalf("report dir left behind: %v", err)
	}
}

func TestClusterV1PreBootErrorsLeaveNothing(t *testing.T) {
	useNetworkBase(t)
	for name, tc := range map[string]struct{ edit, want string }{
		"ip outside subnet":          {"    ip: 10.0.2.40\n", "    ip: 10.9.9.9\n"},
		"ip of default subnet range": {"    ip: 10.0.2.40\n", "    ip: 10.0.2.100\n"},
		"bad subnet":                 {"provider: ec2\n", "provider: ec2\nsubnet: 10.0.0.0/8\n"},
		"parse error":                {"[--no-user-config,", "[--memory, lots, --no-user-config,"},
		"owned option":               {"[--no-user-config,", "[--output, x, --no-user-config,"},
	} {
		t.Run(name, func(t *testing.T) {
			_, path := writeV1(t, strings.Replace(v1Spec, tc.edit, tc.want, 1))
			f := useFakeVMs(t)
			reportDir := filepath.Join(t.TempDir(), "r")
			_, err := runPouf(t, "cluster", "--report-dir", reportDir, path)
			if err == nil {
				t.Fatal("accepted")
			}
			if f.runs != 0 {
				t.Fatalf("booted %d", f.runs)
			}
			if _, serr := os.Stat(reportDir); !os.IsNotExist(serr) {
				t.Fatalf("%v: report dir left behind: %v", err, serr)
			}
		})
	}
	// The fabric's own validation names the instance.
	_, path := writeV1(t, strings.Replace(v1Spec, "    ip: 10.0.2.40\n", "    ip: 10.9.9.9\n", 1))
	useFakeVMs(t)
	if _, err := runPouf(t, "cluster", "--report-dir", filepath.Join(t.TempDir(), "r"), path); err == nil || !strings.Contains(err.Error(), `instance "c": ip: lease address 10.9.9.9 is outside the overlay subnet`) {
		t.Fatalf("ip error: %v", err)
	}
}

func TestClusterV1ProjectMetadataReachesEveryInstance(t *testing.T) {
	useNetworkBase(t)
	dir := t.TempDir()
	writeFile(t, dir, "d.qcow2", "d")
	path := writeFile(t, dir, "g.json", `{"version":1,"provider":"gce","report_dir":"out","seed":"s",
"defaults":{"image":"d.qcow2","args":["--no-user-config","--arch","amd64","--boot","bios","--expect-serial","login:"]},
"project":{"attributes":{"team":"blue"},"ssh_keys":["admin:`+testSSHKey+`"]},
"instances":[{"name":"a","metadata":{"attributes":{"role":"a"},"tags":["t"]}},{"name":"b"}]}`)
	f := useFakeVMs(t)
	if out, err := runPouf(t, "cluster", path); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, name := range []string{"a", "b"} {
		init := f.opts[name].GCEMetadata.Initial
		if *init.ProjectAttributes["team"] != "blue" || *init.ProjectAttributes["ssh-keys"] != "admin:"+testSSHKey {
			t.Errorf("%s project %+v", name, init.ProjectAttributes)
		}
		if fi, err := os.Stat(filepath.Join(dir, "out", name, "inputs", "gce-metadata.json")); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s metadata file %v %v", name, fi, err)
		}
	}
	if a := f.opts["a"].GCEMetadata.Initial; *a.InstanceAttributes["role"] != "a" || (*a.Tags)[0] != "t" {
		t.Errorf("a metadata %+v", a)
	}
}

const testSSHKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq1Z3V4a5n9o1m8Qm2b8y0l0b8m6m0kq2b3c4d5e6f7 pouf"

// A spec without version keeps the earlier behavior: args verbatim and
// relative to the current directory, first-come leases, no lockfile.
func TestClusterLegacySpecUnchanged(t *testing.T) {
	useNetworkBase(t)
	cwd := t.TempDir()
	t.Chdir(cwd)
	spec := &clusterSpec{Overlay: "lab", Provider: "ec2", ReportDir: "out", Instances: []clusterInstance{
		{Name: "a", Profile: "ec2", Args: []string{"--arch", "amd64", "--boot", "bios", "--expect-serial", "login:", "--user-data", "ud", "a.img"}},
		{Name: "b", Args: []string{"--arch", "amd64", "--boot", "bios", "--expect-serial", "login:", "b.img"}},
	}}
	golden := []clusterMember{
		{Name: "a", Profile: "ec2", Output: "out/a", Args: []string{"--network", "overlay:lab", "--instance-name", "a", "--output", "out/a", "--arch", "amd64", "--boot", "bios", "--expect-serial", "login:", "--user-data", "ud", "a.img"}},
		{Name: "b", Output: "out/b", Args: []string{"--network", "overlay:lab", "--instance-name", "b", "--output", "out/b", "--arch", "amd64", "--boot", "bios", "--expect-serial", "login:", "b.img"}},
	}
	if got := legacyMembers(spec); !reflect.DeepEqual(got, golden) {
		t.Fatalf("legacy members\n%+v\nwant\n%+v", got, golden)
	}
	writeFile(t, cwd, "ud", "#cloud-config\n")
	data, _ := json.Marshal(spec)
	path := writeFile(t, t.TempDir(), "legacy.json", string(data))
	f := useFakeVMs(t, "a", "b")
	f.after["a"] = "b"
	if out, err := runPouf(t, "cluster", "--no-user-config", path); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	// Leases are first come; images and inputs stay relative to the cwd.
	if f.snaps["b"].GuestIP != "10.0.2.15" || f.snaps["a"].GuestIP != "10.0.2.16" {
		t.Fatalf("legacy leases a=%s b=%s", f.snaps["a"].GuestIP, f.snaps["b"].GuestIP)
	}
	inspected := append([]string(nil), f.inspected...)
	if len(inspected) != 2 || !contains(inspected, "a.img") || !contains(inspected, "b.img") {
		t.Fatalf("inspected %q", inspected)
	}
	a := f.opts["a"]
	if a.OutputRoot != "out/a" || string(a.Metadata.UserData) != "#cloud-config\n" || a.Config.Seed != "" {
		t.Fatalf("legacy a %+v", a.Config)
	}
	if _, err := os.Stat(filepath.Join(cwd, "out", "overlay.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(cwd, "out", clusterspec.LockfileName)); !os.IsNotExist(err) {
		t.Fatalf("legacy run wrote a lockfile: %v", err)
	}
	// A version 1 key in a legacy spec points at the version key.
	bad := writeFile(t, t.TempDir(), "s.json", `{"provider":"ec2","report_dir":"x","subnet":"10.1.0.0/24","instances":[{"name":"a"}]}`)
	if _, err := runPouf(t, "cluster", bad); err == nil || !strings.Contains(err.Error(), "unknown field") || !strings.Contains(err.Error(), "needs version: 1") {
		t.Fatalf("hint: %v", err)
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestClusterCheckAliasAndDispatch(t *testing.T) {
	useNetworkBase(t)
	_, path := writeV1(t, v1Spec)
	useFakeVMs(t)
	out, err := runPouf(t, "cluster", "check", "--report-dir", filepath.Join(t.TempDir(), "r"), path)
	if err != nil || !strings.Contains(out, "INSTANCE") || !strings.Contains(out, "Lockfile:") {
		t.Fatalf("check alias: %v\n%s", err, out)
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"cluster", "--timeout", "1m", "up", path}, "put options after the subcommand"},
		{[]string{"cluster", "up"}, "usage: pouf cluster up"},
		{[]string{"cluster", "down"}, "usage: pouf cluster down"},
		{[]string{"cluster", "down", "absent"}, `cluster "absent" is not running`},
		{[]string{"cluster", "check", "a", "b"}, "usage: pouf cluster"},
	} {
		if _, err := runPouf(t, tc.args...); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: %v, want %q", tc.args, err, tc.want)
		}
	}
	for _, args := range [][]string{{"cluster", "up", "--help"}, {"help", "cluster", "down"}, {"cluster", "ls", "--help"}} {
		if out, err := runPouf(t, args...); err != nil || !strings.Contains(out, "Usage: pouf cluster") {
			t.Errorf("%v: %v %q", args, err, out)
		}
	}
}

const upSpec = `
version: 1
overlay: uplab
provider: ec2
report_dir: out
seed: fixed
defaults:
  image: images/disk.qcow2
  args: [--no-user-config, --arch, amd64, --boot, bios, --accel, tcg]
instances:
  - name: a
    args: [--verify-provisioning, --ssh-user, debian, --ssh]
  - name: b
`

func TestClusterUpLsDown(t *testing.T) {
	base := useNetworkBase(t)
	dir, path := writeV1(t, upSpec)
	f := useFakeVMs(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out, stderr := newLockedBuffer(), newLockedBuffer()
	done := make(chan error, 1)
	go func() { done <- run(ctx, []string{"cluster", "up", path}, out, stderr) }()
	deadline := time.Now().Add(15 * time.Second)
	for !strings.Contains(out.String(), "cluster uplab is up") {
		select {
		case err := <-done:
			t.Fatalf("up returned early: %v\n%s\n%s", err, out, stderr)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("cluster did not come up:\n%s\n%s", out, stderr)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if s := out.String(); !strings.Contains(s, "instance a: ip 10.0.2.15, ssh 127.0.0.1:2222") || !strings.Contains(s, "instance b: ip 10.0.2.16") || !strings.Contains(s, "instance a: verified; held") {
		t.Fatalf("up output:\n%s", s)
	}
	// The announcement comes after every instance's own line, so a script
	// waiting for it sees the cluster ready.
	if s := strings.TrimRight(out.String(), "\n"); !strings.HasSuffix(s, "cluster uplab is up; stop it with Ctrl-C or: pouf cluster down uplab") {
		t.Fatalf("the ready line is not the last line:\n%s", s)
	}
	sock := filepath.Join(filepath.Dir(base), "clusters", "uplab", "control.sock")
	if fi, err := os.Stat(sock); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("control socket %v %v", fi, err)
	}
	ls, err := runPouf(t, "cluster", "ls")
	if err != nil || !strings.Contains(ls, "uplab") || !strings.Contains(ls, "a=10.0.2.15(ssh 127.0.0.1:2222)") || !strings.Contains(ls, "b=10.0.2.16") || !strings.Contains(ls, filepath.Join(dir, "out")) {
		t.Fatalf("ls: %v\n%s", err, ls)
	}
	// Instances run with pouf run semantics: b has no assertion.
	if f.opts["b"].ExpectSerial != nil || f.opts["a"].Hold == nil || f.opts["b"].Hold != nil {
		t.Fatal("unexpected run options")
	}
	// A second cluster of the same name is refused before it writes anything.
	other := filepath.Join(t.TempDir(), "other")
	if _, err := runPouf(t, "cluster", "up", "--report-dir", other, path); err == nil || !strings.Contains(err.Error(), `cluster "uplab" is already running`) {
		t.Fatalf("second up: %v", err)
	}
	if _, err := os.Stat(other); !os.IsNotExist(err) {
		t.Fatalf("second up left %s: %v", other, err)
	}

	downOut, err := runPouf(t, "cluster", "down", "uplab")
	if err != nil || !strings.Contains(downOut, "cluster uplab stopped") {
		t.Fatalf("down: %v %q", err, downOut)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("up: %v\n%s", err, stderr)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("up did not return after down")
	}
	// down returned only after reports and the lockfile were written.
	for _, p := range []string{"overlay.json", "a.json", "b.json", clusterspec.LockfileName} {
		if _, err := os.Stat(filepath.Join(dir, "out", p)); err != nil {
			t.Errorf("missing %s: %v", p, err)
		}
	}
	var a report.Report
	data, _ := os.ReadFile(filepath.Join(dir, "out", "a.json"))
	if err := json.Unmarshal(data, &a); err != nil || a.Status != report.Passed {
		t.Fatalf("held instance report %v %+v", err, a.Checks)
	}
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Fatalf("socket left behind: %v", err)
	}
	if ls, err := runPouf(t, "cluster", "ls"); err != nil || strings.Contains(ls, "uplab") {
		t.Fatalf("ls after down: %v %q", err, ls)
	}
}

func TestClusterUpStopsOnContextCancel(t *testing.T) {
	useNetworkBase(t)
	dir, path := writeV1(t, upSpec)
	useFakeVMs(t)
	ctx, cancel := context.WithCancel(context.Background())
	out := newLockedBuffer()
	done := make(chan error, 1)
	go func() { done <- run(ctx, []string{"cluster", "up", path}, out, io.Discard) }()
	deadline := time.Now().Add(15 * time.Second)
	for !strings.Contains(out.String(), "is up") {
		if time.Now().After(deadline) {
			t.Fatalf("not up: %s", out)
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel() // Ctrl-C
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("up did not stop")
	}
	if _, err := os.Stat(filepath.Join(dir, "out", clusterspec.LockfileName)); err != nil {
		t.Fatal(err)
	}
}

func TestClusterUpRejectsRunsThatEndOnTheirOwn(t *testing.T) {
	useNetworkBase(t)
	for _, extra := range []string{`"--expect-serial", "login:"`, `"--verify-provisioning", "--ssh-user", "u", "--verify-reprovisioning"`} {
		_, path := writeV1(t, strings.Replace(upSpec, "  - name: b\n", "  - name: b\n    args: ["+extra+"]\n", 1))
		f := useFakeVMs(t)
		reportDir := filepath.Join(t.TempDir(), "r")
		if _, err := runPouf(t, "cluster", "up", "--report-dir", reportDir, path); err == nil || !strings.Contains(err.Error(), `instance "b": cluster up`) && !strings.Contains(err.Error(), "ends the run") {
			t.Errorf("%s: %v", extra, err)
		}
		if f.runs != 0 {
			t.Errorf("%s: booted", extra)
		}
		if _, err := os.Stat(reportDir); !os.IsNotExist(err) {
			t.Errorf("%s: report dir left: %v", extra, err)
		}
	}
}

// Configuration files can define the instances' profiles, so a lockfile
// pins them by digest too.
func TestClusterLockfilePinsConfigFiles(t *testing.T) {
	useNetworkBase(t)
	dir, path := writeV1(t, strings.Replace(v1Spec, "instances:\n", "  profile: lab-ec2\ninstances:\n", 1))
	cfg := writeFile(t, dir, "pouf.toml", "[profiles.lab-ec2]\nextends = \"ec2\"\nmemory = 1536\n")
	f := useFakeVMs(t)
	if out, err := runPouf(t, "cluster", "--config", cfg, path); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if f.opts["a"].Config.MemoryMiB != 1536 {
		t.Fatalf("profile not applied: %+v", f.opts["a"].Config)
	}
	lockPath := filepath.Join(dir, "out", clusterspec.LockfileName)
	data, _ := os.ReadFile(lockPath)
	if !strings.Contains(string(data), "path: "+cfg) || !strings.Contains(string(data), "profile: lab-ec2") {
		t.Fatalf("lockfile lacks the config file:\n%s", data)
	}
	f2 := useFakeVMs(t)
	if _, err := runPouf(t, "cluster", "--config", cfg, "--report-dir", filepath.Join(t.TempDir(), "r"), lockPath); err != nil || f2.opts["a"].Config.MemoryMiB != 1536 {
		t.Fatalf("rerun: %v", err)
	}
	extra := writeFile(t, dir, "extra.toml", "[defaults]\ncpus = 3\n")
	for _, tc := range []struct {
		name, want string
		setup      func()
		args       []string
	}{
		// Without the file the profile itself is unknown.
		{"missing", "unknown profile", nil, nil},
		{"extra", "which the lockfile's run did not", nil, []string{"--config", cfg, "--config", extra}},
		{"changed", "the configuration changed", func() { writeFile(t, dir, "pouf.toml", "[profiles.lab-ec2]\nextends = \"ec2\"\nmemory = 4096\n") }, []string{"--config", cfg}},
	} {
		if tc.setup != nil {
			tc.setup()
		}
		f3 := useFakeVMs(t)
		args := append(append([]string{"cluster"}, tc.args...), "--report-dir", filepath.Join(t.TempDir(), "r"), lockPath)
		if _, err := runPouf(t, args...); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
		if f3.runs != 0 {
			t.Errorf("%s: booted", tc.name)
		}
	}
}
