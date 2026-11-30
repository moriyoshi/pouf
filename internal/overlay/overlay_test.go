// SPDX-License-Identifier: MIT OR Apache-2.0

package overlay

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pouf/internal/network"
	"pouf/internal/qemu"
)

func newDaemon(t *testing.T, provider string) (*Server, Config) {
	t.Helper()
	base := filepath.Join(t.TempDir(), "n")
	cfg := Config{Name: "lab", Provider: provider, Base: base}
	s, err := NewServer(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s, cfg
}

func attacher(t *testing.T, s *Server) *Attacher {
	t.Helper()
	a, err := NewAttacher(context.Background(), s.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func reservation(t *testing.T, name, provider string) qemu.NetworkReservation {
	t.Helper()
	return qemu.NetworkReservation{
		Overlay: "lab", InstanceName: name, Provider: provider,
		SocketPath: filepath.Join(t.TempDir(), "network.sock"),
	}
}

func text(s string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, s) })
}

// instance is a started run with a connected synthetic guest.
type instance struct {
	lease *lease
	net   qemu.GuestNetwork
	guest *guest
}

func join(t *testing.T, a *Attacher, name, provider string, h qemu.NetworkHandlers) *instance {
	t.Helper()
	l, err := a.Reserve(context.Background(), reservation(t, name, provider))
	if err != nil {
		t.Fatal(err)
	}
	gn, err := l.Start(context.Background(), h)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gn.Close)
	lz := l.(*lease)
	return &instance{lease: lz, net: gn, guest: newGuest(t, lz.res.SocketPath, l.IP(), l.MAC())}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	until := time.Now().Add(liveness)
	for time.Now().Before(until) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func status(t *testing.T, s *Server) *Status {
	t.Helper()
	st, err := Ping(context.Background(), s.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestDaemonLifecycle(t *testing.T) {
	s, cfg := newDaemon(t, "ec2")
	st := status(t, s)
	if st.Name != "lab" || st.Provider != "ec2" || st.MTU != network.MTU || st.PID != os.Getpid() || len(st.Instances()) != 0 {
		t.Fatalf("status: %+v", st)
	}
	fi, err := os.Stat(filepath.Dir(s.SocketPath()))
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("runtime dir: %v %v", fi, err)
	}
	if _, err := NewServer(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("second up: %v", err)
	}
	live, err := List(context.Background(), cfg.Base)
	if err != nil || len(live) != 1 || live[0].Name != "lab" {
		t.Fatalf("list: %+v %v", live, err)
	}
	if err := Down(context.Background(), s.SocketPath()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.Done():
	case <-time.After(liveness):
		t.Fatal("daemon did not stop after down")
	}
	if _, err := os.Lstat(s.SocketPath()); !os.IsNotExist(err) {
		t.Fatalf("socket not removed: %v", err)
	}
	if _, err := Ping(context.Background(), s.SocketPath()); err == nil {
		t.Fatal("daemon still answers")
	}
}

func TestStaleSocketReplacedAndSkipped(t *testing.T) {
	base := filepath.Join(t.TempDir(), "n")
	cfg := Config{Name: "old", Provider: "none", Base: base}
	dir := NetworkDir(base, "old")
	if err := EnsureDir(dir, ""); err != nil {
		t.Skip(err) // parent absent
	}
	stale := filepath.Join(dir, ControlSocketName)
	ln, err := net.Listen("unix", stale)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = ln.Close() // leaves the socket file behind
	if _, err := os.Lstat(stale); err != nil {
		t.Fatal(err)
	}
	if live, _ := List(context.Background(), base); len(live) != 0 {
		t.Fatalf("stale directory listed: %+v", live)
	}
	if _, err := os.Lstat(stale); err != nil {
		t.Fatalf("ls deleted the stale socket: %v", err)
	}
	s, err := NewServer(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if st := status(t, s); st.Provider != "none" {
		t.Fatalf("status: %+v", st)
	}
	// A regular file is never replaced.
	cfg.Name = "file"
	if err := EnsureDir(NetworkDir(base, "file"), ""); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(NetworkDir(base, "file"), ControlSocketName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewServer(context.Background(), cfg); err == nil {
		t.Fatal("replaced a regular file")
	}
}

func TestEnsureDirChecks(t *testing.T) {
	root := t.TempDir()
	good := filepath.Join(root, "a", "b")
	if err := EnsureDir(good, root); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(root, "a"), good} {
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o700 {
			t.Fatalf("%s mode %v", p, fi.Mode())
		}
	}
	if err := os.Chmod(filepath.Join(root, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDir(good, root); err == nil || !strings.Contains(err.Error(), "0700") {
		t.Fatalf("loose mode accepted: %v", err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDir(link, ""); err == nil {
		t.Fatal("symlink accepted")
	}
	if _, err := NewServer(context.Background(), Config{Name: "Bad_Name", Provider: "none", Base: root}); err == nil {
		t.Fatal("bad name accepted")
	}
}

func TestReserveLeasesAndValidation(t *testing.T) {
	s, _ := newDaemon(t, "ec2")
	a := attacher(t, s)
	r1, err := a.Reserve(context.Background(), reservation(t, "a", "ec2"))
	if err != nil {
		t.Fatal(err)
	}
	defer r1.Release()
	r2, err := a.Reserve(context.Background(), reservation(t, "b", "ec2"))
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Release()
	if r1.IP() == r2.IP() || r1.MAC() == r2.MAC() || r1.IP() == "" {
		t.Fatalf("leases: %s/%s %s/%s", r1.IP(), r1.MAC(), r2.IP(), r2.MAC())
	}
	if got := status(t, s).Instances(); len(got) != 2 {
		t.Fatalf("instances: %v", got)
	}
	for name, res := range map[string]qemu.NetworkReservation{
		"provider": reservation(t, "c", "gce"),
		"none":     reservation(t, "c", "none"),
		"mtu":      func() qemu.NetworkReservation { r := reservation(t, "c", "ec2"); r.MTU = 9001; return r }(),
		"dup":      reservation(t, "a", "ec2"),
	} {
		if l, err := a.Reserve(context.Background(), res); err == nil {
			l.Release()
			t.Fatalf("%s mismatch accepted", name)
		}
	}
	// A matching explicit MTU is fine.
	res := reservation(t, "d", "ec2")
	res.MTU = network.MTU
	l, err := a.Reserve(context.Background(), res)
	if err != nil {
		t.Fatal(err)
	}
	l.Release()
	// Release detaches.
	r1.Release()
	waitFor(t, "release to detach", func() bool {
		for _, n := range status(t, s).Instances() {
			if n == "a" {
				return false
			}
		}
		return true
	})
	if _, err := r1.Start(context.Background(), qemu.NetworkHandlers{}); err == nil {
		t.Fatal("start after release")
	}
}

func TestFramesDHCPPingAndMetadata(t *testing.T) {
	s, _ := newDaemon(t, "ec2")
	a := attacher(t, s)
	ia := join(t, a, "a", "ec2", qemu.NetworkHandlers{Metadata: text("meta a")})
	ib := join(t, a, "b", "ec2", qemu.NetworkHandlers{Metadata: text("meta b")})
	ic := join(t, a, "c", "ec2", qemu.NetworkHandlers{}) // no metadata offered

	for _, in := range []*instance{ia, ib} {
		offer := in.guest.dhcp(in.net.MAC())
		if offer.YourIPAddr.String() != in.net.IP() {
			t.Fatalf("lease for %s: offered %s", in.net.IP(), offer.YourIPAddr)
		}
	}
	if err := ia.guest.echo(ib.net.IP()); err != nil {
		t.Fatal(err)
	}
	if err := ib.guest.echo(ia.net.IP()); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		in   *instance
		code int
		body string
	}{{ia, 200, "meta a"}, {ib, 200, "meta b"}, {ic, 404, ""}} {
		code, body, err := c.in.guest.get("http://" + network.MetadataIP + "/")
		if err != nil || code != c.code || (c.code == 200 && body != c.body) {
			t.Fatalf("%s metadata: %d %q %v", c.in.net.IP(), code, body, err)
		}
	}
	sa := ia.net.Snapshot()
	if sa.Mode != "overlay" || sa.Overlay != "lab" || sa.InstanceName != "a" || sa.MetadataRequests != 1 || sa.DHCPOffers != 1 || sa.FramesReceived == 0 || sa.GuestIP != ia.net.IP() {
		t.Fatalf("snapshot A: %+v", sa)
	}
	if sc := ic.net.Snapshot(); sc.InstanceName != "c" || sc.MetadataRequests != 1 {
		t.Fatalf("snapshot C: %+v", sc)
	}
}

func TestServicesAnswer503BeforeStart(t *testing.T) {
	s, _ := newDaemon(t, "ec2")
	a := attacher(t, s)
	l, err := a.Reserve(context.Background(), reservation(t, "early", "ec2"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Release()
	// Before Start the run offers no frame socket, so a guest attaches to the
	// daemon's port socket directly.
	g := newGuest(t, l.(*lease).port, l.IP(), l.MAC())
	code, _, err := g.get("http://" + network.MetadataIP + "/")
	if err != nil || code != http.StatusServiceUnavailable {
		t.Fatalf("before start: %d %v", code, err)
	}
}

func TestAzureServicesPerRun(t *testing.T) {
	s, _ := newDaemon(t, "azure")
	a := attacher(t, s)
	ia := join(t, a, "a", "azure", qemu.NetworkHandlers{WireServer: text("wire a"), HostPlugin: text("host a")})
	ib := join(t, a, "b", "azure", qemu.NetworkHandlers{WireServer: text("wire b")})
	for _, c := range []struct {
		in   *instance
		url  string
		code int
		body string
	}{
		{ia, "http://168.63.129.16/", 200, "wire a"},
		{ia, "http://168.63.129.16:32526/", 200, "host a"},
		{ib, "http://168.63.129.16/", 200, "wire b"},
		{ib, "http://168.63.129.16:32526/", 404, ""},
	} {
		code, body, err := c.in.guest.get(c.url)
		if err != nil || code != c.code || (c.code == 200 && body != c.body) {
			t.Fatalf("%s %s: %d %q %v", c.in.net.IP(), c.url, code, body, err)
		}
	}
}

func TestDialGuestSSHAndWaitReachRightGuest(t *testing.T) {
	s, _ := newDaemon(t, "none")
	a := attacher(t, s)
	res := reservation(t, "a", "none")
	res.SSH = true
	la, err := a.Reserve(context.Background(), res)
	if err != nil {
		t.Fatal(err)
	}
	gna, err := la.Start(context.Background(), qemu.NetworkHandlers{})
	if err != nil {
		t.Fatal(err)
	}
	defer gna.Close()
	ga := newGuest(t, la.(*lease).res.SocketPath, la.IP(), la.MAC())
	ib := join(t, a, "b", "none", qemu.NetworkHandlers{})
	ga.listenBanner("guest a")
	ib.guest.listenBanner("guest b")

	ctx, cancel := context.WithTimeout(context.Background(), liveness)
	defer cancel()
	if err := gna.WaitGuest(ctx); err != nil {
		t.Fatal(err)
	}
	if err := ib.net.WaitGuest(ctx); err != nil {
		t.Fatal(err)
	}
	banner := func(c net.Conn) string {
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(liveness))
		b, _ := io.ReadAll(c)
		return strings.TrimSpace(string(b))
	}
	ca, err := gna.DialGuestSSH(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := banner(ca); got != "guest a" {
		t.Fatalf("A's SSH reached %q", got)
	}
	cb, err := ib.net.DialGuestSSH(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := banner(cb); got != "guest b" {
		t.Fatalf("B's SSH reached %q", got)
	}
	// Loopback forwarding is served by the run, not the daemon.
	addr := gna.Snapshot().SSHAddress
	if !strings.HasPrefix(addr, "127.0.0.1:") {
		t.Fatalf("ssh address %q", addr)
	}
	lc, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if got := banner(lc); got != "guest a" {
		t.Fatalf("loopback reached %q", got)
	}
	// WaitGuest stops with its context.
	wctx, wcancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- gna.WaitGuest(wctx) }()
	wcancel()
	select {
	case <-done:
	case <-time.After(liveness):
		t.Fatal("WaitGuest ignored cancellation")
	}
}

func TestKilledSessionDetachesOnlyItsPort(t *testing.T) {
	s, _ := newDaemon(t, "ec2")
	a := attacher(t, s)
	ia := join(t, a, "a", "ec2", qemu.NetworkHandlers{Metadata: text("meta a")})
	ib := join(t, a, "b", "ec2", qemu.NetworkHandlers{Metadata: text("meta b")})
	if err := ia.guest.echo(ib.net.IP()); err != nil {
		t.Fatal(err)
	}
	// Simulate the run crashing: its session connection just drops.
	_ = ia.lease.session.Close()
	waitFor(t, "A to detach", func() bool {
		got := status(t, s).Instances()
		return len(got) == 1 && got[0] == "b"
	})
	if code, body, err := ib.guest.get("http://" + network.MetadataIP + "/"); err != nil || code != 200 || body != "meta b" {
		t.Fatalf("B after A died: %d %q %v", code, body, err)
	}
	select {
	case err := <-ib.net.Errors():
		t.Fatalf("B got an error: %v", err)
	default:
	}
	// A's port socket is gone with it.
	waitFor(t, "A's port socket removed", func() bool {
		_, err := os.Lstat(ia.lease.port)
		return os.IsNotExist(err)
	})
}

func TestStoppingDaemonDeliversErrors(t *testing.T) {
	s, _ := newDaemon(t, "ec2")
	a := attacher(t, s)
	ia := join(t, a, "a", "ec2", qemu.NetworkHandlers{Metadata: text("meta a")})
	ib := join(t, a, "b", "ec2", qemu.NetworkHandlers{})
	if code, _, err := ia.guest.get("http://" + network.MetadataIP + "/"); err != nil || code != 200 {
		t.Fatalf("metadata: %d %v", code, err)
	}
	before := ia.net.Snapshot()
	s.Close()
	for _, in := range []*instance{ia, ib} {
		select {
		case err := <-in.net.Errors():
			if err == nil {
				t.Fatal("nil error")
			}
		case <-time.After(liveness):
			t.Fatal("no error after the daemon stopped")
		}
	}
	after := ia.net.Snapshot() // daemon gone: last known snapshot
	if after.InstanceName != "a" || after.MetadataRequests != before.MetadataRequests || after.Mode != "overlay" {
		t.Fatalf("last snapshot: %+v (before %+v)", after, before)
	}
	if _, err := ia.net.DialGuestSSH(context.Background()); err == nil {
		t.Fatal("SSH dial worked without a daemon")
	}
}
