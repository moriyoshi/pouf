// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/alecthomas/kong"

	"pouf/internal/cliconfig"
	"pouf/internal/image"
	"pouf/internal/network"
	"pouf/internal/overlay"
	"pouf/internal/qemu"
	"pouf/internal/report"
)

// clusterBase locates the runtime directories of `pouf cluster up`, next to
// the overlay daemons': $XDG_RUNTIME_DIR/pouf/clusters (or
// /tmp/pouf-UID/clusters), one 0700 directory per cluster holding its
// control socket. Tests replace networkBase.
func clusterBase() (base, trusted string) {
	nb, trusted := networkBase()
	return filepath.Join(filepath.Dir(nb), "clusters"), trusted
}

// clusterCommand parses and runs `pouf cluster SUB ...`. It is dispatched
// before the main grammar because kong cannot give one command both a
// positional SPEC (`pouf cluster SPEC`) and subcommands; parsing check and
// up with the prefix "cluster" also keeps the [cluster] configuration
// section applying to them.
func clusterCommand(ctx context.Context, sub string, args []string, out, stderr io.Writer) error {
	e := &env{ctx: ctx, out: out, stderr: stderr}
	type runner interface{ Run(*env) error }
	var root runner
	switch sub {
	case "check":
		root = &clusterCmd{}
	case "up":
		root = &clusterUpCmd{}
	case "down":
		root = &clusterDownCmd{}
	case "ls":
		root = &clusterLsCmd{}
	default:
		return fmt.Errorf("unknown cluster subcommand %q", sub)
	}
	name := "pouf cluster " + sub
	var kctx *kong.Context
	var err error
	if sub == "check" || sub == "up" {
		kctx, _, err = parseConfigured(root, name, "cluster", cliconfig.Inputs{}, out, stderr, args)
	} else {
		kctx, _, err = parseConfigured(root, name, "cluster."+sub, cliconfig.Inputs{}, out, stderr, args)
	}
	if err != nil || kctx == nil {
		return err
	}
	return root.Run(e)
}

// clusterUpCmd keeps a cluster running until it is stopped.
type clusterUpCmd struct {
	cliconfig.Flags

	Timeout     time.Duration `name:"timeout" help:"stop the cluster after this long (0, the default, keeps it up until Ctrl-C or pouf cluster down)"`
	StopTimeout time.Duration `name:"stop-timeout" default:"2m" help:"how long stopping instances may take before they are killed"`
	ReportDir   string        `name:"report-dir" placeholder:"DIR" help:"report directory replacing the spec's report_dir (relative to the current directory); required to rerun a lockfile"`
	Args        []string      `arg:"" optional:"" name:"spec" sep:"none" help:"cluster spec file (.toml, .yaml, .yml or .json)"`
}

func (c *clusterUpCmd) Run(e *env) error { return clusterUp(e.ctx, c, e.out, e.stderr) }

// clusterStatus is the status document of a running `pouf cluster up`.
type clusterStatus struct {
	Name      string                  `json:"name"`
	Provider  string                  `json:"provider"`
	Subnet    string                  `json:"subnet,omitempty"`
	Gateway   string                  `json:"gateway,omitempty"`
	Egress    string                  `json:"egress,omitempty"`
	PID       int                     `json:"pid"`
	Socket    string                  `json:"socket"`
	Spec      string                  `json:"spec"`
	ReportDir string                  `json:"report_dir"`
	State     string                  `json:"state"` // starting, up, stopping
	Instances []clusterInstanceStatus `json:"instances"`
}

// clusterInstanceStatus is one instance of a clusterStatus.
type clusterInstanceStatus struct {
	Name  string `json:"name"`
	IP    string `json:"ip,omitempty"`
	MAC   string `json:"mac,omitempty"`
	SSH   string `json:"ssh,omitempty"`
	State string `json:"state"` // starting, running, held, exited
	Error string `json:"error,omitempty"`
}

// upState is the live state of `pouf cluster up`, shared with the control
// socket.
type upState struct {
	mu     sync.Mutex
	status clusterStatus
	out    io.Writer
	ready  bool

	stop     chan struct{}
	stopOnce sync.Once
}

func (u *upState) snapshot() any {
	u.mu.Lock()
	defer u.mu.Unlock()
	st := u.status
	st.Instances = append([]clusterInstanceStatus(nil), u.status.Instances...)
	return st
}

func (u *upState) requestStop() { u.stopOnce.Do(func() { close(u.stop) }) }

// update changes instance i and announces the cluster once every instance
// is running, held or gone.
func (u *upState) update(i int, f func(*clusterInstanceStatus)) {
	u.mu.Lock()
	defer u.mu.Unlock()
	f(&u.status.Instances[i])
	if u.ready || u.status.State != "up" {
		return
	}
	for _, in := range u.status.Instances {
		if in.State == "starting" {
			return
		}
	}
	u.ready = true
	fmt.Fprintf(u.out, "cluster %s is up; stop it with Ctrl-C or: pouf cluster down %s\n", u.status.Name, u.status.Name)
}

func (u *upState) printf(format string, a ...any) {
	u.mu.Lock()
	defer u.mu.Unlock()
	fmt.Fprintf(u.out, format, a...)
}

// checkUpInstance rejects runs that would end on their own under `up`.
func checkUpInstance(name string, inv *vmInvocation) error {
	cfg := inv.Opts.Config
	switch {
	case cfg.VerifyReprovisioning:
		return fmt.Errorf("instance %q: cluster up cannot hold a --verify-reprovisioning run; use pouf cluster check", name)
	case cfg.VerifyVMBusHeartbeat:
		return fmt.Errorf("instance %q: cluster up cannot hold a --verify-vmbus-heartbeat run; use pouf cluster check", name)
	case inv.Opts.ExpectSerial != nil && !cfg.VerificationEnabled():
		return fmt.Errorf("instance %q: --expect-serial without a verification mode ends the run when it matches; cluster up keeps instances running, so drop it or add --verify-provisioning", name)
	}
	return nil
}

func clusterUp(parent context.Context, c *clusterUpCmd, out, stderr io.Writer) error {
	if len(c.Args) != 1 {
		return errors.New("usage: pouf cluster up [--timeout D] [--stop-timeout D] [--report-dir DIR] SPEC")
	}
	if c.Timeout < 0 || c.StopTimeout < 0 {
		return errors.New("timeouts must not be negative")
	}
	s, err := loadCluster(c.Args[0], c.ReportDir, "run", stderr, cliconfig.Inputs{Files: c.Config, NoUserConfig: c.NoUserConfig})
	if err != nil {
		return err
	}
	for i, inv := range s.invs {
		if err := checkUpInstance(s.members[i].Name, inv); err != nil {
			s.cleanup()
			return err
		}
	}
	specPath, _ := filepath.Abs(c.Args[0])
	u := &upState{out: out, stop: make(chan struct{}), status: clusterStatus{
		Name: s.spec.Overlay, Provider: s.spec.Provider, PID: os.Getpid(), Spec: specPath,
		ReportDir: s.spec.ReportDir, State: "starting",
	}}
	for _, m := range s.members {
		u.status.Instances = append(u.status.Instances, clusterInstanceStatus{Name: m.Name, State: "starting"})
	}
	base, trusted := clusterBase()
	ctl, err := overlay.NewControlServer(parent, overlay.ControlConfig{
		Dir: overlay.NetworkDir(base, s.spec.Overlay), Trusted: trusted,
		Label: fmt.Sprintf("cluster %q", s.spec.Overlay), Status: u.snapshot, Down: u.requestStop,
	})
	if err != nil {
		s.cleanup()
		return err
	}
	defer ctl.Close()
	u.status.Socket = ctl.SocketPath()
	// The cluster's overlay is also served as overlay NAME, so it must not
	// collide with a `pouf network up` daemon of that name.
	nbase, ntrusted := networkBase()
	if err := networkOverlayLive(parent, nbase, s.spec.Overlay); err != nil {
		s.cleanup()
		return err
	}

	// The VMs and the fabric outlive Ctrl-C so that they stop gracefully;
	// kill cancels them once the stop timeout has passed.
	runCtx, kill := context.WithCancel(context.WithoutCancel(parent))
	defer kill()
	cf, err := s.startFabricInspect(runCtx, parent)
	if err != nil {
		s.cleanup()
		return err
	}
	defer cf.close()
	// Serve the fabric through the overlay daemon protocol, so that
	// `pouf network ls` lists it and `pouf run --network overlay:NAME`
	// joins it. The spec's instance names stay the cluster's.
	reserved := make([]string, len(s.members))
	for i, m := range s.members {
		reserved[i] = m.Name
	}
	osrv, err := overlay.NewServer(runCtx, overlay.Config{
		Name: s.spec.Overlay, Provider: s.spec.Provider, Base: nbase, Trusted: ntrusted,
		Fabric: cf.fabric, Cluster: s.spec.Overlay, Reserved: reserved,
	})
	if err != nil {
		cf.close()
		s.cleanup()
		return err
	}
	// Deferred after cf.close, so it runs first: the joined runs detach
	// before the fabric closes.
	defer osrv.Close()
	snap := cf.fabric.Snapshot()
	u.mu.Lock()
	u.status.Subnet, u.status.Gateway, u.status.Egress, u.status.State = snap.Subnet, snap.Gateway, snap.Egress, "up"
	u.mu.Unlock()
	fmt.Fprintf(stderr, "pouf cluster %s (%s, subnet %s, egress %s): control socket %s; overlay %s joinable at %s\n", s.spec.Overlay, s.spec.Provider, snap.Subnet, snap.Egress, ctl.SocketPath(), s.spec.Overlay, osrv.SocketPath())

	attacher := qemu.FabricAttacher(cf.fabric)
	release := make(chan struct{})
	// mu serializes stderr between the instances' prefixed output and the
	// cluster's own messages.
	var mu sync.Mutex
	logf := func(format string, a ...any) {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprintf(stderr, format, a...)
	}
	results := make([]instanceResult, len(s.invs))
	cancels := make([]context.CancelFunc, len(s.invs))
	done := make(chan int, len(s.invs))
	for i, inv := range s.invs {
		name := s.members[i].Name
		var info *image.Info
		if cf.infos != nil {
			info = cf.infos[i]
		}
		inv.Opts.AttachNetwork = attacher
		held := inv.Opts.Config.VerificationEnabled()
		ictx, cancel := context.WithCancel(runCtx)
		cancels[i] = cancel
		var timedOut bool
		var timer *time.Timer
		if held {
			// A held instance's --timeout bounds the time until it is
			// verified; after that it runs until the cluster stops.
			timer = time.AfterFunc(inv.Timeout, func() {
				mu.Lock()
				timedOut = true
				mu.Unlock()
				cancel()
			})
		}
		// Each instance's line is printed before its state update, which may
		// announce the cluster, so "cluster ... is up" comes last.
		hooks := instanceHooks{onNetwork: func(n network.Snapshot) {
			if n.SSHAddress != "" {
				u.printf("instance %s: ip %s, ssh %s\n", name, n.GuestIP, n.SSHAddress)
			} else {
				u.printf("instance %s: ip %s\n", name, n.GuestIP)
			}
			u.update(i, func(st *clusterInstanceStatus) {
				st.IP, st.MAC, st.SSH = n.GuestIP, n.GuestMAC, n.SSHAddress
				if !held {
					st.State = "running"
				}
			})
		}}
		if held {
			hooks.hold = func(hctx context.Context, g qemu.HeldGuest) error {
				timer.Stop()
				u.printf("instance %s: verified; held until the cluster stops\n", name)
				u.update(i, func(st *clusterInstanceStatus) { st.State = "held" })
				select {
				case <-release:
					return nil
				case <-hctx.Done():
					return hctx.Err()
				}
			}
		}
		go func() {
			var stdout bytes.Buffer
			errw := &prefixWriter{mu: &mu, dst: stderr, prefix: "[" + name + "] "}
			rep, runErr := executeInstance(ictx, inv, info, &stdout, errw, hooks)
			if timer != nil {
				timer.Stop()
			}
			errw.flush()
			mu.Lock()
			if timedOut && runErr != nil {
				runErr = fmt.Errorf("%w: %w (timed out after %s)", runErr, errNotVerified, inv.Timeout)
			}
			mu.Unlock()
			runErr = saveInstanceReport(s.spec.ReportDir, name, stdout.Bytes(), runErr)
			results[i] = instanceResult{Name: name, Report: rep, Err: runErr}
			u.update(i, func(st *clusterInstanceStatus) {
				st.State = "exited"
				if runErr != nil {
					st.Error = runErr.Error()
				}
			})
			done <- i
		}()
	}

	var lifetime <-chan time.Time
	if c.Timeout > 0 {
		t := time.NewTimer(c.Timeout)
		defer t.Stop()
		lifetime = t.C
	}
	remaining := len(s.invs)
	stopping := false
	for remaining > 0 && !stopping {
		select {
		case i := <-done:
			remaining--
			if remaining > 0 {
				logf("instance %s exited before the cluster stopped: %v\n", s.members[i].Name, results[i].Err)
			}
		case <-parent.Done():
			stopping = true
		case <-u.stop:
			stopping = true
		case <-lifetime:
			stopping = true
		}
	}
	// Runs that joined the overlay from other processes are detached as
	// when a `pouf network up` daemon stops: their sessions end and their
	// runs see the overlay go away.
	osrv.Close()
	if stopping {
		u.mu.Lock()
		u.status.State = "stopping"
		u.mu.Unlock()
		logf("stopping cluster %s\n", s.spec.Overlay)
		close(release)
		for i, inv := range s.invs {
			if !inv.Opts.Config.VerificationEnabled() {
				cancels[i]()
			}
		}
		grace := time.NewTimer(c.StopTimeout)
		for remaining > 0 {
			select {
			case <-done:
				remaining--
			case <-grace.C:
				logf("instances did not stop within %s; killing them\n", c.StopTimeout)
				kill()
			}
		}
		grace.Stop()
	}
	for _, cancel := range cancels {
		cancel()
	}
	rep, _ := composeOverlayReport(s.spec, cf.fabric.Snapshot(), results)
	return s.finish(cf, rep, results, upVerdict(results), out)
}

// networkOverlayLive refuses an overlay name that a `pouf network up`
// daemon under base serves.
func networkOverlayLive(ctx context.Context, base, name string) error {
	sock := filepath.Join(overlay.NetworkDir(base, name), overlay.ControlSocketName)
	pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	st, err := overlay.Ping(pctx, sock)
	if err != nil {
		return nil
	}
	if st.Cluster != "" {
		return fmt.Errorf("overlay %q is already served by cluster %q (%s)", name, st.Cluster, sock)
	}
	return fmt.Errorf("overlay %q is already running as pouf network up (pid %d, %s); stop it with pouf network down %s or rename the spec's overlay", name, st.PID, sock, name)
}

// errNotVerified marks a held instance whose --timeout ended its run
// before verification passed.
var errNotVerified = errors.New("the guest was not verified in time")

// upVerdict fails a cluster whose instances failed. Instances stopped by
// the cluster are not failures: a held instance passes its held-session
// check, and a plain one ends inconclusive, as `pouf run` does on Ctrl-C.
func upVerdict(results []instanceResult) error {
	var bad []string
	for _, r := range results {
		failed := r.Report != nil && r.Report.Status == report.Failed
		if r.Err != nil && !errors.Is(r.Err, context.Canceled) {
			failed = true
		}
		if errors.Is(r.Err, errNotVerified) {
			failed = true
		}
		if failed {
			bad = append(bad, r.Name)
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("%d of %d instances failed: %v", len(bad), len(results), bad)
	}
	return nil
}

type clusterLsCmd struct{}

func (c *clusterLsCmd) Run(e *env) error {
	base, _ := clusterBase()
	var list []clusterStatus
	if err := overlay.ListControl(e.ctx, base, func(_ string, raw json.RawMessage) {
		var st clusterStatus
		if json.Unmarshal(raw, &st) == nil {
			list = append(list, st)
		}
	}); err != nil {
		return err
	}
	w := tabwriter.NewWriter(e.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tPROVIDER\tSUBNET\tSTATE\tINSTANCES\tREPORT_DIR")
	for _, st := range list {
		var ins []string
		for _, in := range st.Instances {
			desc := in.Name
			if in.IP != "" {
				desc += "=" + in.IP
			}
			if in.SSH != "" {
				desc += "(ssh " + in.SSH + ")"
			}
			if in.State != "running" && in.State != "held" {
				desc += "[" + in.State + "]"
			}
			ins = append(ins, desc)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", st.Name, st.Provider, st.Subnet, st.State, strings.Join(ins, ","), st.ReportDir)
	}
	return w.Flush()
}

type clusterDownCmd struct {
	Timeout time.Duration `name:"timeout" default:"5m" help:"how long to wait for the cluster to stop and write its reports and lockfile (0 returns once the request is accepted)"`
	Args    []string      `arg:"" optional:"" name:"name" sep:"none" help:"cluster name (the spec's overlay)"`
}

func (c *clusterDownCmd) Run(e *env) error {
	if len(c.Args) != 1 || !qemu.ValidOverlayName(c.Args[0]) {
		return errors.New("usage: pouf cluster down [--timeout D] NAME")
	}
	name := c.Args[0]
	base, _ := clusterBase()
	sock := filepath.Join(overlay.NetworkDir(base, name), overlay.ControlSocketName)
	var st clusterStatus
	if err := overlay.QueryStatus(e.ctx, sock, &st); err != nil {
		return fmt.Errorf("cluster %q is not running: %w", name, err)
	}
	if err := overlay.Down(e.ctx, sock); err != nil {
		return fmt.Errorf("cluster %q: %w", name, err)
	}
	if c.Timeout == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(e.ctx, c.Timeout)
	defer cancel()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		var probe clusterStatus
		if overlay.QueryStatus(ctx, sock, &probe) != nil && ctx.Err() == nil {
			fmt.Fprintf(e.out, "cluster %s stopped; reports in %s\n", name, st.ReportDir)
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("cluster %q did not stop within %s", name, c.Timeout)
		case <-tick.C:
		}
	}
}
