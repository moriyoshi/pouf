// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"pouf/internal/cliconfig"
	"pouf/internal/clikit"
	"pouf/internal/network"
	"pouf/internal/overlay"
	"pouf/internal/qemu"
	"pouf/internal/vmcli"
)

// networkBase locates the overlay runtime directories. Tests replace it.
var networkBase = overlay.DefaultBase

// networkCmd groups the overlay daemon commands; see docs/networking/overlay-design.md "Overlay daemon".
type networkCmd struct {
	Up   networkUpCmd   `cmd:"" help:"Run an overlay network daemon in the foreground."`
	Ls   networkLsCmd   `cmd:"" help:"List running overlay networks."`
	Down networkDownCmd `cmd:"" help:"Stop the overlay network NAME."`
}

// networkCommand parses and runs "pouf network" arguments.
func networkCommand(ctx context.Context, args []string, out, stderr io.Writer) error {
	var c networkCmd
	return parseRun(&env{ctx: ctx, out: out, stderr: stderr}, &c, "pouf network", "", args)
}

type networkUpCmd struct {
	cliconfig.Flags

	Name     string `name:"name" help:"overlay name (lowercase DNS label)"`
	Provider string `name:"provider" help:"provider profile: ec2, gce, azure or none"`
	MTU      uint   `name:"mtu" help:"MTU (0 means the default)"`
	Subnet   string `name:"subnet" placeholder:"CIDR" help:"IPv4 subnet, /16 to /28, with its gateway at the first host address (default: 10.0.2.0/24 with gateway 10.0.2.2)"`

	Egress      string      `name:"egress" default:"denied" help:"denied (hermetic, default) or public (relay guest TCP/UDP to real networks under the egress policy; the overlay is then not hermetic)"`
	EgressAllow clikit.List `name:"egress-allow" placeholder:"CIDR" help:"IPv4 private range guests may also reach with --egress public; repeatable"`
	EgressDNS   clikit.List `name:"egress-dns" placeholder:"ADDR[:PORT]" help:"upstream DNS resolver for names outside the local fixtures (port 53 by default); repeatable"`
	EgressTrace string      `name:"egress-trace" cfgpath:"path" placeholder:"FILE" help:"egress flow trace file (default: egress.jsonl in the runtime directory)"`
}

// egressOptions validates --egress, --egress-allow and --egress-dns and
// returns the engine configuration. A nil configuration means denied. The
// trace is attached by the caller.
func egressOptions(mode string, allow, dns []string) (*network.EgressConfig, error) {
	return vmcli.EgressOptions(mode, allow, dns)
}

func (c *networkUpCmd) Run(e *env) error {
	ctx, stderr := e.ctx, e.stderr
	name, provider, mtu := &c.Name, &c.Provider, &c.MTU
	if !qemu.ValidOverlayName(*name) {
		return fmt.Errorf("--name %q must be a lowercase DNS label", *name)
	}
	if *mtu > 0xffff {
		return fmt.Errorf("--mtu %d is out of range", *mtu)
	}
	var subnet netip.Prefix
	if c.Subnet != "" {
		var err error
		if subnet, err = netip.ParsePrefix(c.Subnet); err != nil {
			return fmt.Errorf("--subnet %q must be an IPv4 CIDR such as 172.31.16.0/20", c.Subnet)
		}
	}
	egress, err := egressOptions(c.Egress, c.EgressAllow, c.EgressDNS)
	if err != nil {
		return err
	}
	if err := clusterLive(ctx, *name); err != nil {
		return err
	}
	if c.EgressTrace != "" && egress == nil {
		return errors.New("--egress-trace requires --egress public")
	}
	base, trusted := networkBase()
	if egress != nil {
		tracePath := c.EgressTrace
		if tracePath == "" {
			tracePath = filepath.Join(overlay.NetworkDir(base, *name), "egress.jsonl")
		}
		trace, err := openEgressTrace(tracePath, overlay.NetworkDir(base, *name), trusted)
		if err != nil {
			return err
		}
		defer trace.Close()
		egress.Trace = trace
		_, _ = fmt.Fprintf(stderr, "egress %s enabled: guests reach real networks; trace %s\n", egress.Label(), tracePath)
	}
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv, err := overlay.NewServer(ctx, overlay.Config{Name: *name, Provider: *provider, MTU: uint16(*mtu), Subnet: subnet, Base: base, Trusted: trusted, Egress: egress})
	if err != nil {
		return err
	}
	defer srv.Close()
	snap := srv.Snapshot()
	_, _ = fmt.Fprintf(stderr, "pouf network %s (%s, subnet %s gateway %s, egress %s) listening on %s\n", *name, *provider, snap.Subnet, snap.Gateway, egress.Label(), srv.SocketPath())
	select {
	case <-srv.Done():
	case <-ctx.Done():
		srv.Close()
	}
	return nil
}

type networkLsCmd struct{}

func (c *networkLsCmd) Run(e *env) error {
	base, _ := networkBase()
	live, err := overlay.List(e.ctx, base)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(e.out, 0, 4, 2, ' ', 0)
	// OWNER is "-" for a `pouf network up` daemon and "cluster" for the
	// overlay of `pouf cluster up NAME`. Empty columns print "-" so that
	// every row has the same number of fields.
	_, _ = fmt.Fprintln(w, "NAME\tPROVIDER\tEGRESS\tINSTANCES\tOWNER")
	for _, st := range live {
		instances, owner := strings.Join(st.Instances(), ","), "-"
		if instances == "" {
			instances = "-"
		}
		if st.Cluster != "" {
			owner = "cluster"
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", st.Name, st.Provider, egressLabel(st.Egress), instances, owner)
	}
	return w.Flush()
}

type networkDownCmd struct {
	Args []string `arg:"" optional:"" name:"name" sep:"none" help:"overlay name"`
}

func (c *networkDownCmd) Run(e *env) error {
	if len(c.Args) != 1 || !qemu.ValidOverlayName(c.Args[0]) {
		return errors.New("usage: pouf network down NAME")
	}
	base, _ := networkBase()
	sock := filepath.Join(overlay.NetworkDir(base, c.Args[0]), overlay.ControlSocketName)
	// The overlay of `pouf cluster up` refuses the request itself, naming
	// the cluster to stop instead.
	if err := overlay.Down(e.ctx, sock); err != nil {
		return fmt.Errorf("overlay %q: %w", c.Args[0], err)
	}
	return nil
}

// clusterLive refuses an overlay name that a running `pouf cluster up`
// owns. Its control socket lives for the whole run, so this also covers a
// cluster that has not started serving its overlay yet.
func clusterLive(ctx context.Context, name string) error {
	base, _ := clusterBase()
	pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var st clusterStatus
	if overlay.QueryStatus(pctx, filepath.Join(overlay.NetworkDir(base, name), overlay.ControlSocketName), &st) != nil {
		return nil
	}
	return fmt.Errorf("overlay %q belongs to the running cluster %q; join it with --network overlay:%s or stop it with pouf cluster down %s", name, name, name, name)
}

// overlayAttacher connects to the running overlay daemon NAME. The returned
// close function is a no-op: each run's session is closed by its own network.
func overlayAttacher(ctx context.Context, name string) (qemu.NetworkAttacher, func(), error) {
	if !qemu.ValidOverlayName(name) {
		return nil, nil, fmt.Errorf("overlay name %q must be a lowercase DNS label", name)
	}
	base, _ := networkBase()
	a, err := overlay.NewAttacher(ctx, filepath.Join(overlay.NetworkDir(base, name), overlay.ControlSocketName))
	if err != nil {
		return nil, nil, fmt.Errorf("overlay %q is not running (start it with pouf network up or pouf cluster up): %w", name, err)
	}
	return a, func() {}, nil
}

func egressLabel(l string) string {
	if l == "" {
		return "denied"
	}
	return l
}

// openEgressTrace opens the daemon's egress trace for appending (an earlier
// daemon's records are kept, and a live daemon's file is never truncated).
// The runtime directory is created first because the default trace lives in it.
func openEgressTrace(path, runtimeDir, trusted string) (*os.File, error) {
	if err := overlay.EnsureDir(runtimeDir, trusted); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open egress trace: %w", err)
	}
	return f, nil
}
