package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"

	"pouf/internal/overlay"
	"pouf/internal/qemu"
)

// networkBase locates the overlay runtime directories. Tests replace it.
var networkBase = overlay.DefaultBase

const networkUsage = `usage:
  pouf network up --name NAME --provider ec2|gce|azure|none [--mtu N]
  pouf network ls
  pouf network down NAME`

// networkCommand manages overlay daemons; see docs/OVERLAY.md "Overlay daemon".
func networkCommand(ctx context.Context, args []string, out, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New(networkUsage)
	}
	switch args[0] {
	case "up":
		return networkUp(ctx, args[1:], stderr)
	case "ls":
		return networkLs(ctx, args[1:], out, stderr)
	case "down":
		return networkDown(ctx, args[1:], stderr)
	case "-h", "--help", "help":
		_, _ = fmt.Fprintln(stderr, networkUsage)
		return nil
	}
	return fmt.Errorf("unknown network command %q\n%s", args[0], networkUsage)
}

func networkUp(ctx context.Context, args []string, stderr io.Writer) error {
	f := flag.NewFlagSet("network up", flag.ContinueOnError)
	f.SetOutput(stderr)
	name := f.String("name", "", "overlay name (lowercase DNS label)")
	provider := f.String("provider", "", "provider profile: ec2, gce, azure or none")
	mtu := f.Uint("mtu", 0, "MTU (0 means the default)")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if f.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q", f.Arg(0))
	}
	if !qemu.ValidOverlayName(*name) {
		return fmt.Errorf("--name %q must be a lowercase DNS label", *name)
	}
	if *mtu > 0xffff {
		return fmt.Errorf("--mtu %d is out of range", *mtu)
	}
	base, trusted := networkBase()
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv, err := overlay.NewServer(ctx, overlay.Config{Name: *name, Provider: *provider, MTU: uint16(*mtu), Base: base, Trusted: trusted})
	if err != nil {
		return err
	}
	defer srv.Close()
	_, _ = fmt.Fprintf(stderr, "pouf network %s (%s) listening on %s\n", *name, *provider, srv.SocketPath())
	select {
	case <-srv.Done():
	case <-ctx.Done():
		srv.Close()
	}
	return nil
}

func networkLs(ctx context.Context, args []string, out, stderr io.Writer) error {
	f := flag.NewFlagSet("network ls", flag.ContinueOnError)
	f.SetOutput(stderr)
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	base, _ := networkBase()
	live, err := overlay.List(ctx, base)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "NAME\tPROVIDER\tINSTANCES")
	for _, st := range live {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\n", st.Name, st.Provider, strings.Join(st.Instances(), ","))
	}
	return w.Flush()
}

func networkDown(ctx context.Context, args []string, stderr io.Writer) error {
	f := flag.NewFlagSet("network down", flag.ContinueOnError)
	f.SetOutput(stderr)
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if f.NArg() != 1 || !qemu.ValidOverlayName(f.Arg(0)) {
		return errors.New("usage: pouf network down NAME")
	}
	base, _ := networkBase()
	sock := filepath.Join(overlay.NetworkDir(base, f.Arg(0)), overlay.ControlSocketName)
	if err := overlay.Down(ctx, sock); err != nil {
		return fmt.Errorf("overlay %q: %w", f.Arg(0), err)
	}
	return nil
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
		return nil, nil, fmt.Errorf("overlay %q is not running (start it with pouf network up): %w", name, err)
	}
	return a, func() {}, nil
}
