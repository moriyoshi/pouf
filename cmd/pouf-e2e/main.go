// SPDX-License-Identifier: MIT OR Apache-2.0

// pouf-e2e runs Starlark end-to-end scenarios that boot guests under QEMU on
// private pouf networks. See docs/testing/e2e.md.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/alecthomas/kong"

	"pouf/internal/clikit"
	"pouf/internal/e2e"
)

// cli is the kong grammar of pouf-e2e.
type cli struct {
	Version       kong.VersionFlag `name:"version" help:"Print the version and exit."`
	Check         bool             `name:"check" help:"Parse and resolve the scenarios without running them."`
	Preflight     bool             `name:"preflight" help:"Probe the requirements of the scenarios and exit."`
	SkipPreflight bool             `name:"skip-preflight" help:"Run without probing requirements first."`
	AllowInternet bool             `name:"allow-internet" help:"Permit scenarios whose overlays or VMs use public egress (not hermetic)."`
	Artifacts     string           `name:"artifacts" default:".pouf/e2e" help:"Parent directory of the per-scenario artifact directories."`
	KeepArtifacts bool             `name:"keep-artifacts" help:"Keep the artifact directory of passed and skipped scenarios too."`
	Scenarios     []string         `arg:"" optional:"" name:"scenario" sep:"none" help:"Scenario files (.star)."`
}

const description = `pouf-e2e runs Starlark scenarios (e2e/scenarios/*.star) against real guests.

Exit status: 0 when no scenario failed (skips are reported, not counted as
passes), 1 when a scenario failed or --check found an error, 2 for usage
errors and missing requirements, 130 when interrupted.`

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	cancel()
	os.Exit(code)
}

// run parses args and runs the harness. It returns the exit code.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return runWith(ctx, args, stdout, stderr, nil)
}

// runWith is run with a hook that adjusts the e2e configuration (tests).
func runWith(ctx context.Context, args []string, stdout, stderr io.Writer, adjust func(*e2e.Config)) int {
	var c cli
	k, err := clikit.New(&c, stdout, stderr, kong.Name("pouf-e2e"), kong.Description(description), kong.Vars{"version": "pouf-e2e dev"})
	if err != nil {
		fmt.Fprintln(stderr, "pouf-e2e:", err)
		return e2e.ExitUsage
	}
	if len(args) == 0 {
		args = []string{"--help"}
	}
	kctx, err := clikit.Parse(k, args)
	if err != nil {
		fmt.Fprintln(stderr, "pouf-e2e:", err)
		return e2e.ExitUsage
	}
	if kctx == nil { // help or version was printed
		return e2e.ExitOK
	}
	if c.Check && (c.Preflight || c.SkipPreflight) {
		fmt.Fprintln(stderr, "pouf-e2e:", errors.New("--check cannot be combined with --preflight or --skip-preflight"))
		return e2e.ExitUsage
	}
	if c.Preflight && c.SkipPreflight {
		fmt.Fprintln(stderr, "pouf-e2e:", errors.New("--preflight cannot be combined with --skip-preflight"))
		return e2e.ExitUsage
	}
	cfg := e2e.Config{
		Scenarios: c.Scenarios, Artifacts: c.Artifacts, KeepArtifacts: c.KeepArtifacts,
		AllowInternet: c.AllowInternet, Check: c.Check, PreflightOnly: c.Preflight, SkipPreflight: c.SkipPreflight,
		Stdout: stdout, Stderr: stderr,
	}
	if adjust != nil {
		adjust(&cfg)
	}
	return e2e.Main(ctx, cfg)
}
