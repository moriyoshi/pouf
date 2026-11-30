// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"context"
	"errors"
	"path/filepath"

	"golang.org/x/crypto/ssh"

	"pouf/internal/network"
	"pouf/internal/verify"
)

// HoldCheck is the name of the required report check that records the outcome
// of RunOptions.Hold.
const HoldCheck = "held-session"

// ExecResult is the outcome of a command run in a held guest.
type ExecResult = verify.ExecResult

// HeldGuest is a verified, running guest handed to RunOptions.Hold. It is
// valid only until Hold returns.
type HeldGuest interface {
	// SSH is the authenticated connection used by verification. Hold must
	// not close it.
	SSH() *ssh.Client
	// Exec runs a command over the verified connection. It returns when the
	// command finishes or ctx ends; see ExecResult for the exit status.
	Exec(ctx context.Context, cmd string) ExecResult
	// Directory is the run directory holding the report and logs.
	Directory() string
	// Network is the guest's network snapshot when the session was handed
	// over (guest address, MAC, overlay name, egress label).
	Network() network.Snapshot
	// Serial is the path of serial.log, which QEMU keeps appending to while
	// the guest runs.
	Serial() string
}

type heldGuest struct {
	client *ssh.Client
	dir    string
	net    network.Snapshot
}

func (g *heldGuest) SSH() *ssh.Client { return g.client }
func (g *heldGuest) Exec(ctx context.Context, cmd string) ExecResult {
	return verify.Exec(ctx, g.client, cmd)
}
func (g *heldGuest) Directory() string         { return g.dir }
func (g *heldGuest) Network() network.Snapshot { return g.net }
func (g *heldGuest) Serial() string            { return filepath.Join(g.dir, "serial.log") }

// validateHold rejects a Hold that has no verified session to hold.
func validateHold(opts RunOptions, cfg Config) error {
	if opts.Hold == nil {
		return nil
	}
	if !cfg.VerificationEnabled() {
		return errors.New("a held session requires provisioning verification (for example --verify-provisioning)")
	}
	if cfg.VerifyReprovisioning {
		return errors.New("a held session cannot be combined with --verify-reprovisioning")
	}
	return nil
}

// holdVerified adapts Hold to the verifier's post-verification hook.
func holdVerified(hold func(context.Context, HeldGuest) error, dir string, snap network.Snapshot) func(context.Context, *ssh.Client) error {
	return func(ctx context.Context, client *ssh.Client) error {
		return hold(ctx, &heldGuest{client: client, dir: dir, net: snap})
	}
}
