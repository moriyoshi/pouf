// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"io"

	"pouf/internal/cliconfig"
	"pouf/internal/vmcli"
)

// vmFlags is the kong grammar shared by "pouf run" and "pouf check"; it lives
// in internal/vmcli so that the e2e harness parses the same arguments.
type vmFlags = vmcli.Flags

// vmInvocation is a parsed and validated run or check command.
type vmInvocation = vmcli.Invocation

// runCmd and checkCmd are the "run" and "check" commands.
type runCmd struct{ vmcli.Flags }
type checkCmd struct{ vmcli.Flags }

func (c *runCmd) Run(e *env) error   { return runVM(e, &c.Flags, "run") }
func (c *checkCmd) Run(e *env) error { return runVM(e, &c.Flags, "check") }

func runVM(e *env, v *vmFlags, command string) error {
	inv, err := v.Invocation(command)
	if err != nil {
		return err
	}
	if inv.Opts.Config.Network == "overlay" {
		attacher, closeAttacher, err := overlayAttacher(e.ctx, inv.Opts.Config.Overlay)
		if err != nil {
			return err
		}
		defer closeAttacher()
		inv.Opts.AttachNetwork = attacher
	}
	_, err = inv.Execute(e.ctx, e.out, e.stderr)
	return err
}

// parseVMArgs parses run/check arguments with pouf's complete configuration
// schema. It returns a nil invocation and nil error when the arguments only
// requested help (written to stderr).
func parseVMArgs(command string, args []string, stderr io.Writer) (*vmInvocation, error) {
	return parseVMArgsConfig(command, args, stderr, cliconfig.Inputs{})
}

// parseVMArgsConfig is parseVMArgs with configuration inputs supplied by the
// caller, such as a cluster's files and an instance's profile.
func parseVMArgsConfig(command string, args []string, stderr io.Writer, in cliconfig.Inputs) (*vmInvocation, error) {
	return vmcli.Parse(command, args, stderr, in, parseConfigured)
}
