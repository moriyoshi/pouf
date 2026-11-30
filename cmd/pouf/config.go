// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"errors"
	"fmt"
	"strings"

	"pouf/internal/cliconfig"
)

// configCmd groups the configuration inspection commands; see docs/usage/configuration.md.
type configCmd struct {
	Show configShowCmd `cmd:"" help:"Print the effective options of COMMAND with the source of each value."`
}

type configShowCmd struct {
	cliconfig.Flags
	Profile string   `name:"profile" help:"profile to apply: a preset or a user profile"`
	JSON    bool     `name:"json" help:"print machine-readable JSON"`
	Args    []string `arg:"" optional:"" name:"command" sep:"none" help:"command to show, for example check, metadata.ec2 or network.up"`
}

func (c *configShowCmd) Run(e *env) error {
	if len(c.Args) == 0 {
		return errors.New("usage: pouf config show [--config FILE ...] [--no-user-config] [--profile NAME] COMMAND")
	}
	schema, err := configSchema()
	if err != nil {
		return err
	}
	command := strings.Join(c.Args, ".")
	if _, ok := schema.Commands[command]; !ok {
		return fmt.Errorf("%q is not a configurable command; use one of %s", command, strings.Join(cliconfig.KnownSections, ", "))
	}
	cfg, err := cliconfig.Load(schema, configUserDir(), c.NoUserConfig, c.Config)
	if err != nil {
		return err
	}
	res, err := cfg.Resolve(command, c.Profile)
	if err != nil {
		return err
	}
	if c.JSON {
		return printJSON(e.out, res)
	}
	return res.WriteText(e.out)
}
