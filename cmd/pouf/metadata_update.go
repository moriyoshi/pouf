package main

import (
	"bytes"
	"context"
	"errors"
	"time"

	"pouf/internal/cliconfig"
	"pouf/internal/provider/gce"
)

func loadMetadataUpdate(path string) (gce.Update, error) {
	data, err := readSmallFile(path, gce.MaxUpdateBytes)
	if err != nil {
		return gce.Update{}, err
	}
	return gce.DecodeUpdate(bytes.NewReader(data))
}

// metadataUpdateCmd is "pouf metadata update".
type metadataUpdateCmd struct {
	cliconfig.Flags

	Socket  string        `name:"socket" cfgpath:"path" help:"private metadata control socket printed by a running GCE VM or fixture"`
	File    string        `name:"file" cfgpath:"path" help:"JSON update file with instance_attributes, project_attributes, or tags"`
	Timeout time.Duration `name:"timeout" default:"10s" help:"control request deadline"`
}

func (c *metadataUpdateCmd) Run(e *env) error {
	if c.Socket == "" || c.File == "" {
		return errors.New("usage: pouf metadata update --socket PATH --file UPDATE.json")
	}
	if c.Timeout <= 0 {
		return errors.New("timeout must be positive")
	}
	update, err := loadMetadataUpdate(c.File)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(e.ctx, c.Timeout)
	defer cancel()
	result, err := gce.SendUpdate(ctx, c.Socket, update)
	if err != nil {
		return err
	}
	return printJSON(e.out, result)
}
