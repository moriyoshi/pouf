package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"io"
	"time"

	"pouf/internal/provider/gce"
)

func loadMetadataUpdate(path string) (gce.Update, error) {
	data, err := readSmallFile(path, gce.MaxUpdateBytes)
	if err != nil {
		return gce.Update{}, err
	}
	return gce.DecodeUpdate(bytes.NewReader(data))
}

func metadataUpdate(ctx context.Context, args []string, out, stderr io.Writer) error {
	f := flags("metadata update", stderr)
	socket := f.String("socket", "", "private metadata control socket printed by a running GCE VM or fixture")
	file := f.String("file", "", "JSON update file with instance_attributes, project_attributes, or tags")
	timeout := f.Duration("timeout", 10*time.Second, "control request deadline")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if f.NArg() != 0 || *socket == "" || *file == "" {
		return errors.New("usage: pouf metadata update --socket PATH --file UPDATE.json")
	}
	if *timeout <= 0 {
		return errors.New("timeout must be positive")
	}
	update, err := loadMetadataUpdate(*file)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	result, err := gce.SendUpdate(ctx, *socket, update)
	if err != nil {
		return err
	}
	return printJSON(out, result)
}
