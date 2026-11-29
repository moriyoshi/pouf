package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"pouf/internal/cliconfig"
	"pouf/internal/provider/ec2"
	"pouf/internal/provider/gce"
)

// metadataGCECmd is "pouf metadata gce".
type metadataGCECmd struct {
	cliconfig.Flags

	Listen        string `name:"listen" default:"127.0.0.1:8000" help:"literal loopback address for the standalone fixture"`
	InstanceID    string `name:"instance-id" help:"synthetic unsigned decimal instance ID"`
	ProjectID     string `name:"project-id" default:"pouf-local" help:"synthetic project ID"`
	ProjectNumber string `name:"project-number" default:"100000000000" help:"synthetic numeric project ID"`
	Zone          string `name:"zone" default:"us-central1-a" help:"synthetic zone"`
	Name          string `name:"name" default:"pouf" help:"synthetic instance name"`
	Hostname      string `name:"hostname" help:"synthetic hostname; defaults to NAME.c.PROJECT.internal"`
	PrivateIP     string `name:"private-ip" default:"10.0.2.15" help:"synthetic guest IPv4 address"`
	SSHUser       string `name:"ssh-user" help:"guest account to prefix metadata SSH keys"`
	UserData      string `name:"user-data" cfgpath:"path" help:"cloud-init user-data file"`
	SSHKey        string `name:"ssh-key" cfgpath:"path" help:"SSH public key file"`
	StartupScript string `name:"startup-script" cfgpath:"path" help:"inline GCE startup script file (at most 256 KiB)"`
	GCEMetadata   string `name:"gce-metadata" cfgpath:"path" help:"initial GCE metadata JSON file"`
	ControlSocket string `name:"control-socket" cfgpath:"path" help:"host-only control socket; defaults to a new private temporary directory"`
}

func (c *metadataGCECmd) Run(e *env) error {
	ctx, out, stderr := e.ctx, e.out, e.stderr
	cfg := gce.Config{
		InstanceID: c.InstanceID, ProjectID: c.ProjectID, ProjectNumber: c.ProjectNumber, Zone: c.Zone,
		Name: c.Name, Hostname: c.Hostname, PrivateIP: c.PrivateIP, SSHUser: c.SSHUser,
	}
	userData, key, startupScript, initial, controlPath, listen := c.UserData, c.SSHKey, c.StartupScript, c.GCEMetadata, c.ControlSocket, c.Listen
	var files ec2.Config
	if err := loadMetadataFiles(&files, userData, key); err != nil {
		return err
	}
	cfg.UserData = files.UserData
	if files.PublicKey != "" {
		cfg.PublicKeys = []string{files.PublicKey}
	}
	if initial != "" {
		var err error
		cfg.Initial, err = loadMetadataUpdate(initial)
		if err != nil {
			return err
		}
	}
	if startupScript != "" {
		if err := loadStartupScript(&cfg, startupScript); err != nil {
			return err
		}
	}
	trace := &lockedWriter{writer: stderr}
	handler, err := gce.New(cfg, trace)
	if err != nil {
		return err
	}
	defer handler.Close()
	path := controlPath
	if path == "" {
		dir, err := os.MkdirTemp("/tmp", "pouf-metadata-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		path = filepath.Join(dir, "control.sock")
	}
	control, err := gce.NewControl(ctx, path, handler, trace)
	if err != nil {
		return err
	}
	defer control.Close()
	fmt.Fprintln(out, "Metadata control:", control.Path())
	return serveMetadataFixture(ctx, listen, "GCE", handler, out)
}

func serveMetadataFixture(ctx context.Context, listen, name string, handler http.Handler, out io.Writer) error {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("metadata fixture must bind a literal loopback IP")
	}
	listener, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	var workers sync.WaitGroup
	server := &http.Server{ConnState: func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			workers.Add(1)
		case http.StateClosed, http.StateHijacked:
			workers.Done()
		}
	}, BaseContext: func(net.Listener) context.Context { return ctx }, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 * 1024}
	done := make(chan struct{})
	var serveErr error
	go func() { serveErr = server.Serve(listener); close(done) }()
	defer func() { _ = server.Close(); <-done; workers.Wait() }()
	fmt.Fprintln(out, "Synthetic "+strings.ToUpper(name)+" metadata fixture:", listener.Addr())
	fmt.Fprintln(out, "Standalone fixture; not connected to guest networking. No real cloud credentials or signatures.")
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return server.Shutdown(shutdownCtx)
	case <-done:
		if errors.Is(serveErr, http.ErrServerClosed) {
			return nil
		}
		return serveErr
	}
}

type lockedWriter struct {
	mu     sync.Mutex
	writer io.Writer
}

func (w *lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.writer.Write(p)
}

func loadStartupScript(cfg *gce.Config, path string) error {
	data, err := readSmallFile(path, gce.MaxStartupScriptBytes)
	if err != nil {
		return err
	}
	if cfg.Initial.InstanceAttributes == nil {
		cfg.Initial.InstanceAttributes = map[string]*string{}
	}
	if _, exists := cfg.Initial.InstanceAttributes["startup-script"]; exists {
		return errors.New("--startup-script conflicts with startup-script in --gce-metadata")
	}
	value := string(data)
	cfg.Initial.InstanceAttributes["startup-script"] = &value
	_, err = gce.StartupScript(*cfg)
	return err
}

// metadataGCE parses and runs "pouf metadata gce" arguments.
func metadataGCE(ctx context.Context, args []string, out, stderr io.Writer) error {
	var c metadataGCECmd
	return parseRun(&env{ctx: ctx, out: out, stderr: stderr}, &c, "pouf metadata gce", "", args)
}
