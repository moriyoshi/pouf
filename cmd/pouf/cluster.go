package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"text/tabwriter"

	"pouf/internal/network"
	"pouf/internal/qemu"
	"pouf/internal/report"
)

const maxClusterInstances = 64

// clusterSpec is the decoded SPEC.json of `pouf cluster`.
type clusterSpec struct {
	Overlay   string            `json:"overlay"`
	Provider  string            `json:"provider"`
	MTU       uint16            `json:"mtu"`
	ReportDir string            `json:"report_dir"`
	Instances []clusterInstance `json:"instances"`
}

type clusterInstance struct {
	Name string   `json:"name"`
	Args []string `json:"args"`
}

// parseClusterSpec decodes and validates a spec. It does not touch the
// filesystem except to check report_dir.
func parseClusterSpec(data []byte) (*clusterSpec, error) {
	var spec clusterSpec
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&spec); err != nil {
		return nil, fmt.Errorf("cluster spec: %w", err)
	}
	if dec.More() {
		return nil, errors.New("cluster spec: trailing data after the JSON object")
	}
	if spec.Overlay == "" {
		spec.Overlay = "cluster"
	}
	if !qemu.ValidOverlayName(spec.Overlay) {
		return nil, fmt.Errorf("cluster spec: overlay name %q must be a lowercase DNS label", spec.Overlay)
	}
	switch spec.Provider {
	case "ec2", "gce", "azure", "none":
	default:
		return nil, fmt.Errorf("cluster spec: provider %q must be ec2, gce, azure or none", spec.Provider)
	}
	if spec.MTU != 0 && (spec.MTU < 68 || spec.MTU > network.MaxMTU) {
		return nil, fmt.Errorf("cluster spec: mtu must be between 68 and %d", network.MaxMTU)
	}
	if n := len(spec.Instances); n < 1 || n > maxClusterInstances {
		return nil, fmt.Errorf("cluster spec: %d instances; need 1 to %d", n, maxClusterInstances)
	}
	seen := map[string]bool{}
	for _, in := range spec.Instances {
		switch {
		case !qemu.ValidOverlayName(in.Name):
			return nil, fmt.Errorf("cluster spec: instance name %q must be a lowercase DNS label", in.Name)
		case in.Name == "gateway" || in.Name == "guest" || in.Name == "metadata":
			return nil, fmt.Errorf("cluster spec: instance name %q is reserved", in.Name)
		case seen[in.Name]:
			return nil, fmt.Errorf("cluster spec: duplicate instance name %q", in.Name)
		}
		seen[in.Name] = true
	}
	if spec.ReportDir == "" {
		return nil, errors.New("cluster spec: report_dir is required")
	}
	if entries, err := os.ReadDir(spec.ReportDir); err == nil {
		if len(entries) > 0 {
			return nil, fmt.Errorf("cluster spec: report_dir %q is not empty", spec.ReportDir)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("cluster spec: report_dir: %w", err)
	}
	return &spec, nil
}

// prepareInstances parses every instance's arguments as `pouf check` and
// verifies that the user did not override what the cluster owns.
func prepareInstances(spec *clusterSpec, stderr io.Writer) ([]*vmInvocation, error) {
	invs := make([]*vmInvocation, len(spec.Instances))
	for i, in := range spec.Instances {
		output := filepath.Join(spec.ReportDir, in.Name)
		args := append([]string{"--network", "overlay:" + spec.Overlay, "--instance-name", in.Name, "--output", output}, in.Args...)
		inv, err := parseVMArgs("check", args, stderr)
		if err != nil {
			return nil, fmt.Errorf("instance %q: %w", in.Name, err)
		}
		if inv == nil {
			return nil, fmt.Errorf("instance %q: help is not available in a cluster spec", in.Name)
		}
		cfg := inv.opts.Config
		if cfg.Network != "overlay" || cfg.Overlay != spec.Overlay {
			return nil, fmt.Errorf("instance %q: --network is set by the cluster to overlay:%s and cannot be overridden", in.Name, spec.Overlay)
		}
		if cfg.InstanceName != in.Name {
			return nil, fmt.Errorf("instance %q: --instance-name is set by the cluster and cannot be overridden", in.Name)
		}
		if inv.opts.OutputRoot != output {
			return nil, fmt.Errorf("instance %q: --output is set by the cluster to %s and cannot be overridden", in.Name, output)
		}
		if cfg.Metadata != spec.Provider {
			return nil, fmt.Errorf("instance %q: metadata %q does not match cluster provider %q (pass --metadata %s)", in.Name, cfg.Metadata, spec.Provider, spec.Provider)
		}
		invs[i] = inv
	}
	return invs, nil
}

// instanceResult is what one instance's run produced.
type instanceResult struct {
	Name   string
	Report *report.Report
	Err    error
}

// overlayInstance is one row of overlay.json.
type overlayInstance struct {
	Name      string        `json:"name"`
	IP        string        `json:"ip,omitempty"`
	MAC       string        `json:"mac,omitempty"`
	Status    report.Status `json:"status"`
	Directory string        `json:"directory,omitempty"`
	Error     string        `json:"error,omitempty"`
}

// overlayReport is the content of overlay.json.
type overlayReport struct {
	Overlay   string                 `json:"overlay"`
	Provider  string                 `json:"provider"`
	Fabric    network.FabricSnapshot `json:"fabric"`
	Instances []overlayInstance      `json:"instances"`
}

// composeOverlayReport builds overlay.json and the cluster verdict. The error
// is nil only if every instance passed without error.
func composeOverlayReport(spec *clusterSpec, snap network.FabricSnapshot, results []instanceResult) (overlayReport, error) {
	rep := overlayReport{Overlay: spec.Overlay, Provider: spec.Provider, Fabric: snap, Instances: make([]overlayInstance, 0, len(results))}
	var bad []string
	for _, r := range results {
		row := overlayInstance{Name: r.Name, Status: report.Inconclusive}
		if r.Report != nil {
			row.Status = r.Report.Status
			row.IP, row.MAC = r.Report.Network.GuestIP, r.Report.Network.GuestMAC
			row.Directory = r.Report.Directory
		}
		if r.Err != nil {
			row.Error = r.Err.Error()
		}
		if r.Report == nil || row.Status != report.Passed || r.Err != nil {
			bad = append(bad, r.Name)
		}
		rep.Instances = append(rep.Instances, row)
	}
	if len(bad) > 0 {
		return rep, fmt.Errorf("%d of %d instances did not pass: %v", len(bad), len(results), bad)
	}
	return rep, nil
}

func printClusterSummary(out io.Writer, rep overlayReport) {
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "INSTANCE\tIP\tMAC\tSTATUS\tERROR")
	for _, in := range rep.Instances {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", in.Name, in.IP, in.MAC, in.Status, in.Error)
	}
	w.Flush()
}

// prefixWriter prefixes each complete line and serializes writes to dst.
type prefixWriter struct {
	mu     *sync.Mutex
	dst    io.Writer
	prefix string
	buf    []byte
}

func (p *prefixWriter) Write(b []byte) (int, error) {
	p.buf = append(p.buf, b...)
	for {
		i := bytes.IndexByte(p.buf, '\n')
		if i < 0 {
			break
		}
		p.emit(p.buf[:i+1])
		p.buf = p.buf[i+1:]
	}
	return len(b), nil
}

func (p *prefixWriter) emit(line []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	io.WriteString(p.dst, p.prefix)
	p.dst.Write(line)
}

// flush writes any trailing partial line.
func (p *prefixWriter) flush() {
	if len(p.buf) > 0 {
		p.emit(append(p.buf, '\n'))
		p.buf = nil
	}
}

// cluster runs every instance of a spec on one in-process overlay; see
// docs/OVERLAY.md "Multi-VM runs".
func cluster(ctx context.Context, args []string, out, stderr io.Writer) error {
	f := flags("cluster", stderr)
	timeout := f.Duration("timeout", 0, "deadline for the whole cluster (0 means none); each instance also has its own --timeout")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if f.NArg() != 1 {
		return errors.New("usage: pouf cluster [--timeout D] SPEC.json")
	}
	if *timeout < 0 {
		return errors.New("timeout must not be negative")
	}
	data, err := os.ReadFile(f.Arg(0))
	if err != nil {
		return err
	}
	spec, err := parseClusterSpec(data)
	if err != nil {
		return err
	}
	invs, err := prepareInstances(spec, stderr)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(spec.ReportDir, 0o755); err != nil {
		return err
	}
	if *timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *timeout)
		defer cancel()
	}
	provider := spec.Provider
	if provider == "none" {
		provider = ""
	}
	fabric, err := network.NewFabric(ctx, network.FabricConfig{
		Name: spec.Overlay, Provider: provider, MTU: spec.MTU,
		Metadata: spec.Provider != "none", WireServer: spec.Provider == "azure", HostPlugin: spec.Provider == "azure",
	})
	if err != nil {
		return err
	}
	closed := false
	defer func() {
		if !closed {
			fabric.Close()
		}
	}()
	attacher := qemu.FabricAttacher(fabric)

	var mu sync.Mutex
	results := make([]instanceResult, len(invs))
	var wg sync.WaitGroup
	for i, inv := range invs {
		name := spec.Instances[i].Name
		inv.opts.AttachNetwork = attacher
		wg.Add(1)
		go func() {
			defer wg.Done()
			var stdout bytes.Buffer
			errw := &prefixWriter{mu: &mu, dst: stderr, prefix: "[" + name + "] "}
			rep, runErr := inv.execute(ctx, &stdout, errw)
			errw.flush()
			if stdout.Len() > 0 {
				if werr := os.WriteFile(filepath.Join(spec.ReportDir, name+".json"), stdout.Bytes(), 0o644); werr != nil {
					runErr = errors.Join(runErr, werr)
				}
			}
			results[i] = instanceResult{Name: name, Report: rep, Err: runErr}
		}()
	}
	wg.Wait()

	snap := fabric.Snapshot()
	fabric.Close()
	closed = true
	rep, verdict := composeOverlayReport(spec, snap, results)
	var buf bytes.Buffer
	if err := printJSON(&buf, rep); err != nil {
		return errors.Join(verdict, err)
	}
	if err := os.WriteFile(filepath.Join(spec.ReportDir, "overlay.json"), buf.Bytes(), 0o644); err != nil {
		return errors.Join(verdict, err)
	}
	printClusterSummary(out, rep)
	return verdict
}
