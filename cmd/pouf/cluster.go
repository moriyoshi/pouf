// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/BurntSushi/toml"
	"go.yaml.in/yaml/v3"

	"pouf/internal/cliconfig"
	"pouf/internal/clusterspec"
	"pouf/internal/image"
	"pouf/internal/network"
	"pouf/internal/qemu"
	"pouf/internal/report"
	"pouf/internal/vmcli"
)

const maxClusterInstances = 64

// clusterSpec is the decoded SPEC of `pouf cluster`.
type clusterSpec struct {
	Overlay   string `json:"overlay"`
	Provider  string `json:"provider"`
	MTU       uint16 `json:"mtu"`
	ReportDir string `json:"report_dir"`
	// Egress is "denied" (default) or "public"; EgressAllow and EgressDNS
	// refine "public". Egress belongs to the overlay, not to an instance.
	Egress      string            `json:"egress"`
	EgressAllow []string          `json:"egress_allow"`
	EgressDNS   []string          `json:"egress_dns"`
	Instances   []clusterInstance `json:"instances"`
}

type clusterInstance struct {
	Name string `json:"name"`
	// Profile is a preset or user profile; Args apply on top of it.
	Profile string   `json:"profile"`
	Args    []string `json:"args"`
}

// parseClusterSpecFile decodes a spec in the format chosen by the extension
// of path: .json, .toml, .yaml or .yml. All three get the strictness of
// parseClusterSpec.
func parseClusterSpecFile(path string, data []byte) (*clusterSpec, error) {
	return parseClusterSpecFileDir(path, data, "")
}

// parseClusterSpecFileDir is parseClusterSpecFile with an optional report
// directory that replaces the spec's.
func parseClusterSpecFileDir(path string, data []byte, reportDir string) (*clusterSpec, error) {
	var generic any
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json":
		return parseClusterSpecDir(data, reportDir)
	case ".toml":
		if _, err := toml.NewDecoder(bytes.NewReader(data)).Decode(&generic); err != nil {
			return nil, fmt.Errorf("cluster spec: %w", err)
		}
	case ".yaml", ".yml":
		if err := yaml.Unmarshal(data, &generic); err != nil {
			return nil, fmt.Errorf("cluster spec: %w", err)
		}
	default:
		return nil, fmt.Errorf("cluster spec: unsupported extension %q; use .json, .toml, .yaml or .yml", filepath.Ext(path))
	}
	if generic == nil {
		generic = map[string]any{}
	}
	data, err := json.Marshal(generic)
	if err != nil {
		return nil, fmt.Errorf("cluster spec: %w", err)
	}
	return parseClusterSpecDir(data, reportDir)
}

// parseClusterSpec decodes and validates a spec. It does not touch the
// filesystem except to check report_dir.
func parseClusterSpec(data []byte) (*clusterSpec, error) { return parseClusterSpecDir(data, "") }

func parseClusterSpecDir(data []byte, reportDir string) (*clusterSpec, error) {
	var spec clusterSpec
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&spec); err != nil {
		return nil, fmt.Errorf("cluster spec: %w", err)
	}
	if dec.More() {
		return nil, errors.New("cluster spec: trailing data after the JSON object")
	}
	if reportDir != "" {
		spec.ReportDir = reportDir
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
	if _, err := egressOptions(spec.Egress, spec.EgressAllow, spec.EgressDNS); err != nil {
		return nil, fmt.Errorf("cluster spec: %w", err)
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
	if err := checkReportDir(spec.ReportDir); err != nil {
		return nil, err
	}
	return &spec, nil
}

// checkReportDir accepts a missing or empty directory.
func checkReportDir(dir string) error {
	if entries, err := os.ReadDir(dir); err == nil {
		if len(entries) > 0 {
			return fmt.Errorf("cluster spec: report_dir %q is not empty (pass --report-dir NEW_DIR to run the spec again)", dir)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cluster spec: report_dir: %w", err)
	}
	return nil
}

// clusterMember is one instance's arguments, ready for parsing.
type clusterMember struct {
	Name, Profile string
	Output        string
	Args          []string
}

// legacyMembers are the arguments of a spec without a version: the
// cluster's own options, then the instance's args verbatim (paths relative
// to the current directory).
func legacyMembers(spec *clusterSpec) []clusterMember {
	out := make([]clusterMember, len(spec.Instances))
	for i, in := range spec.Instances {
		output := filepath.Join(spec.ReportDir, in.Name)
		args := append([]string{"--network", "overlay:" + spec.Overlay, "--instance-name", in.Name, "--output", output}, in.Args...)
		out[i] = clusterMember{Name: in.Name, Profile: in.Profile, Output: output, Args: args}
	}
	return out
}

// prepareInstances parses every instance's arguments as `pouf check` and
// verifies that the user did not override what the cluster owns.
func prepareInstances(spec *clusterSpec, stderr io.Writer) ([]*vmInvocation, error) {
	return prepareInstancesConfig(spec, stderr, cliconfig.Inputs{})
}

// prepareInstancesConfig is prepareInstances with the cluster's own
// configuration files, which apply to every instance. An instance's profile
// applies below its args.
func prepareInstancesConfig(spec *clusterSpec, stderr io.Writer, base cliconfig.Inputs) ([]*vmInvocation, error) {
	return prepareMembers("check", spec.Overlay, spec.Provider, legacyMembers(spec), stderr, base)
}

// prepareMembers parses each member as `pouf COMMAND` and checks the options
// the cluster owns.
func prepareMembers(command, overlayName, provider string, members []clusterMember, stderr io.Writer, base cliconfig.Inputs) ([]*vmInvocation, error) {
	invs := make([]*vmInvocation, len(members))
	for i, m := range members {
		inputs := base
		inputs.Profile = m.Profile
		inv, err := parseVMArgsConfig(command, m.Args, stderr, inputs)
		if err != nil {
			return nil, fmt.Errorf("instance %q: %w", m.Name, err)
		}
		if inv == nil {
			return nil, fmt.Errorf("instance %q: help is not available in a cluster spec", m.Name)
		}
		cfg := inv.Opts.Config
		if cfg.Network != "overlay" || cfg.Overlay != overlayName {
			return nil, fmt.Errorf("instance %q: --network is set by the cluster to overlay:%s and cannot be overridden", m.Name, overlayName)
		}
		if cfg.InstanceName != m.Name {
			return nil, fmt.Errorf("instance %q: --instance-name is set by the cluster and cannot be overridden", m.Name)
		}
		if inv.Opts.OutputRoot != m.Output {
			return nil, fmt.Errorf("instance %q: --output is set by the cluster to %s and cannot be overridden", m.Name, m.Output)
		}
		if cfg.Metadata != provider {
			return nil, fmt.Errorf("instance %q: metadata %q does not match cluster provider %q (pass --metadata %s)", m.Name, cfg.Metadata, provider, provider)
		}
		invs[i] = inv
	}
	return invs, nil
}

// clusterFabricConfig builds the fabric configuration of a spec. With egress
// public it creates <report_dir>/egress.jsonl, shared by all instances; the
// caller closes the returned file once the fabric is closed.
func clusterFabricConfig(spec *clusterSpec, provider string) (network.FabricConfig, *os.File, error) {
	cfg := vmcli.OverlayFabricConfig(spec.Overlay, spec.Provider, spec.MTU, nil)
	cfg.Provider = provider
	egress, err := egressOptions(spec.Egress, spec.EgressAllow, spec.EgressDNS)
	if err != nil || egress == nil {
		return cfg, nil, err
	}
	f, err := os.OpenFile(filepath.Join(spec.ReportDir, "egress.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return cfg, nil, fmt.Errorf("create egress trace: %w", err)
	}
	egress.Trace = f
	cfg.Egress = egress
	return cfg, f, nil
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

// clusterRunner is the seam between the cluster and the VM runner; tests
// replace it with fakes.
var clusterRunner = struct {
	inspect func(context.Context, string) (image.Info, error)
	run     func(context.Context, qemu.RunOptions) (*report.Report, error)
}{inspect: image.Inspect, run: qemu.Run}

// clusterSubcommands are the words after `pouf cluster` that select a
// subcommand instead of naming a spec file.
var clusterSubcommands = map[string]bool{"check": true, "up": true, "down": true, "ls": true}

// cluster runs every instance of a spec on one in-process overlay; see
// docs/networking/overlay-design.md "Multi-VM runs". `pouf cluster SPEC` and
// `pouf cluster check SPEC` are the same command.
type clusterCmd struct {
	cliconfig.Flags

	Timeout   time.Duration `name:"timeout" help:"deadline for the whole cluster (0 means none); each instance also has its own --timeout"`
	ReportDir string        `name:"report-dir" placeholder:"DIR" help:"report directory replacing the spec's report_dir (relative to the current directory); required to rerun a lockfile"`
	Args      []string      `arg:"" optional:"" name:"spec" sep:"none" help:"cluster spec file (.toml, .yaml, .yml or .json); subcommands: check SPEC, up SPEC, ls, down NAME"`
}

func (c *clusterCmd) Run(e *env) error {
	if len(c.Args) > 0 && clusterSubcommands[c.Args[0]] {
		return fmt.Errorf("put options after the subcommand: pouf cluster %s [options] ...", c.Args[0])
	}
	return cluster(e.ctx, c, e.out, e.stderr)
}

// clusterSetup is a loaded and prepared spec, before any VM boots.
type clusterSetup struct {
	spec    *clusterSpec      // the shared fields; the whole spec when legacy
	plan    *clusterspec.Plan // nil for a legacy spec
	members []clusterMember
	invs    []*vmInvocation
	// created lists what loading created in the report directory, parents
	// first, so that a failed start can remove exactly that.
	created []string
}

// cleanup removes what loading created, children first. Only paths this
// process created in a report directory that was empty are removed.
func (s *clusterSetup) cleanup() {
	for i := len(s.created) - 1; i >= 0; i-- {
		_ = os.Remove(s.created[i])
	}
	s.created = nil
}

// loadCluster reads, resolves and parses a spec. A version 1 spec's inline
// inputs are written to the report directory, which is removed again if
// loading fails.
func loadCluster(path, reportDir, command string, stderr io.Writer, base cliconfig.Inputs) (*clusterSetup, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	generic, gerr := clusterspec.DecodeGeneric(path, data)
	if gerr != nil || !clusterspec.Versioned(generic) {
		spec, err := parseClusterSpecFileDir(path, data, reportDir)
		if err != nil {
			return nil, legacyHint(err, generic)
		}
		s := &clusterSetup{spec: spec, members: legacyMembers(spec)}
		s.invs, err = prepareMembers(command, spec.Overlay, spec.Provider, s.members, stderr, base)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(spec.ReportDir, 0o755); err != nil {
			return nil, err
		}
		return s, nil
	}
	v1, err := clusterspec.Decode(generic)
	if err != nil {
		return nil, err
	}
	plan, err := clusterspec.Resolve(v1, clusterspec.Options{SpecPath: path, SpecData: data, ReportDir: reportDir})
	if err != nil {
		return nil, err
	}
	if err := checkReportDir(plan.ReportDir); err != nil {
		return nil, err
	}
	s := &clusterSetup{plan: plan, spec: &clusterSpec{
		Overlay: plan.Overlay, Provider: plan.Provider, MTU: plan.MTU, ReportDir: plan.ReportDir,
		Egress: plan.Egress, EgressAllow: plan.EgressAllow, EgressDNS: plan.EgressDNS,
	}}
	for _, in := range plan.Instances {
		s.members = append(s.members, clusterMember{Name: in.Name, Profile: in.Profile, Output: in.Output, Args: in.Args})
	}
	if err := s.mkdirReport(); err != nil {
		return nil, err
	}
	created, err := plan.WriteInputs()
	s.created = append(s.created, created...)
	if err != nil {
		s.cleanup()
		return nil, err
	}
	s.invs, err = prepareMembers(command, plan.Overlay, plan.Provider, s.members, stderr, base)
	if err == nil {
		err = clusterspec.CheckConfigFiles(v1, s.configFiles())
	}
	if err != nil {
		s.cleanup()
		return nil, err
	}
	return s, nil
}

// configFiles are the configuration files the instances read, each once,
// in the order first read.
func (s *clusterSetup) configFiles() []clusterspec.ConfigFile {
	var out []clusterspec.ConfigFile
	seen := map[string]bool{}
	for _, inv := range s.invs {
		if inv.Opts.Invocation == nil {
			continue
		}
		for _, f := range inv.Opts.Invocation.ConfigFiles {
			if !seen[f.Path] {
				seen[f.Path] = true
				out = append(out, clusterspec.ConfigFile{Path: f.Path, SHA256: f.SHA256})
			}
		}
	}
	return out
}

// mkdirReport creates the report directory and its missing parents,
// recording each one created.
func (s *clusterSetup) mkdirReport() error {
	var missing []string
	for d := s.spec.ReportDir; ; d = filepath.Dir(d) {
		if _, err := os.Lstat(d); err == nil || filepath.Dir(d) == d {
			break
		}
		missing = append([]string{d}, missing...)
	}
	for _, d := range missing {
		if err := os.Mkdir(d, 0o755); err != nil && !os.IsExist(err) {
			s.cleanup()
			return err
		}
		s.created = append(s.created, d)
	}
	return nil
}

// legacyHint adds a pointer to version 1 when a legacy spec uses its keys.
func legacyHint(err error, generic any) error {
	m, ok := generic.(map[string]any)
	if !ok || !strings.Contains(err.Error(), "unknown field") {
		return err
	}
	for _, k := range clusterspec.V1Keys {
		if _, ok := m[k]; ok {
			return fmt.Errorf("%w (the %s key needs version: %d)", err, k, clusterspec.Version)
		}
	}
	return err
}

// clusterFabric is a started fabric with its leases reserved.
type clusterFabric struct {
	fabric *network.Fabric
	trace  *os.File
	// reserved holds the version 1 leases, in spec order.
	reserved []netip.Addr
	// infos holds the version 1 images, inspected before any VM boots.
	infos []*image.Info
}

func (f *clusterFabric) close() {
	if f.fabric != nil {
		f.fabric.Close()
		f.fabric = nil
	}
	if f.trace != nil {
		f.trace.Close()
		f.trace = nil
	}
}

// startFabric creates the fabric. For a version 1 spec it then reserves
// every lease in spec order and inspects every image, checking pinned
// digests, so that nothing boots unless everything is valid.
func (s *clusterSetup) startFabric(ctx context.Context) (*clusterFabric, error) {
	return s.startFabricInspect(ctx, ctx)
}

// startFabricInspect is startFabric with a separate context for image
// inspection, which `cluster up` cancels on Ctrl-C while its fabric lives on.
func (s *clusterSetup) startFabricInspect(ctx, inspectCtx context.Context) (*clusterFabric, error) {
	provider := s.spec.Provider
	if provider == "none" {
		provider = ""
	}
	cfg, trace, err := clusterFabricConfig(s.spec, provider)
	if err != nil {
		return nil, err
	}
	cf := &clusterFabric{trace: trace}
	if s.plan == nil {
		// A legacy spec keeps its earlier behavior: no reservations, no
		// cleanup, images inspected by each run.
		if cf.fabric, err = network.NewFabric(ctx, cfg); err != nil {
			cf.close()
			return nil, err
		}
		return cf, nil
	}
	if trace != nil {
		s.created = append(s.created, trace.Name())
	}
	cfg.Subnet = s.plan.Subnet
	if cf.fabric, err = network.NewFabric(ctx, cfg); err != nil {
		cf.close()
		return nil, fmt.Errorf("cluster spec: %w", err)
	}
	for _, in := range s.plan.Instances {
		ip, err := cf.fabric.Reserve(in.Name, in.IP)
		if err != nil {
			cf.close()
			return nil, fmt.Errorf("cluster spec: instance %q: ip: %w", in.Name, err)
		}
		cf.reserved = append(cf.reserved, ip)
	}
	if err := s.inspectImages(inspectCtx, cf); err != nil {
		cf.close()
		return nil, err
	}
	return cf, nil
}

// inspectImages inspects each distinct image once and checks pinned digests.
func (s *clusterSetup) inspectImages(ctx context.Context, cf *clusterFabric) error {
	type result struct {
		info image.Info
		err  error
	}
	seen := map[string]*result{}
	var wg sync.WaitGroup
	for _, in := range s.plan.Instances {
		if seen[in.Image] != nil {
			continue
		}
		r := &result{}
		seen[in.Image] = r
		wg.Add(1)
		go func(path string) {
			defer wg.Done()
			r.info, r.err = clusterRunner.inspect(ctx, path)
		}(in.Image)
	}
	wg.Wait()
	cf.infos = make([]*image.Info, len(s.plan.Instances))
	for i, in := range s.plan.Instances {
		r := seen[in.Image]
		if r.err != nil {
			return fmt.Errorf("instance %q: image %s: %w", in.Name, in.Image, r.err)
		}
		if in.ImageSHA256 != "" && r.info.SHA256 != in.ImageSHA256 {
			return fmt.Errorf("instance %q: image %s has SHA-256 %s, but the spec pins %s; no VM was started", in.Name, in.Image, r.info.SHA256, in.ImageSHA256)
		}
		info := r.info
		cf.infos[i] = &info
	}
	return nil
}

// instanceHooks adjust one instance's run.
type instanceHooks struct {
	onNetwork func(network.Snapshot)
	hold      func(context.Context, qemu.HeldGuest) error
}

// executeInstance is vmcli.Invocation.Execute through clusterRunner: it
// inspects the image unless info is given, runs the VM and prints its
// report to out. The caller bounds ctx.
func executeInstance(ctx context.Context, inv *vmInvocation, info *image.Info, out, stderr io.Writer, hooks instanceHooks) (*report.Report, error) {
	if info == nil {
		i, err := clusterRunner.inspect(ctx, inv.Image)
		if err != nil {
			return nil, err
		}
		info = &i
	}
	opts := inv.Opts
	opts.Image = *info
	opts.OnMetadataReady = func(path string) { fmt.Fprintln(stderr, "Metadata control:", path) }
	opts.OnNetworkReady = func(snap network.Snapshot) {
		if snap.SSHAddress != "" {
			fmt.Fprintln(stderr, "SSH forward:", snap.SSHAddress, "->", snap.GuestIP+":22")
		}
		if hooks.onNetwork != nil {
			hooks.onNetwork(snap)
		}
	}
	opts.Hold = hooks.hold
	result, runErr := clusterRunner.run(ctx, opts)
	if result != nil {
		if err := vmcli.PrintJSON(out, result); err != nil {
			return result, errors.Join(runErr, err)
		}
		fmt.Fprintln(stderr, "Artifacts:", result.Directory)
	}
	return result, runErr
}

// saveInstanceReport writes an instance's printed report next to its
// directory, as report_dir/NAME.json.
func saveInstanceReport(reportDir, name string, stdout []byte, runErr error) error {
	if len(stdout) == 0 {
		return runErr
	}
	if werr := os.WriteFile(filepath.Join(reportDir, name+".json"), stdout, 0o644); werr != nil {
		return errors.Join(runErr, werr)
	}
	return runErr
}

func cluster(ctx context.Context, f *clusterCmd, out, stderr io.Writer) error {
	timeout := &f.Timeout
	if len(f.Args) != 1 {
		return errors.New("usage: pouf cluster [check] [--timeout D] [--report-dir DIR] SPEC")
	}
	if *timeout < 0 {
		return errors.New("timeout must not be negative")
	}
	s, err := loadCluster(f.Args[0], f.ReportDir, "check", stderr, cliconfig.Inputs{Files: f.Config, NoUserConfig: f.NoUserConfig})
	if err != nil {
		return err
	}
	if *timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *timeout)
		defer cancel()
	}
	cf, err := s.startFabric(ctx)
	if err != nil {
		s.cleanup()
		return err
	}
	defer cf.close()
	attacher := qemu.FabricAttacher(cf.fabric)

	var mu sync.Mutex
	results := make([]instanceResult, len(s.invs))
	var wg sync.WaitGroup
	for i, inv := range s.invs {
		name := s.members[i].Name
		var info *image.Info
		if cf.infos != nil {
			info = cf.infos[i]
		}
		inv.Opts.AttachNetwork = attacher
		wg.Add(1)
		go func() {
			defer wg.Done()
			var stdout bytes.Buffer
			errw := &prefixWriter{mu: &mu, dst: stderr, prefix: "[" + name + "] "}
			ictx, cancel := context.WithTimeout(ctx, inv.Timeout)
			rep, runErr := executeInstance(ictx, inv, info, &stdout, errw, instanceHooks{})
			cancel()
			errw.flush()
			runErr = saveInstanceReport(s.spec.ReportDir, name, stdout.Bytes(), runErr)
			results[i] = instanceResult{Name: name, Report: rep, Err: runErr}
		}()
	}
	wg.Wait()
	rep, verdict := composeOverlayReport(s.spec, cf.fabric.Snapshot(), results)
	return s.finish(cf, rep, results, verdict, out)
}

// finish closes the fabric, writes overlay.json and, for a version 1 spec,
// the lockfile, and prints the summary.
func (s *clusterSetup) finish(cf *clusterFabric, rep overlayReport, results []instanceResult, verdict error, out io.Writer) error {
	cf.close()
	var buf bytes.Buffer
	if err := printJSON(&buf, rep); err != nil {
		return errors.Join(verdict, err)
	}
	if err := os.WriteFile(filepath.Join(s.spec.ReportDir, "overlay.json"), buf.Bytes(), 0o644); err != nil {
		return errors.Join(verdict, err)
	}
	printClusterSummary(out, rep)
	if s.plan != nil {
		path, err := clusterspec.WriteLock(s.spec.ReportDir, s.lock(cf, rep, results, verdict))
		if err != nil {
			return errors.Join(verdict, fmt.Errorf("write lockfile: %w", err))
		}
		fmt.Fprintln(out, "Lockfile:", path)
	}
	return verdict
}

// lock builds the lockfile from the plan and what each instance reported.
func (s *clusterSetup) lock(cf *clusterFabric, rep overlayReport, results []instanceResult, verdict error) *clusterspec.Spec {
	macs := map[string]string{}
	for _, a := range rep.Fabric.Attachments {
		macs[a.Name] = a.GuestMAC
	}
	outcomes := make([]clusterspec.Outcome, len(s.plan.Instances))
	for i, in := range s.plan.Instances {
		o := clusterspec.Outcome{Name: in.Name, InstanceID: in.InstanceID, MAC: macs[in.Name], Status: string(report.Inconclusive)}
		if i < len(cf.reserved) {
			o.IP = cf.reserved[i].String()
		}
		if i < len(cf.infos) && cf.infos[i] != nil {
			o.ImageSHA256 = cf.infos[i].SHA256
		}
		if o.InstanceID == "" && s.plan.Provider != "none" {
			// What the run derives from the seed; replaced by the report's.
			o.InstanceID, _ = qemu.DeriveInstanceID(s.plan.Seed, s.plan.Provider, qemu.KindInstanceID, in.Name)
		}
		if i < len(results) {
			r := results[i]
			if r.Err != nil {
				o.Error = r.Err.Error()
			}
			if r.Report != nil {
				o.Status = string(r.Report.Status)
				o.Report = filepath.Join(r.Report.Directory, "report.json")
				o.QEMUBinary, o.QEMUVersion = r.Report.QEMUBinaryPath, r.Report.QEMUVersion
				if ip := r.Report.Network.GuestIP; ip != "" {
					o.IP = ip
				}
				if mac := r.Report.Network.GuestMAC; mac != "" {
					o.MAC = mac
				}
				if id := r.Report.InstanceID; id != "" {
					o.InstanceID = id
				}
				if d := r.Report.Image.SHA256; d != "" {
					o.ImageSHA256 = d
				}
			}
		}
		outcomes[i] = o
	}
	v := "passed"
	if verdict != nil {
		v = verdict.Error()
	}
	return s.plan.Lock(outcomes, clusterspec.LockInfo{
		PoufVersion: poufVersion(), Subnet: rep.Fabric.Subnet, Gateway: rep.Fabric.Gateway,
		Egress: rep.Fabric.Egress, Verdict: v, ConfigFiles: s.configFiles(),
	})
}

// poufVersion is the version string, with the VCS revision when the binary
// was built from a checkout.
func poufVersion() string {
	v := "pouf dev"
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && s.Value != "" {
				v += " (" + s.Value + ")"
			}
		}
	}
	return v
}
