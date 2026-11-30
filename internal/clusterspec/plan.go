// SPDX-License-Identifier: MIT OR Apache-2.0

package clusterspec

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"pouf/internal/cliconfig"
	"pouf/internal/network"
	"pouf/internal/provider/gce"
	"pouf/internal/qemu"
	"pouf/internal/vmcli"
)

// DefaultSubnet is the overlay subnet when the spec names none.
const DefaultSubnet = network.Subnet

// Options adjust Resolve.
type Options struct {
	// SpecPath is the spec file. Relative paths in the spec resolve against
	// its directory.
	SpecPath string
	// SpecData is the file's content, recorded by digest in the lockfile.
	SpecData []byte
	// ReportDir, if set, replaces the spec's report_dir. It is resolved
	// against the current directory, like any command-line path.
	ReportDir string
	// NewSeed draws a seed for a spec without one; nil means qemu.NewSeed.
	NewSeed func() (string, error)
}

// Plan is a resolved spec: every path absolute, every input checked, and the
// complete `pouf run`/`pouf check` arguments of each instance.
type Plan struct {
	// Spec is the spec as decoded.
	Spec       *Spec
	SpecPath   string
	SpecSHA256 string

	Overlay, Provider string
	MTU               uint16
	// Subnet is the zero prefix for the default 10.0.2.0/24 addressing.
	Subnet      netip.Prefix
	ReportDir   string
	Egress      string
	EgressAllow []string
	EgressDNS   []string
	// Seed is the spec's seed, or a generated one (SeedGenerated).
	Seed          string
	SeedGenerated bool
	// Clock is the normalized top-level clock.
	Clock string

	// DefaultArgs are defaults.args with paths resolved, and
	// DefaultArgDigests the digests of the files they name.
	DefaultArgs       []string
	DefaultArgDigests map[string]string
	Instances         []InstancePlan

	// defaultCommand is the last --qemu-binary of defaults.args when it is
	// a bare command name.
	defaultCommand string
	// sums caches the digests of the files args name, by path.
	sums map[string]string
}

// InstancePlan is one resolved instance.
type InstancePlan struct {
	Name    string
	Profile string
	// IP is the requested lease; the zero address takes the next free one.
	IP netip.Addr
	// Image is the absolute image path and ImageSHA256 its pinned digest
	// ("" if not pinned).
	Image       string
	ImageSHA256 string
	InstanceID  string
	// Clock is the instance's normalized effective clock ("" if none), and
	// OwnClock its own override.
	Clock, OwnClock string
	// Output is the instance's report directory, the run's --output.
	Output string
	// Args are the complete run/check arguments; the image comes last.
	Args []string
	// UserArgs are the instance's own args with paths resolved and the
	// image removed.
	UserArgs []string
	// Inputs are the inline inputs, written by WriteInputs before Args are
	// parsed.
	Inputs []InputFile
	// Files are the file inputs with their digests.
	Files []FileInput
	// ArgDigests are the digests of the files that path-valued options in
	// the instance's own args name, by option value (see
	// Instance.ArgDigests). A bare --qemu-binary command name has an entry
	// only when the spec pinned it.
	ArgDigests map[string]string

	// command is the --qemu-binary the instance runs with when it is a
	// bare command name, and ownCommand whether its own args set it.
	command    string
	ownCommand bool

	src Instance
}

// InputFile is an inline input materialized as a private file.
type InputFile struct {
	Path string
	Data []byte
}

// FileInput is a file-valued input with its SHA-256.
type FileInput struct {
	Key    string // spec key, for example user_data_file
	Path   string
	SHA256 string
}

// keyOwned lists the run options that a version 1 spec sets through its
// own keys; they are rejected inside args.
var keyOwned = map[string]string{
	"network":         "is set by the cluster",
	"instance-name":   "is set by the cluster",
	"output":          "is set by the cluster (report_dir/NAME)",
	"metadata":        "is set by the cluster from provider",
	"seed":            "is set by the spec's seed key",
	"instance-id":     "is set by identity.instance_id",
	"clock":           "is set by the clock key",
	"image-sha256":    "is set by the image_sha256 key",
	"user-data":       "is set by user_data or user_data_file",
	"ssh-key":         "is set by ssh_keys or ssh_key_file",
	"startup-script":  "is set by startup_script or startup_script_file",
	"azure-user-data": "is set by azure_user_data or azure_user_data_file",
	"gce-metadata":    "is set by metadata and project",
	"profile":         "is set by the profile key",
	"help":            "is not available in a cluster spec",
}

var reservedNames = map[string]bool{"gateway": true, "guest": true, "metadata": true}

// Resolve validates spec and resolves it into a Plan. It reads the file
// inputs to check and record their digests, and never writes.
func Resolve(spec *Spec, opts Options) (*Plan, error) {
	if spec.Version != Version {
		return nil, fmt.Errorf("cluster spec: version %d is not supported; this pouf reads version %d", spec.Version, Version)
	}
	specPath, err := filepath.Abs(opts.SpecPath)
	if err != nil {
		return nil, err
	}
	base := filepath.Dir(specPath)
	sum := sha256.Sum256(opts.SpecData)
	p := &Plan{Spec: spec, SpecPath: specPath, SpecSHA256: hex.EncodeToString(sum[:]),
		Overlay: spec.Overlay, Provider: spec.Provider, MTU: spec.MTU,
		Egress: spec.Egress, EgressAllow: spec.EgressAllow, EgressDNS: spec.EgressDNS}
	fail := func(format string, a ...any) error { return fmt.Errorf("cluster spec: "+format, a...) }

	if p.Overlay == "" {
		p.Overlay = "cluster"
	}
	if !qemu.ValidOverlayName(p.Overlay) {
		return nil, fail("overlay name %q must be a lowercase DNS label", p.Overlay)
	}
	switch p.Provider {
	case "ec2", "gce", "azure", "none":
	default:
		return nil, fail("provider %q must be ec2, gce, azure or none", p.Provider)
	}
	if p.MTU != 0 && (p.MTU < 68 || p.MTU > network.MaxMTU) {
		return nil, fail("mtu must be between 68 and %d", network.MaxMTU)
	}
	if _, err := vmcli.EgressOptions(p.Egress, p.EgressAllow, p.EgressDNS); err != nil {
		return nil, fail("%v", err)
	}
	if spec.Subnet != "" {
		pfx, err := netip.ParsePrefix(spec.Subnet)
		if err != nil || !pfx.Addr().Is4() {
			return nil, fail("subnet %q must be an IPv4 CIDR such as 172.31.16.0/20", spec.Subnet)
		}
		p.Subnet = pfx
	}
	switch {
	case opts.ReportDir != "":
		if p.ReportDir, err = filepath.Abs(opts.ReportDir); err != nil {
			return nil, err
		}
	case spec.ReportDir != "":
		p.ReportDir = vmcli.ResolvePath(cliconfig.PathAlways, spec.ReportDir, base)
	default:
		return nil, fail("report_dir is required")
	}
	if spec.Seed != "" {
		if err := qemu.ValidateSeed(spec.Seed); err != nil {
			return nil, fail("seed: %v", err)
		}
		p.Seed = spec.Seed
	} else {
		newSeed := opts.NewSeed
		if newSeed == nil {
			newSeed = qemu.NewSeed
		}
		if p.Seed, err = newSeed(); err != nil {
			return nil, fail("seed: %v", err)
		}
		p.SeedGenerated = true
	}
	if p.Clock, err = normClock("clock", spec.Clock); err != nil {
		return nil, err
	}
	if n := len(spec.Instances); n < 1 || n > MaxInstances {
		return nil, fail("%d instances; need 1 to %d", n, MaxInstances)
	}

	var defaults Defaults
	if spec.Defaults != nil {
		defaults = *spec.Defaults
	}
	defaultImage := ""
	if defaults.Image != "" {
		defaultImage = vmcli.ResolvePath(cliconfig.PathAlways, defaults.Image, base)
	}
	defaultSHA, err := normDigest("defaults.image_sha256", defaults.ImageSHA256)
	if err != nil {
		return nil, err
	}
	if defaultSHA != "" && defaultImage == "" {
		return nil, fail("defaults.image_sha256 requires defaults.image")
	}
	defaultArgs, positional, defaultPaths, err := userArgs("defaults.args", defaults.Args, base)
	if err != nil {
		return nil, err
	}
	if len(positional) > 0 {
		return nil, fail("defaults.args must not name an image (%q); use defaults.image", positional[0])
	}
	p.DefaultArgs = defaultArgs
	if p.DefaultArgDigests, err = p.argDigests(defaultPaths, defaults.ArgDigests, base); err != nil {
		return nil, fail("defaults.%v", err)
	}
	p.defaultCommand, _ = lastCommand(defaultPaths)

	projectAttrs, err := projectAttributes(spec.Project, p.Provider)
	if err != nil {
		return nil, err
	}

	seen := map[string]bool{}
	for i, in := range spec.Instances {
		at := fmt.Sprintf("instances[%d]", i)
		switch {
		case !qemu.ValidOverlayName(in.Name):
			return nil, fail("%s: instance name %q must be a lowercase DNS label", at, in.Name)
		case reservedNames[in.Name]:
			return nil, fail("%s: instance name %q is reserved", at, in.Name)
		case seen[in.Name]:
			return nil, fail("%s: duplicate instance name %q", at, in.Name)
		}
		seen[in.Name] = true
		ip, err := resolveInstance(p, in, at, base, defaults, defaultImage, defaultSHA, projectAttrs)
		if err != nil {
			return nil, err
		}
		p.Instances = append(p.Instances, *ip)
	}
	return p, nil
}

func resolveInstance(p *Plan, in Instance, at, base string, defaults Defaults, defaultImage, defaultSHA string, projectAttrs map[string]string) (*InstancePlan, error) {
	fail := func(format string, a ...any) error {
		return fmt.Errorf("cluster spec: %s (%s): "+format, append([]any{at, in.Name}, a...)...)
	}
	ip := &InstancePlan{Name: in.Name, Profile: in.Profile, Output: filepath.Join(p.ReportDir, in.Name), src: in}
	if ip.Profile == "" {
		ip.Profile = defaults.Profile
	}
	if in.IP != "" {
		addr, err := netip.ParseAddr(in.IP)
		if err != nil || !addr.Is4() {
			return nil, fail("ip %q must be an IPv4 address", in.IP)
		}
		ip.IP = addr
	}
	args, positional, paths, err := userArgs(at+".args", in.Args, base)
	if err != nil {
		return nil, err
	}
	ip.UserArgs = args
	if ip.ArgDigests, err = p.argDigests(paths, in.ArgDigests, base); err != nil {
		return nil, fail("%v", err)
	}
	if command, set := lastCommand(paths); set {
		ip.command, ip.ownCommand = command, command != ""
	} else {
		ip.command = p.defaultCommand
	}
	if len(positional) > 1 {
		return nil, fail("args name %d images; give one image", len(positional))
	}
	sha, err := normDigest(at+".image_sha256", in.ImageSHA256)
	if err != nil {
		return nil, err
	}
	switch {
	case in.Image != "" && len(positional) > 0:
		return nil, fail("image is set, so args must not name an image (%q)", positional[0])
	case in.Image != "":
		ip.Image = vmcli.ResolvePath(cliconfig.PathAlways, in.Image, base)
	case defaultImage != "" && len(positional) > 0:
		return nil, fail("defaults.image is set, so args must not name an image (%q); set image to override it", positional[0])
	case defaultImage != "":
		ip.Image = defaultImage
		if sha == "" {
			sha = defaultSHA
		}
	case len(positional) == 1:
		ip.Image = positional[0]
	default:
		return nil, fail("no image: set image or defaults.image")
	}
	ip.ImageSHA256 = sha
	if in.Identity != nil && in.Identity.InstanceID != "" {
		if err := qemu.ValidateInstanceID(p.Provider, in.Identity.InstanceID); err != nil {
			return nil, fail("identity.instance_id: %v", err)
		}
		ip.InstanceID = in.Identity.InstanceID
	}
	if ip.OwnClock, err = normClock(at+".clock", in.Clock); err != nil {
		return nil, err
	}
	ip.Clock = ip.OwnClock
	if ip.Clock == "" {
		ip.Clock = p.Clock
	}

	inputs := filepath.Join(ip.Output, "inputs")
	var flags []string
	addInline := func(flag, file string, data []byte) {
		path := filepath.Join(inputs, file)
		ip.Inputs = append(ip.Inputs, InputFile{Path: path, Data: data})
		flags = append(flags, "--"+flag, path)
	}
	type input struct {
		key, flag, file string
		inline          *string
		path, digest    string
		providers       []string
	}
	for _, x := range []input{
		{"user_data", "user-data", "user-data", in.UserData, in.UserDataFile, in.UserDataSHA256, []string{"ec2", "gce", "azure"}},
		{"startup_script", "startup-script", "startup-script", in.StartupScript, in.StartupScriptFile, in.StartupScriptSHA256, []string{"gce"}},
		{"azure_user_data", "azure-user-data", "azure-user-data", in.AzureUserData, in.AzureUserDataFile, in.AzureUserDataSHA256, []string{"azure"}},
	} {
		if x.inline == nil && x.path == "" {
			if x.digest != "" {
				return nil, fail("%s_sha256 requires %s_file", x.key, x.key)
			}
			continue
		}
		if !contains(x.providers, p.Provider) {
			return nil, fail("%s requires provider %s", x.key, strings.Join(x.providers, ", "))
		}
		switch {
		case x.inline != nil && x.path != "":
			return nil, fail("set %s or %s_file, not both", x.key, x.key)
		case x.inline != nil:
			if x.digest != "" {
				return nil, fail("%s_sha256 requires %s_file", x.key, x.key)
			}
			addInline(x.flag, x.file, []byte(*x.inline))
		default:
			fi, err := fileInput(x.key+"_file", x.path, x.digest, base)
			if err != nil {
				return nil, fail("%v", err)
			}
			ip.Files = append(ip.Files, fi)
			flags = append(flags, "--"+x.flag, fi.Path)
		}
	}
	switch {
	case in.SSHKeys == nil && in.SSHKeyFile == "":
		if in.SSHKeySHA256 != "" {
			return nil, fail("ssh_key_sha256 requires ssh_key_file")
		}
	case p.Provider == "none":
		return nil, fail("ssh_keys and ssh_key_file require provider ec2, gce or azure")
	case in.SSHKeys != nil && in.SSHKeyFile != "":
		return nil, fail("set ssh_keys or ssh_key_file, not both")
	case in.SSHKeys != nil:
		if in.SSHKeySHA256 != "" {
			return nil, fail("ssh_key_sha256 requires ssh_key_file")
		}
		if len(in.SSHKeys) != 1 {
			return nil, fail("ssh_keys holds %d keys; a run serves one instance key (--ssh-key)", len(in.SSHKeys))
		}
		key := strings.TrimSpace(in.SSHKeys[0])
		if err := checkPublicKey(key); err != nil {
			return nil, fail("ssh_keys[0]: %v", err)
		}
		addInline("ssh-key", "ssh-key.pub", []byte(key+"\n"))
	default:
		fi, err := fileInput("ssh_key_file", in.SSHKeyFile, in.SSHKeySHA256, base)
		if err != nil {
			return nil, fail("%v", err)
		}
		ip.Files = append(ip.Files, fi)
		flags = append(flags, "--ssh-key", fi.Path)
	}
	if in.Metadata != nil && p.Provider != "gce" {
		return nil, fail("metadata requires provider gce (pouf has no %s metadata input for attributes or tags)", p.Provider)
	}
	if in.Metadata != nil || projectAttrs != nil {
		var u gce.Update
		if in.Metadata != nil {
			if len(in.Metadata.Attributes) > 0 {
				u.InstanceAttributes = stringPtrs(in.Metadata.Attributes)
			}
			if in.Metadata.Tags != nil {
				tags := append([]string{}, in.Metadata.Tags...)
				u.Tags = &tags
			}
		}
		if len(projectAttrs) > 0 {
			u.ProjectAttributes = stringPtrs(projectAttrs)
		}
		data, err := json.MarshalIndent(u, "", "  ")
		if err != nil {
			return nil, fail("metadata: %v", err)
		}
		addInline("gce-metadata", "gce-metadata.json", append(data, '\n'))
	}

	head := []string{"--network", "overlay:" + p.Overlay, "--instance-name", in.Name, "--output", ip.Output, "--metadata", p.Provider, "--seed", p.Seed}
	if ip.InstanceID != "" {
		head = append(head, "--instance-id", ip.InstanceID)
	}
	if ip.Clock != "" {
		head = append(head, "--clock", ip.Clock)
	}
	if ip.ImageSHA256 != "" {
		head = append(head, "--image-sha256", ip.ImageSHA256)
	}
	all := append(append(append(head, flags...), p.DefaultArgs...), ip.UserArgs...)
	ip.Args = append(all, ip.Image)
	return ip, nil
}

// pathArg is a path-valued option of a spec's args.
type pathArg struct {
	flag string
	// value is the resolved path, or a bare command name.
	value string
	// command marks a bare command name, which the run looks up in PATH.
	command bool
}

// userArgs resolves the paths of a spec's args and splits off positional
// arguments (images) and the path-valued options. Options the spec owns are
// rejected.
func userArgs(at string, args []string, base string) (flags, positional []string, paths []pathArg, err error) {
	tokens, err := vmcli.ScanArgs(args)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("cluster spec: %s: %w", at, err)
	}
	var kept []vmcli.ArgToken
	for _, t := range tokens {
		if why, ok := keyOwned[t.Flag]; ok {
			return nil, nil, nil, fmt.Errorf("cluster spec: %s: --%s %s in a version %d spec", at, t.Flag, why, Version)
		}
		if t.HasValue {
			t.Value = vmcli.ResolvePath(t.Path, t.Value, base)
		}
		if t.Flag == "" {
			positional = append(positional, t.Value)
			continue
		}
		if t.Path != cliconfig.NotPath && t.HasValue {
			// An empty value unsets the option; it names no file, but a
			// later --qemu-binary= still replaces an earlier command.
			paths = append(paths, pathArg{flag: t.Flag, value: t.Value,
				command: t.Path == cliconfig.PathIfSlash && !strings.Contains(t.Value, "/")})
		}
		kept = append(kept, t)
	}
	return vmcli.FormatArgs(kept), positional, paths, nil
}

// commandFlag is the one path-valued option whose value may be a bare
// command name.
const commandFlag = "qemu-binary"

// lastCommand returns the --qemu-binary that paths finally set, if it is a
// bare command name, and whether paths set --qemu-binary at all.
func lastCommand(paths []pathArg) (command string, set bool) {
	for _, a := range paths {
		if a.flag == commandFlag {
			command, set = "", true
			if a.command {
				command = a.value
			}
		}
	}
	return command, set
}

// argDigests digests every file that a path-valued option of args names
// and checks the spec's pins (arg_digests) against them. A pin's key is an
// option's value, resolved like the option; a bare command name is looked
// up in PATH the way the runner looks up its QEMU binary, and is digested
// only when pinned. Errors are prefixed for the "args" or "arg_digests" key
// that they concern.
func (p *Plan) argDigests(paths []pathArg, pins map[string]string, base string) (map[string]string, error) {
	out := map[string]string{}
	named := map[string]pathArg{}
	for _, a := range paths {
		if a.value == "" {
			continue
		}
		if _, ok := named[a.value]; !ok {
			named[a.value] = a
		}
		if a.command {
			continue
		}
		sum, err := p.fileSHA256(a.value)
		if err != nil {
			return nil, fmt.Errorf("args: --%s: %w", a.flag, err)
		}
		out[a.value] = sum
	}
	keys := make([]string, 0, len(pins))
	for k := range pins {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	byTarget := map[string]string{}
	for _, k := range keys {
		a, ok := named[k]
		if !ok && k != "" {
			a, ok = named[vmcli.ResolvePath(cliconfig.PathAlways, k, base)]
			ok = ok && !a.command
		}
		if !ok {
			return nil, fmt.Errorf("arg_digests: %q is not the value of a path-valued option in args (images are pinned by image_sha256)", k)
		}
		if prev, dup := byTarget[a.value]; dup {
			return nil, fmt.Errorf("arg_digests: %q and %q both pin %s", prev, k, a.value)
		}
		byTarget[a.value] = k
		want := strings.ToLower(pins[k])
		if b, err := hex.DecodeString(want); err != nil || len(b) != sha256.Size {
			return nil, fmt.Errorf("arg_digests: %q must be 64 hexadecimal digits", k)
		}
		shown, got := a.value, out[a.value]
		if a.command {
			bin, err := lookCommand(a.value)
			if err != nil {
				return nil, fmt.Errorf("args: --%s %s: %w", a.flag, a.value, err)
			}
			if got, err = p.fileSHA256(bin); err != nil {
				return nil, fmt.Errorf("args: --%s %s: %w", a.flag, a.value, err)
			}
			shown = fmt.Sprintf("%s (%s)", a.value, bin)
			out[a.value] = got
		}
		if got != want {
			return nil, fmt.Errorf("args: --%s %s has SHA-256 %s, but arg_digests pins %s; the input changed", a.flag, shown, got, want)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// fileSHA256 is FileSHA256, reading each file once per plan.
func (p *Plan) fileSHA256(path string) (string, error) {
	if sum, ok := p.sums[path]; ok {
		return sum, nil
	}
	sum, err := FileSHA256(path)
	if err != nil {
		return "", err
	}
	if p.sums == nil {
		p.sums = map[string]string{}
	}
	p.sums[path] = sum
	return sum, nil
}

// lookCommand finds a bare command name the way the runner finds its QEMU
// binary: in PATH, made absolute, with symbolic links resolved.
func lookCommand(name string) (string, error) {
	path, err := exec.LookPath(name)
	if err != nil {
		return "", err
	}
	if path, err = filepath.Abs(path); err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(path)
}

func projectAttributes(pr *Project, provider string) (map[string]string, error) {
	if pr == nil {
		return nil, nil
	}
	if provider != "gce" {
		return nil, fmt.Errorf("cluster spec: project requires provider gce")
	}
	attrs := map[string]string{}
	for k, v := range pr.Attributes {
		attrs[k] = v
	}
	if pr.SSHKeys != nil {
		if _, ok := attrs["ssh-keys"]; ok {
			return nil, errors.New("cluster spec: set project.ssh_keys or project.attributes.ssh-keys, not both")
		}
		for i, entry := range pr.SSHKeys {
			user, key, ok := strings.Cut(strings.TrimSpace(entry), ":")
			if !ok || !gce.ValidSSHUser(user) {
				return nil, fmt.Errorf("cluster spec: project.ssh_keys[%d] must be USER:KEY with a valid GCE user name", i)
			}
			if err := checkPublicKey(key); err != nil {
				return nil, fmt.Errorf("cluster spec: project.ssh_keys[%d]: %v", i, err)
			}
		}
		lines := make([]string, len(pr.SSHKeys))
		for i, e := range pr.SSHKeys {
			lines[i] = strings.TrimSpace(e)
		}
		attrs["ssh-keys"] = strings.Join(lines, "\n")
	}
	return attrs, nil
}

func checkPublicKey(key string) error {
	if key == "" || strings.ContainsAny(key, "\r\n") {
		return errors.New("an SSH public key must be one nonempty line")
	}
	if _, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(key)); err != nil || len(rest) > 0 {
		return errors.New("not an SSH public key")
	}
	return nil
}

// fileInput resolves a file input, digests it and checks a pinned digest.
func fileInput(key, path, pinned, base string) (FileInput, error) {
	want, err := normDigest(strings.TrimSuffix(key, "_file")+"_sha256", pinned)
	if err != nil {
		return FileInput{}, err
	}
	abs := vmcli.ResolvePath(cliconfig.PathAlways, path, base)
	got, err := FileSHA256(abs)
	if err != nil {
		return FileInput{}, fmt.Errorf("%s: %w", key, err)
	}
	if want != "" && got != want {
		return FileInput{}, fmt.Errorf("%s %s has SHA-256 %s, but the spec pins %s; the input changed", key, abs, got, want)
	}
	return FileInput{Key: key, Path: abs, SHA256: got}, nil
}

// FileSHA256 is the lowercase hexadecimal SHA-256 of a regular file.
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil {
		return "", err
	} else if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func normDigest(key, v string) (string, error) {
	if v == "" {
		return "", nil
	}
	v = strings.ToLower(v)
	if b, err := hex.DecodeString(v); err != nil || len(b) != sha256.Size {
		return "", fmt.Errorf("cluster spec: %s must be 64 hexadecimal digits", key)
	}
	return v, nil
}

func normClock(key, v string) (string, error) {
	if v == "" {
		return "", nil
	}
	t, err := qemu.ParseClock(v)
	if err != nil {
		return "", fmt.Errorf("cluster spec: %s: %v", key, err)
	}
	return t.Format(time.RFC3339), nil
}

func stringPtrs(m map[string]string) map[string]*string {
	out := make(map[string]*string, len(m))
	for k, v := range m {
		out[k] = &v
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// WriteInputs writes every instance's inline inputs as private files: each
// inputs directory with mode 0700 and each file with mode 0600, refusing to
// replace an existing file. It returns the paths it created, parents
// first, so that a failed start can remove them again.
func (p *Plan) WriteInputs() (created []string, err error) {
	mkdir := func(dir string, mode os.FileMode) error {
		if _, err := os.Lstat(dir); err == nil {
			return nil
		}
		if err := os.Mkdir(dir, mode); err != nil {
			return err
		}
		created = append(created, dir)
		return os.Chmod(dir, mode)
	}
	for _, in := range p.Instances {
		if len(in.Inputs) == 0 {
			continue
		}
		if err := mkdir(in.Output, 0o755); err != nil {
			return created, err
		}
		dir := filepath.Join(in.Output, "inputs")
		if err := mkdir(dir, 0o700); err != nil {
			return created, err
		}
		for _, f := range in.Inputs {
			fh, err := os.OpenFile(f.Path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err != nil {
				return created, err
			}
			created = append(created, f.Path)
			_, werr := fh.Write(f.Data)
			if cerr := fh.Close(); werr == nil {
				werr = cerr
			}
			if werr != nil {
				return created, werr
			}
		}
	}
	return created, nil
}
