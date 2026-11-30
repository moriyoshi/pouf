// SPDX-License-Identifier: MIT OR Apache-2.0

package clusterspec

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"

	"go.yaml.in/yaml/v3"
)

// LockfileName is the lockfile a run writes in its report directory.
const LockfileName = "resolved.yaml"

// Outcome is what one instance's run settled. Empty fields fall back to
// the plan's own values.
type Outcome struct {
	Name string
	// IP is the instance's lease and InstanceID its provider ID.
	IP, InstanceID string
	// ImageSHA256 is the source image's digest.
	ImageSHA256 string
	MAC         string
	Status      string
	Report      string
	// QEMUBinary is the executable the run reported using. When the
	// instance's --qemu-binary is a bare command name, the lockfile pins
	// this file's digest under that name.
	QEMUBinary  string
	QEMUVersion string
	Error       string
}

// LockInfo is the cluster-wide part of the Resolved block.
type LockInfo struct {
	PoufVersion string
	// Subnet and Gateway are the fabric's actual addressing.
	Subnet, Gateway string
	// Egress is "denied" or the egress label.
	Egress  string
	Verdict string
	// ConfigFiles are the configuration files the instances read.
	ConfigFiles []ConfigFile
}

// Lock builds the lockfile of a run: a version 1 spec in which every value
// the run chose is explicit, so that loading it reproduces the same
// per-instance invocations. Paths are absolute so that it works from any
// directory, inline inputs are copied verbatim, and file inputs keep their
// path plus a pinned digest (their contents are never copied). The files
// that path-valued options in args name are pinned in arg_digests; a bare
// --qemu-binary command name is pinned only when the spec pinned it or an
// instance that ran with it reported the executable it used.
func (p *Plan) Lock(outcomes []Outcome, info LockInfo) *Spec {
	s := p.Spec
	subnet := info.Subnet
	if subnet == "" {
		subnet = DefaultSubnet
		if p.Subnet.IsValid() {
			subnet = p.Subnet.String()
		}
	}
	lock := &Spec{
		Version: Version, Overlay: p.Overlay, Provider: p.Provider, MTU: p.MTU, Subnet: subnet,
		ReportDir: p.ReportDir, Egress: s.Egress, EgressAllow: s.EgressAllow, EgressDNS: s.EgressDNS,
		Seed: p.Seed, Clock: p.Clock, Project: s.Project,
	}
	byName := map[string]Outcome{}
	for _, o := range outcomes {
		byName[o.Name] = o
	}
	defaultPins := copyDigests(p.DefaultArgDigests)
	pins := make([]map[string]string, len(p.Instances))
	for i, ip := range p.Instances {
		pins[i] = copyDigests(ip.ArgDigests)
		scope := &defaultPins
		if ip.ownCommand {
			scope = &pins[i]
		}
		bin := byName[ip.Name].QEMUBinary
		if ip.command == "" || bin == "" || (*scope)[ip.command] != "" {
			continue
		}
		// The runner reported the executable it found; a file that can no
		// longer be read stays unpinned.
		if sum, err := p.fileSHA256(bin); err == nil {
			if *scope == nil {
				*scope = map[string]string{}
			}
			(*scope)[ip.command] = sum
		}
	}
	if s.Defaults != nil && (s.Defaults.Profile != "" || len(p.DefaultArgs) > 0) {
		lock.Defaults = &Defaults{Profile: s.Defaults.Profile, Args: p.DefaultArgs, ArgDigests: defaultPins}
	}
	egress := info.Egress
	if egress == "" {
		egress = "denied"
	}
	res := &Resolved{
		PoufVersion: info.PoufVersion, Spec: p.SpecPath, SpecSHA256: p.SpecSHA256, SeedSource: "spec",
		Gateway: info.Gateway, Egress: egress, Hermetic: egress == "denied", Verdict: info.Verdict,
		ConfigFiles: append([]ConfigFile{}, info.ConfigFiles...),
	}
	if p.SeedGenerated {
		res.SeedSource = "generated"
	}
	for i, ip := range p.Instances {
		o := byName[ip.Name]
		src := ip.src
		in := Instance{
			Name: ip.Name, IP: o.IP, Image: ip.Image, ImageSHA256: o.ImageSHA256,
			Profile: src.Profile, Args: ip.UserArgs, ArgDigests: pins[i], Clock: ip.OwnClock,
			UserData: src.UserData, SSHKeys: src.SSHKeys, StartupScript: src.StartupScript,
			AzureUserData: src.AzureUserData, Metadata: src.Metadata,
		}
		if in.IP == "" && ip.IP.IsValid() {
			in.IP = ip.IP.String()
		}
		if in.ImageSHA256 == "" {
			in.ImageSHA256 = ip.ImageSHA256
		}
		id := o.InstanceID
		if id == "" {
			id = ip.InstanceID
		}
		if id != "" {
			in.Identity = &Identity{InstanceID: id}
		}
		for _, f := range ip.Files {
			switch f.Key {
			case "user_data_file":
				in.UserDataFile, in.UserDataSHA256 = f.Path, f.SHA256
			case "ssh_key_file":
				in.SSHKeyFile, in.SSHKeySHA256 = f.Path, f.SHA256
			case "startup_script_file":
				in.StartupScriptFile, in.StartupScriptSHA256 = f.Path, f.SHA256
			case "azure_user_data_file":
				in.AzureUserDataFile, in.AzureUserDataSHA256 = f.Path, f.SHA256
			}
		}
		lock.Instances = append(lock.Instances, in)
		res.Instances = append(res.Instances, ResolvedInstance{
			Name: ip.Name, MAC: o.MAC, Status: o.Status, Report: o.Report,
			QEMUBinary: o.QEMUBinary, QEMUVersion: o.QEMUVersion, Error: o.Error,
		})
	}
	lock.Resolved = res
	return lock
}

func copyDigests(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// lockHeader explains the file to a reader.
const lockHeader = `# pouf cluster lockfile: the spec of this run with every chosen value explicit.
# Rerun it with a fresh report directory, for example:
#   pouf cluster --report-dir NEW_DIR %s
# The resolved block is informational and ignored on load, except that the
# run must read the same configuration files (resolved.config_files). File
# inputs and the files that path-valued options in args name (arg_digests)
# are pinned by SHA-256; a changed file fails the run before any VM boots.
`

// Marshal encodes a lockfile as YAML with an explanatory header.
func Marshal(lock *Spec, path string) ([]byte, error) {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, lockHeader, path)
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(lock); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// WriteLock writes the lockfile to dir/resolved.yaml with mode 0600 (it
// copies inline inputs, which may be sensitive) and returns its path.
func WriteLock(dir string, lock *Spec) (string, error) {
	path := filepath.Join(dir, LockfileName)
	data, err := Marshal(lock, path)
	if err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(dir, ".resolved-*.yaml")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return "", err
	}
	return path, nil
}

// CheckConfigFiles compares the configuration files a lockfile recorded with
// those a new run read. It accepts any files when the spec recorded none
// (a spec that is not a lockfile, or one whose config_files key was removed).
func CheckConfigFiles(spec *Spec, read []ConfigFile) error {
	if spec.Resolved == nil || spec.Resolved.ConfigFiles == nil {
		return nil
	}
	want := map[string]string{}
	for _, f := range spec.Resolved.ConfigFiles {
		want[f.Path] = f.SHA256
	}
	got := map[string]string{}
	for _, f := range read {
		got[f.Path] = f.SHA256
	}
	for path, sum := range want {
		switch g, ok := got[path]; {
		case !ok:
			return fmt.Errorf("cluster spec: the lockfile's run read configuration file %s, but this run does not (pass the same --config files, or delete resolved.config_files to skip this check)", path)
		case g != sum:
			return fmt.Errorf("cluster spec: configuration file %s has SHA-256 %s, but the lockfile recorded %s; the configuration changed (delete resolved.config_files to skip this check)", path, g, sum)
		}
	}
	for path := range got {
		if _, ok := want[path]; !ok {
			return fmt.Errorf("cluster spec: this run reads configuration file %s, which the lockfile's run did not (pass --no-user-config, or delete resolved.config_files to skip this check)", path)
		}
	}
	return nil
}
