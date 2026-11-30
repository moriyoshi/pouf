// SPDX-License-Identifier: MIT OR Apache-2.0

// Package clusterspec decodes, validates and resolves version 1 of the
// `pouf cluster` spec, and writes the lockfile (resolved.yaml) that
// reproduces a run. See "Multi-VM runs (`pouf cluster`)" in docs/networking/overlay-design.md.
//
// A spec without a version key is the older, legacy format, which cmd/pouf
// still parses itself; Versioned tells the two apart.
package clusterspec

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
	"go.yaml.in/yaml/v3"
)

// Version is the spec version this package reads and writes.
const Version = 1

// MaxInstances bounds the instances of one spec (the fabric's lease limit).
const MaxInstances = 64

// Spec is a version 1 cluster spec. The same type is the lockfile, whose
// Resolved block is informational.
type Spec struct {
	Version  int    `json:"version" yaml:"version"`
	Overlay  string `json:"overlay,omitempty" yaml:"overlay,omitempty"`
	Provider string `json:"provider" yaml:"provider"`
	MTU      uint16 `json:"mtu,omitempty" yaml:"mtu,omitempty"`
	// Subnet is the overlay's IPv4 subnet (default 10.0.2.0/24).
	Subnet    string `json:"subnet,omitempty" yaml:"subnet,omitempty"`
	ReportDir string `json:"report_dir" yaml:"report_dir"`

	Egress      string   `json:"egress,omitempty" yaml:"egress,omitempty"`
	EgressAllow []string `json:"egress_allow,omitempty" yaml:"egress_allow,omitempty"`
	EgressDNS   []string `json:"egress_dns,omitempty" yaml:"egress_dns,omitempty"`

	// Seed derives every instance identity not pinned by
	// identity.instance_id. A run without one draws a random seed and
	// records it in the lockfile.
	Seed string `json:"seed,omitempty" yaml:"seed,omitempty"`
	// Clock is the guest RTC start time of every instance (RFC 3339).
	Clock string `json:"clock,omitempty" yaml:"clock,omitempty"`

	Defaults  *Defaults  `json:"defaults,omitempty" yaml:"defaults,omitempty"`
	Project   *Project   `json:"project,omitempty" yaml:"project,omitempty"`
	Instances []Instance `json:"instances" yaml:"instances"`

	// Resolved is written to lockfiles only. It is not an input: a spec
	// may carry it, and it is ignored (its keys are not checked).
	Resolved *Resolved `json:"resolved,omitempty" yaml:"resolved,omitempty" clusterspec:"opaque"`
}

// Defaults apply to every instance that does not set its own value. Args
// come before each instance's args.
type Defaults struct {
	Image       string   `json:"image,omitempty" yaml:"image,omitempty"`
	ImageSHA256 string   `json:"image_sha256,omitempty" yaml:"image_sha256,omitempty"`
	Profile     string   `json:"profile,omitempty" yaml:"profile,omitempty"`
	Args        []string `json:"args,omitempty" yaml:"args,omitempty"`
	// ArgDigests pins the files that path-valued options in Args name; see
	// Instance.ArgDigests.
	ArgDigests map[string]string `json:"arg_digests,omitempty" yaml:"arg_digests,omitempty"`
}

// Project is GCE project metadata shared by every instance.
type Project struct {
	Attributes map[string]string `json:"attributes,omitempty" yaml:"attributes,omitempty" clusterspec:"opaque"`
	// SSHKeys are project ssh-keys entries, each "USER:KEY".
	SSHKeys []string `json:"ssh_keys,omitempty" yaml:"ssh_keys,omitempty"`
}

// Metadata is an instance's own GCE metadata.
type Metadata struct {
	Attributes map[string]string `json:"attributes,omitempty" yaml:"attributes,omitempty" clusterspec:"opaque"`
	Tags       []string          `json:"tags,omitempty" yaml:"tags,omitempty"`
}

// Identity pins an instance's provider identity.
type Identity struct {
	InstanceID string `json:"instance_id,omitempty" yaml:"instance_id,omitempty"`
}

// Instance is one VM of the cluster.
type Instance struct {
	Name string `json:"name" yaml:"name"`
	// IP is the instance's fixed lease; empty takes the next free address
	// in spec order.
	IP          string   `json:"ip,omitempty" yaml:"ip,omitempty"`
	Image       string   `json:"image,omitempty" yaml:"image,omitempty"`
	ImageSHA256 string   `json:"image_sha256,omitempty" yaml:"image_sha256,omitempty"`
	Profile     string   `json:"profile,omitempty" yaml:"profile,omitempty"`
	Args        []string `json:"args,omitempty" yaml:"args,omitempty"`
	// ArgDigests pins, by SHA-256, the files that path-valued options in
	// Args name (--firmware-code, --config and so on). Each key is such an
	// option's value: a path, resolved against the spec's directory like
	// the option itself, or the bare command name of --qemu-binary, which
	// pins the executable found in PATH. Lockfiles pin every such file.
	ArgDigests map[string]string `json:"arg_digests,omitempty" yaml:"arg_digests,omitempty"`
	Identity   *Identity         `json:"identity,omitempty" yaml:"identity,omitempty"`
	Clock      string            `json:"clock,omitempty" yaml:"clock,omitempty"`

	// Inputs: each is inline or a file, never both. A file input may pin
	// its SHA-256; lockfiles always do.
	UserData            *string  `json:"user_data,omitempty" yaml:"user_data,omitempty"`
	UserDataFile        string   `json:"user_data_file,omitempty" yaml:"user_data_file,omitempty"`
	UserDataSHA256      string   `json:"user_data_sha256,omitempty" yaml:"user_data_sha256,omitempty"`
	SSHKeys             []string `json:"ssh_keys,omitempty" yaml:"ssh_keys,omitempty"`
	SSHKeyFile          string   `json:"ssh_key_file,omitempty" yaml:"ssh_key_file,omitempty"`
	SSHKeySHA256        string   `json:"ssh_key_sha256,omitempty" yaml:"ssh_key_sha256,omitempty"`
	StartupScript       *string  `json:"startup_script,omitempty" yaml:"startup_script,omitempty"`
	StartupScriptFile   string   `json:"startup_script_file,omitempty" yaml:"startup_script_file,omitempty"`
	StartupScriptSHA256 string   `json:"startup_script_sha256,omitempty" yaml:"startup_script_sha256,omitempty"`
	AzureUserData       *string  `json:"azure_user_data,omitempty" yaml:"azure_user_data,omitempty"`
	AzureUserDataFile   string   `json:"azure_user_data_file,omitempty" yaml:"azure_user_data_file,omitempty"`
	AzureUserDataSHA256 string   `json:"azure_user_data_sha256,omitempty" yaml:"azure_user_data_sha256,omitempty"`

	Metadata *Metadata `json:"metadata,omitempty" yaml:"metadata,omitempty"`
}

// Resolved is the informational block of a lockfile.
type Resolved struct {
	PoufVersion string `json:"pouf_version,omitempty" yaml:"pouf_version,omitempty"`
	// Spec is the spec file the run was started from, and SpecSHA256 its
	// digest.
	Spec       string `json:"spec,omitempty" yaml:"spec,omitempty"`
	SpecSHA256 string `json:"spec_sha256,omitempty" yaml:"spec_sha256,omitempty"`
	// SeedSource is "spec" or "generated".
	SeedSource string `json:"seed_source,omitempty" yaml:"seed_source,omitempty"`
	Gateway    string `json:"gateway,omitempty" yaml:"gateway,omitempty"`
	// Egress is "denied" or the egress label; Hermetic is false when guests
	// could reach real networks.
	Egress   string `json:"egress,omitempty" yaml:"egress,omitempty"`
	Hermetic bool   `json:"hermetic" yaml:"hermetic"`
	Verdict  string `json:"verdict,omitempty" yaml:"verdict,omitempty"`
	// ConfigFiles are the configuration files the instances read (the user
	// file and --config files), which may define their profiles. Unlike the
	// rest of this block they are checked on load: a lockfile run must read
	// the same files with the same digests. Deleting the key skips the check.
	ConfigFiles []ConfigFile       `json:"config_files" yaml:"config_files"`
	Instances   []ResolvedInstance `json:"instances,omitempty" yaml:"instances,omitempty"`
}

// ConfigFile is a configuration file by path and SHA-256.
type ConfigFile struct {
	Path   string `json:"path" yaml:"path"`
	SHA256 string `json:"sha256" yaml:"sha256"`
}

// ResolvedInstance is what one instance's run reported.
type ResolvedInstance struct {
	Name        string `json:"name" yaml:"name"`
	MAC         string `json:"mac,omitempty" yaml:"mac,omitempty"`
	Status      string `json:"status,omitempty" yaml:"status,omitempty"`
	Report      string `json:"report,omitempty" yaml:"report,omitempty"`
	QEMUBinary  string `json:"qemu_binary,omitempty" yaml:"qemu_binary,omitempty"`
	QEMUVersion string `json:"qemu_version,omitempty" yaml:"qemu_version,omitempty"`
	Error       string `json:"error,omitempty" yaml:"error,omitempty"`
}

// DecodeGeneric decodes a spec file in the format chosen by the extension of
// path (.json, .toml, .yaml or .yml) into plain JSON values: map[string]any,
// []any, string, float64, bool and nil.
func DecodeGeneric(path string, data []byte) (any, error) {
	var generic any
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json":
		dec := json.NewDecoder(bytes.NewReader(data))
		if err := dec.Decode(&generic); err != nil {
			return nil, fmt.Errorf("cluster spec: %w", err)
		}
		if dec.More() {
			return nil, fmt.Errorf("cluster spec: trailing data after the JSON object")
		}
		return generic, nil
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
	// Round-trip through JSON so TOML and YAML values take JSON's types.
	raw, err := json.Marshal(generic)
	if err != nil {
		return nil, fmt.Errorf("cluster spec: %w", err)
	}
	generic = nil
	if err := json.Unmarshal(raw, &generic); err != nil {
		return nil, fmt.Errorf("cluster spec: %w", err)
	}
	return generic, nil
}

// Versioned reports whether a decoded spec has a top-level version key, which
// selects this package's format. A spec without one is a legacy spec.
func Versioned(generic any) bool {
	m, ok := generic.(map[string]any)
	if !ok {
		return false
	}
	_, ok = m["version"]
	return ok
}

// V1Keys are the top-level keys that only version 1 accepts.
var V1Keys = []string{"version", "subnet", "seed", "clock", "defaults", "project"}

// Decode decodes a version 1 spec from its generic form. Every key must be
// known; an unknown key is reported with its path, for example
// instances[1].metadata.colour.
func Decode(generic any) (*Spec, error) {
	m, ok := generic.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("cluster spec: the document must be a mapping")
	}
	v, _ := m["version"].(float64)
	if v != Version {
		return nil, fmt.Errorf("cluster spec: version %v is not supported; this pouf reads version %d", m["version"], Version)
	}
	if err := checkKeys(generic, reflect.TypeOf(Spec{}), ""); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(generic)
	if err != nil {
		return nil, fmt.Errorf("cluster spec: %w", err)
	}
	var spec Spec
	if err := json.Unmarshal(raw, &spec); err != nil {
		return nil, fmt.Errorf("cluster spec: %w", err)
	}
	return &spec, nil
}

// checkKeys rejects map keys that name no field of t, recursively. Type
// mismatches are left to the JSON decoder.
func checkKeys(v any, t reflect.Type, path string) error {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Struct:
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		fields := map[string]reflect.StructField{}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			fields[name] = f
		}
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			p := k
			if path != "" {
				p = path + "." + k
			}
			f, ok := fields[k]
			if !ok {
				return fmt.Errorf("cluster spec: unknown key %s", p)
			}
			if f.Tag.Get("clusterspec") == "opaque" {
				continue
			}
			if err := checkKeys(m[k], f.Type, p); err != nil {
				return err
			}
		}
	case reflect.Slice:
		items, ok := v.([]any)
		if !ok {
			return nil
		}
		for i, it := range items {
			if err := checkKeys(it, t.Elem(), fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	}
	return nil
}
