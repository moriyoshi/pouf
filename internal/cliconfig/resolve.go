// SPDX-License-Identifier: MIT OR Apache-2.0

package cliconfig

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Source labels.
const (
	SourceDefault  = "default"
	SourceDefaults = "defaults"
	SourceFlag     = "flag"
)

// Resolved is the effective value of one option and where it came from.
type Resolved struct {
	Name       string `json:"name"`
	Value      any    `json:"value"`
	Source     string `json:"source"`
	File       string `json:"file,omitempty"`
	Repeatable bool   `json:"repeatable,omitempty"`
}

// Resolution is the merged configuration for one command, below the command
// line.
type Resolution struct {
	Command  string     `json:"command"`
	Files    []FileRef  `json:"files"`
	Selected string     `json:"profile,omitempty"`
	Chain    []string   `json:"profile_chain"`
	Preset   string     `json:"preset,omitempty"`
	Options  []Resolved `json:"options"`
	schema   *Schema
}

func (r *Resolution) get(name string) (*Resolved, bool) {
	for i := range r.Options {
		if r.Options[i].Name == name {
			return &r.Options[i], true
		}
	}
	return nil, false
}

// Resolve merges built-in defaults, [defaults], the command section and the
// profile chain for command. A non-empty profile counts as given on the
// command line (source "flag"); otherwise a "profile" key of [defaults] or
// the command section selects one.
func (c *Config) Resolve(command, profileName string) (*Resolution, error) {
	opts, ok := c.Schema.Commands[command]
	if !ok {
		return nil, fmt.Errorf("unknown command %q for configuration", command)
	}
	if hasOption(opts, "profile") {
		// Checked first so that a misspelled profile is reported before any
		// error caused by the values it would have supplied.
		name := profileName
		if name == "" {
			if e, ok := c.sections[command]["profile"]; ok {
				name, _ = e.v.(string)
			} else if e, ok := c.defaults["profile"]; ok {
				name, _ = e.v.(string)
			}
		}
		if name != "" && !IsPreset(name) && c.profiles[name] == nil {
			return nil, c.unknownProfile(name)
		}
	}
	res := &Resolution{Command: command, Files: append([]FileRef(nil), c.Files...), Chain: []string{}, schema: c.Schema}
	for _, o := range opts {
		res.Options = append(res.Options, Resolved{Name: o.Name, Value: o.Default, Source: SourceDefault, Repeatable: o.Repeatable()})
	}
	set := func(o Option, idx int, e entry, key, source string) error {
		v, err := coerce(o, e.v)
		if err != nil {
			return fmt.Errorf("config %s: %s: %w", e.file, key, err)
		}
		v = resolvePaths(o, v, e.file)
		res.Options[idx].Value, res.Options[idx].Source, res.Options[idx].File = v, source, e.file
		return nil
	}
	for i, o := range opts {
		if e, ok := c.defaults[o.Name]; ok {
			if err := set(o, i, e, "defaults."+o.Name, SourceDefaults); err != nil {
				return nil, err
			}
		}
	}
	for i, o := range opts {
		if e, ok := c.sections[command][o.Name]; ok {
			if err := set(o, i, e, command+"."+o.Name, "["+command+"]"); err != nil {
				return nil, err
			}
		}
	}
	for name := range c.sections[command] {
		if _, ok := c.Schema.option(command, name); !ok && !c.Schema.Partial {
			return nil, fmt.Errorf("config %s: %s.%s: unknown key", c.sections[command][name].file, command, name)
		}
	}
	pi, hasProfile := res.index("profile")
	if !hasProfile {
		if profileName != "" {
			return nil, fmt.Errorf("%s does not take a profile", command)
		}
		return res, nil
	}
	if profileName != "" {
		res.Options[pi].Value, res.Options[pi].Source, res.Options[pi].File = profileName, SourceFlag, ""
	}
	selected, _ := res.Options[pi].Value.(string)
	res.Selected = selected
	if selected == "" {
		return res, nil
	}
	switch {
	case IsPreset(selected):
		res.Chain = []string{selected}
	case c.profiles[selected] != nil:
		chain, err := c.chain(selected)
		if err != nil {
			return nil, err
		}
		res.Chain = chain
	default:
		return nil, c.unknownProfile(selected)
	}
	res.Preset = res.Chain[0]
	for _, name := range res.Chain[1:] {
		p := c.profiles[name]
		for _, k := range sortedKeys(p.vals) {
			i, ok := res.index(k)
			if !ok {
				continue // not an option of this command
			}
			if err := set(opts[i], i, p.vals[k], "profiles."+name+"."+k, "profile:"+name); err != nil {
				return nil, err
			}
		}
	}
	return res, nil
}

func hasOption(opts []Option, name string) bool {
	for _, o := range opts {
		if o.Name == name {
			return true
		}
	}
	return false
}

// unknownProfile is the error for a profile name that is neither a preset
// nor defined in the loaded files.
func (c *Config) unknownProfile(name string) error {
	msg := fmt.Sprintf("unknown profile %q: not a preset (%s) or a profile in the configuration files", name, strings.Join(Presets, ", "))
	if defined := sortedKeys(c.profiles); len(defined) > 0 {
		msg += " (defined: " + strings.Join(defined, ", ") + ")"
	}
	return errors.New(msg)
}

// resolvePaths resolves the path values of o from the configuration file
// file: "~/" expands to the home directory and a relative path is taken
// relative to the file's directory.
func resolvePaths(o Option, v any, file string) any {
	if o.Path == NotPath {
		return v
	}
	switch x := v.(type) {
	case string:
		return resolvePath(o.Path, x, file)
	case []string:
		out := make([]string, len(x))
		for i, s := range x {
			out[i] = resolvePath(o.Path, s, file)
		}
		return out
	}
	return v
}

func resolvePath(k PathKind, v, file string) string {
	if v == "" {
		return v
	}
	if k == PathIfSlash && !strings.Contains(v, "/") {
		return v
	}
	if v == "~" || strings.HasPrefix(v, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, v[1:])
		}
		return v
	}
	if filepath.IsAbs(v) {
		return v
	}
	dir := filepath.Dir(file)
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	return filepath.Join(dir, v)
}

func (r *Resolution) index(name string) (int, bool) {
	for i := range r.Options {
		if r.Options[i].Name == name {
			return i, true
		}
	}
	return 0, false
}

// Describe renders a value for text output.
func Describe(v any) string {
	switch x := v.(type) {
	case string:
		return fmt.Sprintf("%q", x)
	case []string:
		q := make([]string, len(x))
		for i, s := range x {
			q[i] = fmt.Sprintf("%q", s)
		}
		return "[" + strings.Join(q, ", ") + "]"
	}
	return fmt.Sprint(v)
}
