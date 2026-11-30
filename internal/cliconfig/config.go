// SPDX-License-Identifier: MIT OR Apache-2.0

package cliconfig

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// UserFileNames are the names of the user configuration file, one of which
// may exist in the user directory.
var UserFileNames = []string{"config.toml", "config.yaml", "config.yml", "config.json"}

// DefaultUserDir returns $XDG_CONFIG_HOME/pouf, or ~/.config/pouf without
// XDG_CONFIG_HOME. It returns "" when neither can be determined.
func DefaultUserDir() string {
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, "pouf")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".config", "pouf")
}

// FindUserFile returns the user configuration file in dir, or "" if there is
// none. More than one candidate is an error.
func FindUserFile(dir string) (string, error) {
	if dir == "" {
		return "", nil
	}
	var found []string
	for _, n := range UserFileNames {
		p := filepath.Join(dir, n)
		if _, err := os.Stat(p); err == nil {
			found = append(found, p)
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("config %s: %w", p, err)
		}
	}
	switch len(found) {
	case 0:
		return "", nil
	case 1:
		return found[0], nil
	}
	return "", fmt.Errorf("ambiguous user configuration: found %s; keep only one", strings.Join(found, ", "))
}

type entry struct {
	v    any
	file string
}

type profile struct {
	extends    entry
	vals       map[string]entry
	firstFile  string
	definedIn  []string
	hasExtends bool
}

// Config is the merge of every configuration file that was read. Later files
// override earlier ones key by key.
type Config struct {
	Schema   *Schema
	Files    []FileRef
	defaults map[string]entry
	sections map[string]map[string]entry
	profiles map[string]*profile
}

// Load reads the user file (unless noUser) from userDir, then each of files
// in order. userDir may be empty.
func Load(schema *Schema, userDir string, noUser bool, files []string) (*Config, error) {
	var parsed []*File
	if !noUser {
		p, err := FindUserFile(userDir)
		if err != nil {
			return nil, err
		}
		if p != "" {
			f, err := ReadFile(p, schema)
			if err != nil {
				return nil, err
			}
			parsed = append(parsed, f)
		}
	}
	for _, p := range files {
		f, err := ReadFile(p, schema)
		if err != nil {
			return nil, err
		}
		parsed = append(parsed, f)
	}
	return Merge(schema, parsed)
}

// Merge combines parsed files, later overriding earlier, and validates the
// profile graph.
func Merge(schema *Schema, files []*File) (*Config, error) {
	c := &Config{Schema: schema, defaults: map[string]entry{}, sections: map[string]map[string]entry{}, profiles: map[string]*profile{}}
	for _, f := range files {
		c.Files = append(c.Files, f.FileRef)
		for k, v := range f.Defaults {
			c.defaults[k] = entry{v, f.Path}
		}
		for name, sec := range f.Sections {
			if c.sections[name] == nil {
				c.sections[name] = map[string]entry{}
			}
			for k, v := range sec {
				c.sections[name][k] = entry{v, f.Path}
			}
		}
		for name, def := range f.Profiles {
			p := c.profiles[name]
			if p == nil {
				p = &profile{vals: map[string]entry{}, firstFile: f.Path}
				c.profiles[name] = p
			}
			if def.Extends != "" {
				p.extends, p.hasExtends = entry{def.Extends, f.Path}, true
			}
			for k, v := range def.Values {
				p.vals[k] = entry{v, f.Path}
			}
		}
	}
	for _, name := range sortedKeys(c.profiles) {
		p := c.profiles[name]
		if !p.hasExtends {
			return nil, fmt.Errorf("config %s: profiles.%s: extends is required (a preset or another profile)", p.firstFile, name)
		}
	}
	for _, name := range sortedKeys(c.profiles) {
		if _, err := c.chain(name); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// chain returns the profile names from the preset (first) to name (last).
func (c *Config) chain(name string) ([]string, error) {
	var rev []string
	seen := map[string]bool{}
	cur := name
	for !IsPreset(cur) {
		p, ok := c.profiles[cur]
		if !ok {
			return nil, fmt.Errorf("unknown profile %q", cur)
		}
		if seen[cur] {
			return nil, fmt.Errorf("config %s: profiles.%s.extends: cycle %s", p.extends.file, cur, strings.Join(append(reverse(rev), cur), " -> "))
		}
		seen[cur] = true
		rev = append(rev, cur)
		base := p.extends.v.(string)
		if !IsPreset(base) {
			if _, ok := c.profiles[base]; !ok {
				return nil, fmt.Errorf("config %s: profiles.%s.extends: unknown profile %q (not a preset or a user profile)", p.extends.file, cur, base)
			}
		}
		cur = base
	}
	rev = append(rev, cur)
	return reverse(rev), nil
}

func reverse(s []string) []string {
	out := make([]string, len(s))
	for i, v := range s {
		out[len(s)-1-i] = v
	}
	return out
}
