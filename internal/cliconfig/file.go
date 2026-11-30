// SPDX-License-Identifier: MIT OR Apache-2.0

package cliconfig

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
	"go.yaml.in/yaml/v3"
)

// FileRef identifies a configuration file that was read.
type FileRef struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// ProfileDef is one user profile as written in a single file.
type ProfileDef struct {
	Extends string
	Values  map[string]any
}

// File is one parsed configuration file in the normalized model shared by
// all three formats.
type File struct {
	FileRef
	Defaults map[string]any
	Sections map[string]map[string]any
	Profiles map[string]*ProfileDef
}

// ReadFile reads and parses the file at path.
func ReadFile(path string, schema *Schema) (*File, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	return Parse(path, data, schema)
}

// Parse parses data, whose format is chosen by the extension of path, and
// validates it against schema (which may be nil to skip key validation).
func Parse(path string, data []byte, schema *Schema) (*File, error) {
	sum := sha256.Sum256(data)
	f := &File{
		FileRef:  FileRef{Path: path, SHA256: hex.EncodeToString(sum[:])},
		Sections: map[string]map[string]any{},
		Profiles: map[string]*ProfileDef{},
	}
	top, err := decode(path, data)
	if err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	if err := f.structure(top); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	if schema != nil {
		if err := f.validate(schema); err != nil {
			return nil, fmt.Errorf("config %s: %w", path, err)
		}
	}
	return f, nil
}

func decode(path string, data []byte) (map[string]any, error) {
	var raw any
	switch strings.ToLower(filepath.Ext(path)) {
	case ".toml":
		var m map[string]any
		if _, err := toml.NewDecoder(bytes.NewReader(data)).Decode(&m); err != nil {
			return nil, err
		}
		raw = m
	case ".yaml", ".yml":
		var v any
		if err := yaml.Unmarshal(data, &v); err != nil {
			return nil, err
		}
		raw = v
	case ".json":
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		if _, err := dec.Token(); !errors.Is(err, io.EOF) {
			return nil, errors.New("trailing data after the JSON object")
		}
		raw = v
	default:
		return nil, fmt.Errorf("unsupported extension %q; use .toml, .yaml, .yml or .json", filepath.Ext(path))
	}
	if raw == nil {
		return map[string]any{}, nil
	}
	n, err := normalize(raw, "")
	if err != nil {
		return nil, err
	}
	m, ok := n.(map[string]any)
	if !ok {
		return nil, errors.New("the top level must be a table")
	}
	return m, nil
}

// normalize reduces decoded values to map[string]any, []any, string, bool,
// int64 and float64.
func normalize(v any, key string) (any, error) {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			n, err := normalize(e, child(key, k))
			if err != nil {
				return nil, err
			}
			out[k] = n
		}
		return out, nil
	case map[any]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			ks, ok := k.(string)
			if !ok {
				return nil, fmt.Errorf("%s: keys must be strings", keyOrTop(key))
			}
			n, err := normalize(e, child(key, ks))
			if err != nil {
				return nil, err
			}
			out[ks] = n
		}
		return out, nil
	case []map[string]any:
		items := make([]any, len(x))
		for i, e := range x {
			items[i] = e
		}
		return normalize(items, key)
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			n, err := normalize(e, key)
			if err != nil {
				return nil, err
			}
			out[i] = n
		}
		return out, nil
	case string, bool, int64, float64:
		return x, nil
	case int:
		return int64(x), nil
	case int8, int16, int32:
		return reflectInt(x), nil
	case uint, uint8, uint16, uint32, uint64:
		u := reflectUint(x)
		if u > math.MaxInt64 {
			return nil, fmt.Errorf("%s: integer out of range", keyOrTop(key))
		}
		return int64(u), nil
	case float32:
		return float64(x), nil
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return n, nil
		}
		f, err := x.Float64()
		if err != nil {
			return nil, fmt.Errorf("%s: invalid number %q", keyOrTop(key), x)
		}
		return f, nil
	case nil:
		return nil, fmt.Errorf("%s: null values are not allowed", keyOrTop(key))
	}
	return nil, fmt.Errorf("%s: unsupported value of type %T", keyOrTop(key), v)
}

func child(parent, k string) string {
	if parent == "" {
		return k
	}
	return parent + "." + k
}

func keyOrTop(k string) string {
	if k == "" {
		return "top level"
	}
	return k
}

func reflectInt(v any) int64 {
	switch x := v.(type) {
	case int8:
		return int64(x)
	case int16:
		return int64(x)
	case int32:
		return int64(x)
	}
	return 0
}

func reflectUint(v any) uint64 {
	switch x := v.(type) {
	case uint:
		return uint64(x)
	case uint8:
		return uint64(x)
	case uint16:
		return uint64(x)
	case uint32:
		return uint64(x)
	case uint64:
		return x
	}
	return 0
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// structure splits the top level into defaults, sections and profiles.
func (f *File) structure(top map[string]any) error {
	f.Defaults = map[string]any{}
	for _, k := range sortedKeys(top) {
		v := top[k]
		switch {
		case k == "defaults":
			t, ok := v.(map[string]any)
			if !ok {
				return fmt.Errorf("defaults: expected a table, got %s", describe(v))
			}
			f.Defaults = t
		case k == "profiles":
			if err := f.profiles(v); err != nil {
				return err
			}
		case isKnownSection(k):
			if err := f.section(k, v); err != nil {
				return err
			}
		case hasSectionPrefix(k):
			t, ok := v.(map[string]any)
			if !ok {
				return fmt.Errorf("%s: expected a table, got %s", k, describe(v))
			}
			for _, c := range sortedKeys(t) {
				name := k + "." + c
				if !isKnownSection(name) {
					return fmt.Errorf("unknown section %q", name)
				}
				if err := f.section(name, t[c]); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("unknown section %q", k)
		}
	}
	return nil
}

func hasSectionPrefix(k string) bool {
	for _, s := range KnownSections {
		if strings.HasPrefix(s, k+".") {
			return true
		}
	}
	return false
}

func (f *File) section(name string, v any) error {
	if _, dup := f.Sections[name]; dup {
		return fmt.Errorf("section %q is given twice", name)
	}
	t, ok := v.(map[string]any)
	if !ok {
		return fmt.Errorf("%s: expected a table, got %s", name, describe(v))
	}
	f.Sections[name] = t
	return nil
}

func (f *File) profiles(v any) error {
	t, ok := v.(map[string]any)
	if !ok {
		return fmt.Errorf("profiles: expected a table, got %s", describe(v))
	}
	for _, name := range sortedKeys(t) {
		if name == "" {
			return errors.New("profiles: profile names must not be empty")
		}
		if IsPreset(name) {
			return fmt.Errorf("profiles.%s: the preset %q cannot be redefined", name, name)
		}
		body, ok := t[name].(map[string]any)
		if !ok {
			return fmt.Errorf("profiles.%s: expected a table, got %s", name, describe(t[name]))
		}
		def := &ProfileDef{Values: map[string]any{}}
		for _, k := range sortedKeys(body) {
			if k == "extends" {
				s, ok := body[k].(string)
				if !ok || s == "" {
					return fmt.Errorf("profiles.%s.extends: expected a profile name, got %s", name, describe(body[k]))
				}
				def.Extends = s
				continue
			}
			def.Values[k] = body[k]
		}
		f.Profiles[name] = def
	}
	return nil
}

// validate checks keys and value types against the schema.
func (f *File) validate(s *Schema) error {
	for _, k := range sortedKeys(f.Defaults) {
		if err := s.checkDefault(k, f.Defaults[k]); err != nil {
			return fmt.Errorf("defaults.%s: %w", k, err)
		}
	}
	for _, name := range sortedKeys(f.Sections) {
		_, known := s.Commands[name]
		if !known {
			if s.Partial {
				continue
			}
			return fmt.Errorf("unknown section %q", name)
		}
		for _, k := range sortedKeys(f.Sections[name]) {
			o, ok := s.option(name, k)
			if !ok {
				return fmt.Errorf("%s.%s: unknown key (not an option of %s)", name, k, name)
			}
			if _, err := coerce(o, f.Sections[name][k]); err != nil {
				return fmt.Errorf("%s.%s: %w", name, k, err)
			}
		}
	}
	for _, name := range sortedKeys(f.Profiles) {
		if _, known := s.Commands[profileCommand]; !known {
			continue
		}
		for _, k := range sortedKeys(f.Profiles[name].Values) {
			o, ok := s.option(profileCommand, k)
			if !ok || k == "profile" {
				return fmt.Errorf("profiles.%s.%s: unknown key (not an option of run or check)", name, k)
			}
			if _, err := coerce(o, f.Profiles[name].Values[k]); err != nil {
				return fmt.Errorf("profiles.%s.%s: %w", name, k, err)
			}
		}
	}
	return nil
}

// checkDefault accepts a [defaults] key that some command has and whose
// value suits at least one such command. Commands lacking the key ignore it.
func (s *Schema) checkDefault(key string, raw any) error {
	if s.Partial {
		return nil
	}
	var first error
	for _, name := range sortedKeys(s.Commands) {
		if o, ok := s.option(name, key); ok {
			_, err := coerce(o, raw)
			if err == nil {
				return nil
			}
			if first == nil {
				first = err
			}
		}
	}
	if first == nil {
		return errors.New("unknown key (not an option of any command)")
	}
	return first
}
