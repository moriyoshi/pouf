// SPDX-License-Identifier: MIT OR Apache-2.0

// Package cliconfig implements configuration files and user profiles for the
// pouf command line; see docs/usage/configuration.md.
//
// A file is TOML, YAML or JSON and holds a [defaults] table, one table per
// command and a [profiles] table. Values are merged under the precedence
// built-in defaults < [defaults] < [command] < profile chain < command line,
// and fed to kong through a kong.Resolver so that the command line stays
// authoritative and validation runs once, on the merged values.
package cliconfig

import (
	"fmt"
	"reflect"
	"strconv"
	"time"

	"github.com/alecthomas/kong"
)

// Presets are the built-in profile names. User profiles cannot redefine them.
var Presets = []string{"ec2", "gce", "azure", "generic"}

// KnownSections are the command sections a configuration file may contain.
var KnownSections = []string{"run", "check", "inspect", "cluster", "msvm", "msvm-x64", "metadata.ec2", "metadata.gce", "metadata.update", "network.up"}

// profileCommand is the command whose options define the keys of a profile.
const profileCommand = "check"

// excluded options are never configurable keys.
var excluded = map[string]bool{"help": true, "version": true, "config": true, "no-user-config": true}

// IsPreset reports whether name is a built-in profile.
func IsPreset(name string) bool {
	for _, p := range Presets {
		if p == name {
			return true
		}
	}
	return false
}

func isKnownSection(name string) bool {
	for _, s := range KnownSections {
		if s == name {
			return true
		}
	}
	return false
}

// Kind is the value type of an option.
type Kind int

// The option kinds.
const (
	KindString Kind = iota
	KindBool
	KindInt
	KindDuration
	KindList
)

func (k Kind) String() string {
	return [...]string{"string", "bool", "int", "duration", "list"}[k]
}

// Option describes one configurable option of a command.
type Option struct {
	Name    string
	Kind    Kind
	Default any // normalized: string, bool, int64, duration string or []string
	// Path says how a value from a configuration file is resolved against
	// the directory of that file; see PathKind.
	Path PathKind
}

// PathKind marks options whose configured values are filesystem paths. It is
// set with the kong tag cfgpath:"path" (always a path) or cfgpath:"command"
// (a path only if it contains a slash; a bare command name is kept).
type PathKind int

// The path kinds.
const (
	NotPath PathKind = iota
	PathAlways
	PathIfSlash
)

// Repeatable reports whether the option is a list.
func (o Option) Repeatable() bool { return o.Kind == KindList }

// Schema lists the configurable options of each command section.
type Schema struct {
	// Partial marks a schema that knows only some commands (pouf-msvm knows
	// msvm). Sections of other commands and profile keys are then accepted
	// without key validation.
	Partial  bool
	Commands map[string][]Option
}

func (s *Schema) option(command, name string) (Option, bool) {
	for _, o := range s.Commands[command] {
		if o.Name == name {
			return o, true
		}
	}
	return Option{}, false
}

// SchemaFromModel derives the schema from a kong model. The root node is the
// command named prefix; its subcommands are named prefix.child.
func SchemaFromModel(app *kong.Application, prefix string, partial bool) *Schema {
	s := &Schema{Partial: partial, Commands: map[string][]Option{}}
	var walk func(n *kong.Node, name string)
	walk = func(n *kong.Node, name string) {
		if isKnownSection(name) {
			var opts []Option
			for _, f := range n.Flags {
				if excluded[f.Name] {
					continue
				}
				if o, ok := optionOf(f); ok {
					opts = append(opts, o)
				}
			}
			s.Commands[name] = opts
		}
		for _, c := range n.Children {
			if c.Type != kong.CommandNode {
				continue
			}
			child := c.Name
			if name != "" {
				child = name + "." + c.Name
			}
			walk(c, child)
		}
	}
	walk(app.Node, prefix)
	return s
}

func optionOf(f *kong.Flag) (Option, bool) {
	o := Option{Name: f.Name}
	if f.Tag != nil {
		switch f.Tag.Get("cfgpath") {
		case "path":
			o.Path = PathAlways
		case "command":
			o.Path = PathIfSlash
		}
	}
	t := f.Target.Type()
	switch {
	case t == reflect.TypeOf(time.Duration(0)):
		o.Kind = KindDuration
	case t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.String:
		o.Kind = KindList
	case t.Kind() == reflect.String:
		o.Kind = KindString
	case t.Kind() == reflect.Bool:
		o.Kind = KindBool
	case t.Kind() >= reflect.Int && t.Kind() <= reflect.Int64, t.Kind() >= reflect.Uint && t.Kind() <= reflect.Uint64:
		o.Kind = KindInt
	default:
		return o, false
	}
	o.Default = parseDefault(o.Kind, f.Default)
	return o, true
}

func parseDefault(k Kind, s string) any {
	switch k {
	case KindBool:
		b, _ := strconv.ParseBool(s)
		return b
	case KindInt:
		n, _ := strconv.ParseInt(s, 0, 64)
		return n
	case KindDuration:
		d, _ := time.ParseDuration(s)
		return d.String()
	case KindList:
		return []string(nil)
	}
	return s
}

// coerce validates a decoded config value against an option and returns its
// normalized form.
func coerce(o Option, raw any) (any, error) {
	if o.Kind == KindList {
		items, ok := raw.([]any)
		if !ok {
			return nil, fmt.Errorf("is repeatable and requires a list, got %s", describe(raw))
		}
		out := make([]string, len(items))
		for i, it := range items {
			s, ok := it.(string)
			if !ok {
				return nil, fmt.Errorf("element %d: expected a string, got %s", i+1, describe(it))
			}
			out[i] = s
		}
		return out, nil
	}
	if _, isList := raw.([]any); isList {
		return nil, fmt.Errorf("is not repeatable and does not take a list")
	}
	switch o.Kind {
	case KindString:
		if s, ok := raw.(string); ok {
			return s, nil
		}
	case KindBool:
		if b, ok := raw.(bool); ok {
			return b, nil
		}
	case KindInt:
		switch v := raw.(type) {
		case int64:
			return v, nil
		case float64:
			if v == float64(int64(v)) {
				return int64(v), nil
			}
		}
	case KindDuration:
		if s, ok := raw.(string); ok {
			d, err := time.ParseDuration(s)
			if err != nil {
				return nil, fmt.Errorf("expected a duration such as \"90s\", got %q", s)
			}
			return d.String(), nil
		}
		return nil, fmt.Errorf("expected a duration string such as \"90s\", got %s", describe(raw))
	}
	return nil, fmt.Errorf("expected %s, got %s", o.Kind.article(), describe(raw))
}

func (k Kind) article() string {
	switch k {
	case KindBool:
		return "a boolean"
	case KindInt:
		return "an integer"
	case KindDuration:
		return "a duration"
	}
	return "a string"
}

func describe(v any) string {
	switch x := v.(type) {
	case string:
		return fmt.Sprintf("the string %q", x)
	case bool:
		return "a boolean"
	case int64, float64:
		return fmt.Sprintf("the number %v", x)
	case []any:
		return "a list"
	case map[string]any:
		return "a table"
	}
	return fmt.Sprintf("%T", v)
}

func equalValue(a, b any) bool {
	la, aok := a.([]string)
	lb, bok := b.([]string)
	if aok && bok {
		return len(la) == len(lb) && (len(la) == 0 || reflect.DeepEqual(la, lb))
	}
	return a == b
}

// token converts a normalized value to what kong's mappers accept.
func token(v any) any {
	switch x := v.(type) {
	case bool:
		return strconv.FormatBool(x)
	case int64:
		return strconv.FormatInt(x, 10)
	}
	return v
}
