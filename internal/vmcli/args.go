// SPDX-License-Identifier: MIT OR Apache-2.0

package vmcli

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"

	"pouf/internal/cliconfig"
)

// ArgFlag describes one long option of the run/check grammar.
type ArgFlag struct {
	Name string
	// Bool flags take no separate value ("--ssh", "--ssh=false").
	Bool bool
	// Path is the option's cfgpath kind. The --config option of the embedded
	// cliconfig.Flags is a path too, although configuration files cannot set
	// it and so it carries no cfgpath tag.
	Path cliconfig.PathKind
}

// ArgToken is one option or positional argument of a run/check argument
// list, as the kong grammar of Flags would read it.
type ArgToken struct {
	// Flag is the long option name without dashes; "" for a positional
	// argument (the image).
	Flag string
	// Value is the option's value or the positional argument.
	Value string
	// HasValue is false for a bool option given without "=value".
	HasValue bool
	// Inline records the --flag=value spelling.
	Inline bool
	// Path is the value's path kind; positional arguments are image paths.
	Path cliconfig.PathKind
}

var (
	argFlagsOnce sync.Once
	argFlags     map[string]ArgFlag
)

// ArgFlags returns the long options of Flags by name, derived from the
// struct tags so that new options are classified without a hand-kept list.
func ArgFlags() map[string]ArgFlag {
	argFlagsOnce.Do(func() {
		argFlags = map[string]ArgFlag{"help": {Name: "help", Bool: true}}
		var walk func(t reflect.Type)
		walk = func(t reflect.Type) {
			for i := 0; i < t.NumField(); i++ {
				f := t.Field(i)
				if f.Anonymous && f.Type.Kind() == reflect.Struct {
					walk(f.Type)
					continue
				}
				name := f.Tag.Get("name")
				if _, positional := f.Tag.Lookup("arg"); name == "" || positional {
					continue
				}
				af := ArgFlag{Name: name, Bool: f.Type.Kind() == reflect.Bool}
				switch f.Tag.Get("cfgpath") {
				case "path":
					af.Path = cliconfig.PathAlways
				case "command":
					af.Path = cliconfig.PathIfSlash
				}
				if name == "config" {
					af.Path = cliconfig.PathAlways
				}
				argFlags[name] = af
			}
		}
		walk(reflect.TypeOf(Flags{}))
	})
	return argFlags
}

// ScanArgs splits a run/check argument list into options and positional
// arguments the way the kong grammar does: a value-taking option consumes
// the next argument even if it starts with a hyphen, bool options take a
// value only as --flag=value, and everything after "--" is positional.
// Unknown and short options are errors.
func ScanArgs(args []string) ([]ArgToken, error) {
	flags := ArgFlags()
	var out []ArgToken
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			for _, p := range args[i+1:] {
				out = append(out, ArgToken{Value: p, HasValue: true, Path: cliconfig.PathAlways})
			}
			return out, nil
		case strings.HasPrefix(a, "--"):
			name, value, inline := strings.Cut(a[2:], "=")
			f, ok := flags[name]
			if !ok {
				return nil, fmt.Errorf("unknown option --%s", name)
			}
			tok := ArgToken{Flag: name, Value: value, HasValue: inline, Inline: inline, Path: f.Path}
			if !inline && !f.Bool {
				if i+1 >= len(args) {
					return nil, fmt.Errorf("--%s: expected a value", name)
				}
				i++
				tok.Value, tok.HasValue = args[i], true
			}
			out = append(out, tok)
		case strings.HasPrefix(a, "-") && a != "-":
			return nil, fmt.Errorf("short option %s is not supported here; use the long form", a)
		default:
			out = append(out, ArgToken{Value: a, HasValue: true, Path: cliconfig.PathAlways})
		}
	}
	return out, nil
}

// FormatArgs is the inverse of ScanArgs. Positional arguments that start
// with a hyphen are placed after "--".
func FormatArgs(tokens []ArgToken) []string {
	var out, tail []string
	for _, t := range tokens {
		switch {
		case t.Flag == "":
			if strings.HasPrefix(t.Value, "-") || len(tail) > 0 {
				tail = append(tail, t.Value)
			} else {
				out = append(out, t.Value)
			}
		case t.Inline:
			out = append(out, "--"+t.Flag+"="+t.Value)
		case t.HasValue:
			out = append(out, "--"+t.Flag, t.Value)
		default:
			out = append(out, "--"+t.Flag)
		}
	}
	if len(tail) > 0 {
		out = append(append(out, "--"), tail...)
	}
	return out
}

// ResolvePath resolves a path-valued option against base the way
// configuration files resolve theirs: "~" and "~/..." expand to the home
// directory, absolute paths are kept, and a PathIfSlash value without a
// slash (a bare command name) is kept. An empty value stays empty.
func ResolvePath(kind cliconfig.PathKind, value, base string) string {
	if value == "" || kind == cliconfig.NotPath {
		return value
	}
	if kind == cliconfig.PathIfSlash && !strings.Contains(value, "/") {
		return value
	}
	if value == "~" || strings.HasPrefix(value, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, value[1:])
		}
		return value
	}
	if filepath.IsAbs(value) {
		return value
	}
	if abs, err := filepath.Abs(base); err == nil {
		base = abs
	}
	return filepath.Join(base, value)
}

// ResolveArgPaths returns a copy of args in which the values of path-typed
// options (cfgpath:"path", cfgpath:"command" with a slash, and --config)
// and the positional image are resolved against base with ResolvePath.
func ResolveArgPaths(args []string, base string) ([]string, error) {
	tokens, err := ScanArgs(args)
	if err != nil {
		return nil, err
	}
	for i := range tokens {
		if tokens[i].HasValue {
			tokens[i].Value = ResolvePath(tokens[i].Path, tokens[i].Value, base)
		}
	}
	return FormatArgs(tokens), nil
}
