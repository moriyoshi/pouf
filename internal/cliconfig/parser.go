// SPDX-License-Identifier: MIT OR Apache-2.0

package cliconfig

import (
	"io"
	"reflect"
	"strings"
	"time"

	"github.com/alecthomas/kong"

	"pouf/internal/clikit"
)

// Flags are the options every configurable command accepts to select
// configuration files. They are not themselves configurable keys.
type Flags struct {
	Config       clikit.List `name:"config" placeholder:"FILE" help:"configuration file (TOML, YAML or JSON); repeatable, a later file overrides an earlier one"`
	NoUserConfig bool        `name:"no-user-config" help:"do not read the user configuration file"`
}

// Inputs are configuration choices made by a caller other than the command
// line, such as a cluster applying its own files to every instance.
type Inputs struct {
	// Files are read after the user file and before any --config of the
	// parsed arguments.
	Files        []string
	NoUserConfig bool
	// Profile is applied as if given by --profile, unless the arguments
	// carry their own --profile.
	Profile string
}

// Parser parses a kong grammar with configuration files folded in.
type Parser struct {
	// Schema lists the configurable options. When nil it is derived from the
	// grammar being parsed with Partial set.
	Schema *Schema
	// Prefix is the command name of the grammar root, for example "check"
	// or "network" ("" for the pouf root).
	Prefix string
	// UserDir returns the directory of the user file; nil means
	// DefaultUserDir.
	UserDir func() string
	Inputs  Inputs
}

// Parse parses args into root. A first pass over a throwaway copy of the
// grammar finds the selected command, --config, --no-user-config and
// --profile, because the profile changes which values the resolver supplies.
// The second pass parses into root with a resolver for the selected command.
// The Resolution is nil when the command is not configurable. When help or
// version output was printed instead, the context is nil.
func (p *Parser) Parse(root any, stdout, stderr io.Writer, args []string, opts ...kong.Option) (*kong.Context, *Resolution, error) {
	fresh := reflect.New(reflect.TypeOf(root).Elem()).Interface()
	k1, err := clikit.New(fresh, io.Discard, io.Discard, opts...)
	if err != nil {
		return nil, nil, err
	}
	kctx1, err := clikit.Parse(k1, args)
	if err != nil {
		return nil, nil, err
	}
	plain := func() (*kong.Context, *Resolution, error) {
		k, err := clikit.New(root, stdout, stderr, opts...)
		if err != nil {
			return nil, nil, err
		}
		kctx, err := clikit.Parse(k, args)
		return kctx, nil, err
	}
	if kctx1 == nil {
		return plain()
	}
	schema := p.Schema
	if schema == nil {
		schema = SchemaFromModel(kctx1.Model, p.Prefix, true)
	}
	command := p.commandName(kctx1)
	if _, ok := schema.Commands[command]; !ok {
		return plain()
	}
	files := append([]string(nil), p.Inputs.Files...)
	if f := lookupFlag(kctx1, "config"); f != nil {
		files = append(files, stringList(f.Target)...)
	}
	noUser := p.Inputs.NoUserConfig
	if f := lookupFlag(kctx1, "no-user-config"); f != nil && f.Target.Kind() == reflect.Bool && f.Target.Bool() {
		noUser = true
	}
	profile := p.Inputs.Profile
	if f := lookupFlag(kctx1, "profile"); f != nil && flagSet(kctx1, f) {
		profile = f.Target.String()
	}
	dir := DefaultUserDir
	if p.UserDir != nil {
		dir = p.UserDir
	}
	cfg, err := Load(schema, dir(), noUser, files)
	if err != nil {
		return nil, nil, err
	}
	res, err := cfg.Resolve(command, profile)
	if err != nil {
		return nil, nil, err
	}
	k2, err := clikit.New(root, stdout, stderr, append(append([]kong.Option(nil), opts...), kong.Resolvers(resolver{res}))...)
	if err != nil {
		return nil, nil, err
	}
	kctx, err := clikit.Parse(k2, args)
	if err != nil || kctx == nil {
		return kctx, res, err
	}
	// A user profile named on the command line is replaced by the preset at
	// the root of its chain, which is what the provider logic understands.
	if f := lookupFlag(kctx, "profile"); f != nil && res.Preset != "" && f.Target.Kind() == reflect.String {
		f.Target.SetString(res.Preset)
	}
	return kctx, res, nil
}

func (p *Parser) commandName(kctx *kong.Context) string {
	var names []string
	for _, path := range kctx.Path {
		if path.Command != nil && path.Command.Type == kong.CommandNode {
			names = append(names, path.Command.Name)
		}
	}
	if p.Prefix != "" {
		names = append([]string{p.Prefix}, names...)
	}
	return strings.Join(names, ".")
}

func lookupFlag(kctx *kong.Context, name string) *kong.Flag {
	for _, path := range kctx.Path {
		for _, f := range path.Flags {
			if f.Name == name {
				return f
			}
		}
	}
	return nil
}

// flagSet reports whether f was given on the command line.
func flagSet(kctx *kong.Context, f *kong.Flag) bool {
	for _, path := range kctx.Path {
		if path.Flag == f && !path.Resolved {
			return true
		}
	}
	return false
}

func stringList(v reflect.Value) []string {
	if v.Kind() != reflect.Slice {
		return nil
	}
	out := make([]string, v.Len())
	for i := range out {
		out[i] = v.Index(i).String()
	}
	return out
}

// resolver supplies configured values for flags the command line left unset.
type resolver struct{ res *Resolution }

func (resolver) Validate(*kong.Application) error { return nil }

func (r resolver) Resolve(_ *kong.Context, _ *kong.Path, flag *kong.Flag) (any, error) {
	o, ok := r.res.get(flag.Name)
	if !ok || o.Source == SourceDefault {
		return nil, nil
	}
	if o.Name == "profile" && r.res.Preset != "" {
		return r.res.Preset, nil
	}
	return token(o.Value), nil
}

// Record is the reproducibility record of a run: the files read, the profile
// chain and the effective values that differ from the built-in defaults.
type Record struct {
	ConfigFiles  []FileRef
	ProfileChain []string
	Options      map[string]any
}

// Record summarizes the parse of kctx under res. File contents of options
// such as --ssh-key are never read; only their paths appear.
func (r *Resolution) Record(kctx *kong.Context) *Record {
	rec := &Record{ConfigFiles: append([]FileRef(nil), r.Files...), ProfileChain: append([]string(nil), r.Chain...), Options: map[string]any{}}
	for _, o := range r.schema.Commands[r.Command] {
		f := lookupFlag(kctx, o.Name)
		if f == nil {
			continue
		}
		v := targetValue(o.Kind, f.Target)
		if !equalValue(v, o.Default) {
			rec.Options[o.Name] = v
		}
	}
	return rec
}

func targetValue(k Kind, t reflect.Value) any {
	switch k {
	case KindBool:
		return t.Bool()
	case KindInt:
		if t.CanInt() {
			return t.Int()
		}
		return int64(t.Uint())
	case KindDuration:
		return time.Duration(t.Int()).String()
	case KindList:
		return stringList(t)
	}
	return t.String()
}
