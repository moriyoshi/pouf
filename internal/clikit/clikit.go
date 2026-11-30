// SPDX-License-Identifier: MIT OR Apache-2.0

// Package clikit configures github.com/alecthomas/kong so that command-line
// parsing never terminates the process: help and version output are written
// to the supplied writer and reported as a nil result, and parse failures are
// returned as errors.
package clikit

import (
	"errors"
	"fmt"
	"io"
	"reflect"
	"time"

	"github.com/alecthomas/kong"
)

// exited is the panic value used to unwind kong after it requested an exit
// (help or version output).
type exited struct{ code int }

// New builds a kong parser for the grammar struct root. Help text goes to
// stdout and kong never calls os.Exit. Parsers must be driven with Parse.
func New(root any, stdout, stderr io.Writer, opts ...kong.Option) (*kong.Kong, error) {
	base := []kong.Option{
		kong.Writers(stdout, stderr),
		kong.Exit(func(code int) { panic(exited{code}) }),
		// Match the flag package: a flag that takes a value consumes the next
		// argument even if it starts with a hyphen (for example --disk-size-mib -1).
		kong.WithHyphenPrefixedParameters(true),
		kong.ConfigureHelp(kong.HelpOptions{Compact: true}),
		// A trailing value-taking flag without a value is an error, as in the
		// flag package ("flag needs an argument").
		kong.KindMapper(reflect.String, kong.MapperFunc(func(ctx *kong.DecodeContext, target reflect.Value) error {
			if ctx.Scan.Peek().IsEOL() {
				return errors.New("expected a value")
			}
			t, err := ctx.Scan.PopValue("string")
			if err != nil {
				return err
			}
			target.SetString(fmt.Sprint(t.Value))
			return nil
		})),
		kong.TypeMapper(reflect.TypeOf(time.Duration(0)), kong.MapperFunc(func(ctx *kong.DecodeContext, target reflect.Value) error {
			if ctx.Scan.Peek().IsEOL() {
				return errors.New("expected a duration value")
			}
			t, err := ctx.Scan.PopValue("duration")
			if err != nil {
				return err
			}
			d, err := time.ParseDuration(fmt.Sprint(t.Value))
			if err != nil {
				return fmt.Errorf("expected a duration but got %q", fmt.Sprint(t.Value))
			}
			target.SetInt(int64(d))
			return nil
		})),
	}
	return kong.New(root, append(base, opts...)...)
}

// Parse parses args. When kong printed help or version output instead, it
// returns a nil context and a nil error.
func Parse(k *kong.Kong, args []string) (ctx *kong.Context, err error) {
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(exited); ok {
				ctx, err = nil, nil
				return
			}
			panic(r)
		}
	}()
	return k.Parse(args)
}

// List is a repeatable string flag. Each occurrence is taken verbatim: it is
// never split on separators and may begin with a hyphen, like the values of
// the standard flag package.
type List []string

// Decode implements kong.MapperValue.
func (l *List) Decode(ctx *kong.DecodeContext) error {
	t, err := ctx.Scan.PopValue("string")
	if err != nil {
		return err
	}
	switch v := t.Value.(type) {
	case string:
		*l = append(*l, v)
	case []string:
		// A configuration source supplies the whole list at once.
		*l = append(List(nil), v...)
	default:
		return fmt.Errorf("expected a string value but got %v", v)
	}
	return nil
}
