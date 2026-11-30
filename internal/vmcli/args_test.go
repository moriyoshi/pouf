// SPDX-License-Identifier: MIT OR Apache-2.0

package vmcli

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"pouf/internal/cliconfig"
)

func TestArgFlagsFromTags(t *testing.T) {
	flags := ArgFlags()
	for name, want := range map[string]ArgFlag{
		"user-data":      {Name: "user-data", Path: cliconfig.PathAlways},
		"qemu-binary":    {Name: "qemu-binary", Path: cliconfig.PathIfSlash},
		"ssh":            {Name: "ssh", Bool: true},
		"expect-serial":  {Name: "expect-serial"},
		"config":         {Name: "config", Path: cliconfig.PathAlways},
		"no-user-config": {Name: "no-user-config", Bool: true},
		"timeout":        {Name: "timeout"},
	} {
		if got := flags[name]; got != want {
			t.Errorf("%s: got %+v, want %+v", name, got, want)
		}
	}
	if _, ok := flags["image"]; ok {
		t.Error("the positional image must not be an option")
	}
}

func TestScanArgs(t *testing.T) {
	toks, err := ScanArgs([]string{"--ssh", "--serial-send", "-leading", "--memory=2048", "--require-token=false", "disk.img", "--", "-odd"})
	if err != nil {
		t.Fatal(err)
	}
	want := []ArgToken{
		{Flag: "ssh"},
		{Flag: "serial-send", Value: "-leading", HasValue: true},
		{Flag: "memory", Value: "2048", HasValue: true, Inline: true},
		{Flag: "require-token", Value: "false", HasValue: true, Inline: true},
		{Value: "disk.img", HasValue: true, Path: cliconfig.PathAlways},
		{Value: "-odd", HasValue: true, Path: cliconfig.PathAlways},
	}
	if !reflect.DeepEqual(toks, want) {
		t.Fatalf("tokens\n%+v\nwant\n%+v", toks, want)
	}
	if got := FormatArgs(toks); !reflect.DeepEqual(got, []string{"--ssh", "--serial-send", "-leading", "--memory=2048", "--require-token=false", "disk.img", "--", "-odd"}) {
		t.Fatalf("format %q", got)
	}
	for args, want := range map[string]string{
		"--bogus x":   "unknown option --bogus",
		"-t 1s":       "short option",
		"--user-data": "expected a value",
	} {
		if _, err := ScanArgs(strings.Fields(args)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", args, err, want)
		}
	}
}

func TestResolveArgPaths(t *testing.T) {
	base := t.TempDir()
	// Hermetic: the Bazel sandbox has no HOME.
	home := t.TempDir()
	t.Setenv("HOME", home)
	got, err := ResolveArgPaths([]string{
		"--user-data", "ud.yaml", "--firmware-code=fw/code.fd", "--qemu-binary", "qemu-system-x86_64",
		"--azure-arm64-tcg-plugin", "/abs/plugin.so", "--config", "c.toml", "--expect-serial", "a/b",
		"--reprovision-user-data", "~/r.yaml", "--qemu-binary=./bin/qemu", "images/disk.qcow2",
	}, base)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"--user-data", filepath.Join(base, "ud.yaml"), "--firmware-code=" + filepath.Join(base, "fw/code.fd"), "--qemu-binary", "qemu-system-x86_64",
		"--azure-arm64-tcg-plugin", "/abs/plugin.so", "--config", filepath.Join(base, "c.toml"), "--expect-serial", "a/b",
		"--reprovision-user-data", filepath.Join(home, "r.yaml"), "--qemu-binary=" + filepath.Join(base, "bin/qemu"), filepath.Join(base, "images/disk.qcow2"),
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
}
