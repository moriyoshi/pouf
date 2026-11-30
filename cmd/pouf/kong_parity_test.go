// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"bytes"
	"context"
	"reflect"
	"strings"
	"testing"
	"time"
)

func mustParse(t *testing.T, command string, args ...string) *vmInvocation {
	t.Helper()
	inv, err := parseVMArgs(command, args, &bytes.Buffer{})
	if err != nil || inv == nil {
		t.Fatalf("parseVMArgs(%v) = %v, %v", args, inv, err)
	}
	return inv
}

func TestKongRunBindsConfig(t *testing.T) {
	inv := mustParse(t, "run", "--arch", "amd64", "--boot=bios", "--accel", "tcg", "--memory", "2048", "--cpus=4",
		"--timeout", "90s", "--output", "/out", "--ssh-port", "2222", "--network-mtu", "1400",
		"--qemu-binary=/usr/bin/qemu", "disk.raw")
	cfg := inv.Opts.Config
	if cfg.Arch != "amd64" || cfg.Boot != "bios" || cfg.Accel != "tcg" || cfg.MemoryMiB != 2048 || cfg.CPUs != 4 ||
		cfg.SSHPort != 2222 || cfg.NetworkMTU != 1400 || cfg.QEMUBinary != "/usr/bin/qemu" || cfg.Network != "isolated" {
		t.Fatalf("config %+v", cfg)
	}
	if inv.Timeout != 90*time.Second || inv.Opts.OutputRoot != "/out" || inv.Image != "disk.raw" {
		t.Fatalf("invocation %+v", inv)
	}
}

func TestKongDefaults(t *testing.T) {
	inv := mustParse(t, "run", "--arch", "amd64", "disk.raw")
	if inv.Timeout != time.Minute || inv.Opts.OutputRoot != ".pouf/runs" || inv.Opts.Config.MemoryMiB != 1024 || inv.Opts.Config.CPUs != 2 {
		t.Fatalf("defaults %+v", inv)
	}
	if !inv.Opts.Metadata.RequireToken {
		t.Fatal("require-token must default to true")
	}
}

func TestKongRequireTokenBool(t *testing.T) {
	for _, tc := range []struct {
		arg  string
		want bool
	}{{"--require-token=false", false}, {"--require-token=true", true}, {"--require-token", true}} {
		inv := mustParse(t, "run", "--arch", "amd64", tc.arg, "disk.raw")
		if inv.Opts.Metadata.RequireToken != tc.want {
			t.Errorf("%s: got %v", tc.arg, inv.Opts.Metadata.RequireToken)
		}
	}
	inv := mustParse(t, "run", "--arch", "amd64", "--require-token=false", "--ssh", "--verify-guest-network", "--expect-serial", "x", "disk.raw")
	if inv.Opts.Metadata.RequireToken || !inv.Opts.Config.SSH || !inv.Opts.Config.VerifyGuestNetwork {
		t.Fatalf("bool flags %+v", inv.Opts)
	}
}

func TestKongRepeatableFlagsAreVerbatim(t *testing.T) {
	inv := mustParse(t, "check", "--arch", "amd64", "--expect-serial", "login:", "--verify-provisioning", "--ssh-user", "u",
		"--assert-command", "echo a,b", "--assert-command", `printf "x y"`,
		"--serial-send-after", "login: ", "--serial-send", "root,\"quoted\" \r",
		"--serial-send-after", "Password", "--serial-send", "-leading,dash",
		"disk.raw")
	if want := []string{"echo a,b", `printf "x y"`}; !reflect.DeepEqual(inv.Opts.AssertCommands, want) {
		t.Fatalf("assert commands %q", inv.Opts.AssertCommands)
	}
	steps := inv.Opts.SerialSteps
	if len(steps) != 2 || steps[0].Trigger != "login: " || steps[0].Input != "root,\"quoted\" \r" || steps[1].Trigger != "Password" || steps[1].Input != "-leading,dash" {
		t.Fatalf("serial steps %q", steps)
	}
}

func TestKongReprovisionFlags(t *testing.T) {
	inv := mustParse(t, "check", "--arch", "amd64", "--profile", "ec2", "--verify-reprovisioning", "--ssh-user", "u",
		"--assert-reprovision-command", "a,b", "--assert-reprovision-command", "c", "disk.raw")
	if want := []string{"a,b", "c"}; !reflect.DeepEqual(inv.Opts.ReprovisionCommands, want) {
		t.Fatalf("reprovision commands %q", inv.Opts.ReprovisionCommands)
	}
}

func TestKongEmptyAssertionRejected(t *testing.T) {
	_, err := parseVMArgs("check", []string{"--verify-provisioning", "--assert-command", " ", "x.raw"}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "guest assertion must not be empty") {
		t.Fatalf("got %v", err)
	}
}

func TestKongOverlayNetwork(t *testing.T) {
	inv := mustParse(t, "check", "--arch", "amd64", "--network", "overlay:lab", "--instance-name", "web", "--expect-serial", "ok", "disk.raw")
	cfg := inv.Opts.Config
	if cfg.Network != "overlay" || cfg.Overlay != "lab" || cfg.InstanceName != "web" {
		t.Fatalf("overlay config %+v", cfg)
	}
}

func TestKongExpectSerialAndPositional(t *testing.T) {
	inv := mustParse(t, "check", "--arch", "amd64", "--expect-serial", `ready,\d+`, "/path/with,comma.raw")
	if inv.Opts.ExpectSerial == nil || !inv.Opts.ExpectSerial.MatchString("ready,42") || inv.Image != "/path/with,comma.raw" {
		t.Fatalf("expect/image %+v", inv)
	}
	if _, err := parseVMArgs("check", []string{"--expect-serial", "x", "a.raw", "b.raw"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "usage: pouf check") {
		t.Fatalf("extra image: %v", err)
	}
	if _, err := parseVMArgs("run", nil, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "usage: pouf run") {
		t.Fatalf("missing image: %v", err)
	}
}

func TestKongNegativeAndHyphenValues(t *testing.T) {
	// The flag package took the next argument as the value even if it began
	// with a hyphen; negative numbers reach the semantic validation.
	_, err := parseVMArgs("run", []string{"--arch", "amd64", "--ssh-port", "-1", "x.raw"}, &bytes.Buffer{})
	if err == nil || strings.Contains(err.Error(), "expected") {
		t.Fatalf("negative port: %v", err)
	}
	_, err = parseVMArgs("run", []string{"--timeout", "-5s", "x.raw"}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "timeout must be positive") {
		t.Fatalf("negative timeout: %v", err)
	}
}

func TestKongParseErrorsDoNotExit(t *testing.T) {
	for _, args := range [][]string{
		{"check", "--no-such-flag", "x"},
		{"check", "--timeout"},
		{"check", "--timeout", "soon", "x"},
		{"check", "--memory", "lots", "x"},
		{"check", "-timeout", "1s", "x"},
		{"inspect", "--bogus"},
		{"network", "up", "--mtu", "x"},
		{"network", "bogus"},
		{"metadata"},
		{"metadata", "ec2", "--nope"},
		{"metadata", "update", "--socket", "s"},
		{"msvm", "--nope"},
		{"msvm-x64", "--nope"},
		{"cluster"},
		{"bogus"},
		{},
	} {
		var out, errw bytes.Buffer
		err := run(context.Background(), args, &out, &errw)
		if len(args) == 0 {
			if err != nil || out.Len() == 0 {
				t.Errorf("no args: %v", err)
			}
			continue
		}
		if err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}

func TestKongEveryCommandHelp(t *testing.T) {
	cases := []struct {
		args []string
		want []string
	}{
		{[]string{"inspect", "--help"}, []string{"--timeout", "inspection deadline"}},
		{[]string{"run", "--help"}, []string{"--qemu-binary", "--network", "--serial-send", "--require-token", "--timeout"}},
		{[]string{"check", "-h"}, []string{"--expect-serial", "--verify-provisioning", "--assert-command"}},
		{[]string{"msvm", "--help"}, []string{"--firmware", "--released-firmware-compat", "--serial-send-delay"}},
		{[]string{"msvm-x64", "--help"}, []string{"--bundle", "--nvme-boot", "--assert-reprovision-command"}},
		{[]string{"metadata", "--help"}, []string{"ec2", "gce", "update"}},
		{[]string{"metadata", "ec2", "--help"}, []string{"--listen", "--require-token", "--private-ip"}},
		{[]string{"metadata", "gce", "--help"}, []string{"--control-socket", "--project-id", "--startup-script"}},
		{[]string{"metadata", "update", "--help"}, []string{"--socket", "--file", "--timeout"}},
		{[]string{"cluster", "--help"}, []string{"--timeout", "spec"}},
		{[]string{"network", "--help"}, []string{"up", "ls", "down"}},
		{[]string{"network", "up", "--help"}, []string{"--name", "--provider", "--mtu"}},
		{[]string{"network", "ls", "--help"}, []string{"ls"}},
		{[]string{"network", "down", "--help"}, []string{"name"}},
		{[]string{"--help"}, []string{"inspect", "check", "msvm-x64", "metadata", "cluster", "network", "EC2 provisioning checks are optional"}},
		{[]string{"help"}, []string{"inspect", "network"}},
		{[]string{"help", "check"}, []string{"--expect-serial"}},
		{[]string{"version"}, []string{"pouf dev"}},
		{[]string{"--version"}, []string{"pouf dev"}},
	}
	for _, tc := range cases {
		var out, errw bytes.Buffer
		if err := run(context.Background(), tc.args, &out, &errw); err != nil {
			t.Errorf("%v: %v", tc.args, err)
			continue
		}
		for _, want := range tc.want {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%v: help lacks %q:\n%s", tc.args, want, out.String())
			}
		}
	}
}

func TestKongHelpViaParseVMArgs(t *testing.T) {
	var errw bytes.Buffer
	inv, err := parseVMArgs("check", []string{"--help"}, &errw)
	if inv != nil || err != nil || !strings.Contains(errw.String(), "--expect-serial") {
		t.Fatalf("%v %v %q", inv, err, errw.String())
	}
}

func TestKongMetadataEC2ExtraArgument(t *testing.T) {
	if err := run(context.Background(), []string{"metadata", "ec2", "stray"}, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
		t.Fatal("stray argument accepted")
	}
}
