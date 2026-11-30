// SPDX-License-Identifier: MIT OR Apache-2.0

package msvmcli

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pouf/internal/clikit"
)

func parse(t *testing.T, args ...string) (*Command, error) {
	t.Helper()
	var c Command
	k, err := clikit.New(&c, &bytes.Buffer{}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = clikit.Parse(k, args)
	return &c, err
}

func TestCommandBindsFlags(t *testing.T) {
	c, err := parse(t, "--image", "a.img", "--firmware=fw.fd", "--expect-serial", "login:", "--cpus", "4", "--memory-mib=1024",
		"--timeout", "90s", "--serial-send-delay=2s", "--verify-provisioning", "--time-sync",
		"--assert-command", "echo a,b", "--assert-command", "-x", "--serial-send", "a,b c", "--serial-send-after", "p")
	if err != nil {
		t.Fatal(err)
	}
	if c.Image != "a.img" || c.Firmware != "fw.fd" || c.ExpectSerial != "login:" || c.CPUs != 4 || c.MemoryMiB != 1024 ||
		c.Timeout != 90*time.Second || c.SerialSendDelay != 2*time.Second || !c.VerifyProvisioning || !c.TimeSync ||
		c.SerialSend != "a,b c" || c.SerialSendAfter != "p" {
		t.Fatalf("%+v", c)
	}
	if len(c.AssertCommand) != 2 || c.AssertCommand[0] != "echo a,b" || c.AssertCommand[1] != "-x" {
		t.Fatalf("assert commands %q", c.AssertCommand)
	}
}

func TestCommandDefaults(t *testing.T) {
	c, err := parse(t)
	if err != nil {
		t.Fatal(err)
	}
	if c.CPUs != 1 || c.MemoryMiB != 768 || c.Timeout != 5*time.Minute || c.SSHUser != "pouf" || c.VerifyProvisioning {
		t.Fatalf("%+v", c)
	}
}

func TestCommandBoolValues(t *testing.T) {
	c, err := parse(t, "--time-sync=false", "--verify-shutdown=true")
	if err != nil || c.TimeSync || !c.VerifyShutdown {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestCommandParseErrors(t *testing.T) {
	for _, args := range [][]string{{"--bogus"}, {"--cpus", "x"}, {"--timeout", "soon"}, {"stray"}, {"--image"}} {
		if _, err := parse(t, args...); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}

func TestRunHelpAndErrors(t *testing.T) {
	var out, errw bytes.Buffer
	if err := Run(context.Background(), []string{"--help"}, &out, &errw); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"--image", "--firmware", "--released-firmware-compat", "--serial-send-delay", "--verify-kvp-exchange", "--assert-command", "--timeout"} {
		if !strings.Contains(out.String(), name) {
			t.Errorf("help lacks %s", name)
		}
	}
	for _, args := range [][]string{
		nil,
		{"--bogus"},
		{"--image", "i", "--firmware", "f"},
		{"--image", "i", "--firmware", "f", "--expect-serial", "x", "--assert-command", "true"},
		{"--image", "i", "--firmware", "f", "--expect-serial", "x", "--serial-send", "a"},
	} {
		if err := Run(context.Background(), args, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}

func TestRunReadsMSVMConfigSection(t *testing.T) {
	dir := t.TempDir()
	write := func(name, doc string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	run := func(cfg string) error {
		return Run(context.Background(), []string{"--no-user-config", "--config", cfg}, io.Discard, io.Discard)
	}
	// Sections of other pouf commands are accepted; msvm is checked strictly.
	if err := run(write("ok.toml", "[check]\nanything = 1\n[msvm]\ncpus = 2\n")); err == nil || !strings.Contains(err.Error(), "image, firmware") {
		t.Fatalf("valid config must reach validation of the merged values: %v", err)
	}
	if err := run(write("typed.toml", "[msvm]\ncpus = \"x\"\n")); err == nil || !strings.Contains(err.Error(), "typed.toml") || !strings.Contains(err.Error(), "msvm.cpus") {
		t.Fatalf("type error must name file and key: %v", err)
	}
	if err := run(write("key.toml", "[msvm]\nnope = 1\n")); err == nil || !strings.Contains(err.Error(), "msvm.nope") {
		t.Fatalf("unknown key: %v", err)
	}
	// A configured value is validated like a flag: verify-guest-network needs expect-serial.
	err := run(write("v.toml", "[msvm]\nimage = \"i\"\nfirmware = \"f\"\nverify-provisioning = false\nverify-guest-network = true\nexpect-serial = \"\"\n"))
	if err == nil {
		t.Fatal("want validation error")
	}
}

func TestCommandReproducibilityFlags(t *testing.T) {
	c, err := parse(t, "--seed", "lab 1", "--instance-id", "cd593f1f-b307-4477-bb4e-e9143c8892fb", "--clock=2030-01-01T00:00:00Z", "--image-sha256", strings.Repeat("AB", 32))
	if err != nil {
		t.Fatal(err)
	}
	if c.Seed != "lab 1" || c.InstanceID != "cd593f1f-b307-4477-bb4e-e9143c8892fb" || c.Clock != "2030-01-01T00:00:00Z" || c.ImageSHA256 != strings.Repeat("AB", 32) {
		t.Fatalf("%+v", c)
	}
	base := []string{"--image", "i", "--firmware", "f", "--expect-serial", "x"}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--seed", "a\tb"}, "--seed"},
		{[]string{"--instance-id", "CD593F1F-B307-4477-BB4E-E9143C8892FB"}, "Azure --instance-id"},
		{[]string{"--instance-id", "i-0123abcd"}, "Azure --instance-id"},
		{[]string{"--clock", "2030-01-01T00:00:00.5Z"}, "whole seconds"},
		{[]string{"--clock", "1969-12-31T23:59:59Z"}, "between 1970"},
		{[]string{"--image-sha256", "abc"}, "--image-sha256"},
	} {
		err := Run(context.Background(), append(append([]string{"--no-user-config"}, base...), tc.args...), io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: %v, want %q", tc.args, err, tc.want)
		}
	}
}

func TestRunReadsReproducibilityConfigKeys(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "r.toml")
	doc := "[msvm]\nimage = \"i\"\nfirmware = \"f\"\nexpect-serial = \"x\"\nseed = \"lab\"\ninstance-id = \"cd593f1f-b307-4477-bb4e-e9143c8892fb\"\nimage-sha256 = \"" + strings.Repeat("ab", 32) + "\"\nclock = \"not a time\"\n"
	if err := os.WriteFile(p, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	err := Run(context.Background(), []string{"--no-user-config", "--config", p}, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "--clock must be an RFC 3339 time") {
		t.Fatalf("configured clock must be validated: %v", err)
	}
}
