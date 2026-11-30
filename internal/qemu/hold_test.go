// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"context"
	"strings"
	"testing"

	"pouf/internal/network"
)

func holdConfig(t *testing.T, mutate func(*Config)) Config {
	t.Helper()
	cfg := Config{Arch: "amd64", Boot: "bios", Accel: "tcg", Metadata: "ec2", Profile: "ec2", MemoryMiB: 1024, CPUs: 2, Network: "isolated"}
	if mutate != nil {
		mutate(&cfg)
	}
	cfg, err := cfg.Normalize()
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestValidateHold(t *testing.T) {
	hold := func(context.Context, HeldGuest) error { return nil }
	cases := []struct {
		name string
		opts RunOptions
		cfg  Config
		want string
	}{
		{"no hold, no verification", RunOptions{}, holdConfig(t, nil), ""},
		{"hold with provisioning verification", RunOptions{Hold: hold}, holdConfig(t, func(c *Config) { c.VerifyProvisioning, c.SSHUser = true, "debian" }), ""},
		{"hold with reboot verification", RunOptions{Hold: hold}, holdConfig(t, func(c *Config) { c.VerifyReboot, c.SSHUser = true, "debian" }), ""},
		{"hold without verification", RunOptions{Hold: hold}, holdConfig(t, nil), "requires provisioning verification"},
		{"hold with reprovisioning", RunOptions{Hold: hold}, holdConfig(t, func(c *Config) { c.VerifyReprovisioning, c.SSHUser = true, "debian" }), "cannot be combined"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateHold(tc.opts, tc.cfg)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("validateHold = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestRunRejectsHoldWithoutVerification(t *testing.T) {
	_, err := Run(context.Background(), RunOptions{
		Config:     Config{Arch: "amd64", Boot: "bios", Accel: "tcg", Metadata: "ec2", Profile: "ec2", MemoryMiB: 1024, CPUs: 2, Network: "isolated"},
		OutputRoot: t.TempDir(),
		Hold:       func(context.Context, HeldGuest) error { return nil },
	})
	if err == nil || !strings.Contains(err.Error(), "requires provisioning verification") {
		t.Fatalf("Run = %v", err)
	}
}

func TestHeldGuestAccessors(t *testing.T) {
	snap := network.Snapshot{GuestIP: "10.0.0.5", Overlay: "lab"}
	var got HeldGuest
	hook := holdVerified(func(_ context.Context, g HeldGuest) error { got = g; return nil }, "/run/dir", snap)
	if err := hook(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if got.Directory() != "/run/dir" || got.Serial() != "/run/dir/serial.log" || got.Network().GuestIP != "10.0.0.5" || got.SSH() != nil {
		t.Fatalf("held guest %+v", got)
	}
}
