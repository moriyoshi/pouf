// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import "testing"

func TestGCEProfileSelectionAndVerificationConstraints(t *testing.T) {
	base := Config{Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1}
	for _, selectProfile := range []bool{false, true} {
		cfg := base
		if selectProfile {
			cfg.Profile = "gce"
		} else {
			cfg.Metadata = "gce"
		}
		cfg.VerifyProvisioning = true
		cfg.SSHUser = "debian"
		normal, err := cfg.Normalize()
		if err != nil || normal.Metadata != "gce" || normal.Profile != "gce" {
			t.Fatalf("GCE defaults: %+v %v", normal, err)
		}
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.Profile = "ec2" },
		func(c *Config) { c.Profile = "generic" },
		func(c *Config) { c.SSHUser = "" },
		func(c *Config) { c.SSHUser = "debian:root" },
		func(c *Config) { c.Network = "none" },
	} {
		cfg := base
		cfg.Metadata = "gce"
		cfg.VerifyProvisioning = true
		cfg.SSHUser = "debian"
		change(&cfg)
		if _, err := cfg.Normalize(); err == nil {
			t.Fatalf("invalid GCE config accepted: %+v", cfg)
		}
	}
	cfg := base
	cfg.Metadata = "gce"
	cfg.SSHUser = "debian"
	if _, err := cfg.Normalize(); err != nil {
		t.Fatalf("GCE manual SSH key delivery rejected: %v", err)
	}
	cfg.Profile = "generic"
	if normal, err := cfg.Normalize(); err != nil || normal.Profile != "generic" {
		t.Fatalf("GCE metadata without machine signals rejected: %v", err)
	}
}

func TestGCERebootVerification(t *testing.T) {
	cfg := Config{Profile: "gce", Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 1024, CPUs: 2, SSHUser: "debian", VerifyReboot: true}
	got, err := cfg.Normalize()
	if err != nil || !got.VerifyProvisioning || got.Metadata != "gce" {
		t.Fatalf("GCE reboot configuration: %+v, %v", got, err)
	}
	got.VerifyStartupScript = true
	if _, err := got.Normalize(); err != nil {
		t.Fatalf("rejected combined GCE reboot and startup-script verification: %v", err)
	}
}

func TestGCEReprovisioningVerification(t *testing.T) {
	cfg := Config{Profile: "gce", Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 1024, CPUs: 2, SSHUser: "debian", VerifyReprovisioning: true}
	got, err := cfg.Normalize()
	if err != nil || !got.VerifyProvisioning || got.Metadata != "gce" {
		t.Fatalf("GCE reprovisioning configuration: %+v, %v", got, err)
	}
	got.VerifyStartupScript = true
	if _, err := got.Normalize(); err == nil {
		t.Fatal("accepted combined GCE reprovisioning and startup-script verification")
	}
}

func TestStartupVerificationRequiresGCEAndEnablesProvisioning(t *testing.T) {
	cfg := Config{Profile: "gce", Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1, SSHUser: "debian", VerifyStartupScript: true}
	normal, err := cfg.Normalize()
	if err != nil || !normal.VerifyProvisioning {
		t.Fatalf("startup normalization: %+v %v", normal, err)
	}
	for _, profile := range []string{"ec2", "generic"} {
		bad := cfg
		bad.Profile = profile
		if _, err := bad.Normalize(); err == nil {
			t.Fatal("non-GCE startup verification accepted")
		}
	}
	cfg.SSHUser = ""
	if _, err := cfg.Normalize(); err == nil {
		t.Fatal("startup verification without SSH account accepted")
	}
}

func TestNativeAgentVerificationSelectsAnIndependentPath(t *testing.T) {
	base := Config{Profile: "gce", Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1, SSHUser: "nativeuser", VerifyGuestAgent: true}
	for _, startup := range []bool{false, true} {
		cfg := base
		cfg.VerifyStartupScript = startup
		normal, err := cfg.Normalize()
		if err != nil || normal.VerifyProvisioning || !normal.VerificationEnabled() {
			t.Fatalf("native path: %+v %v", normal, err)
		}
		cfg.VerifyReboot = true
		normal, err = cfg.Normalize()
		if err != nil || normal.VerifyProvisioning || !normal.VerifyReboot {
			t.Fatalf("native reboot path: %+v %v", normal, err)
		}
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.VerifyProvisioning = true },
		func(c *Config) { c.Profile = "ec2" },
		func(c *Config) { c.Profile = "generic" },
		func(c *Config) { c.Network = "none" },
		func(c *Config) { c.Metadata = "none" },
		func(c *Config) { c.SSHUser = "" },
		func(c *Config) { c.VerifyReprovisioning = true },
	} {
		cfg := base
		change(&cfg)
		if _, err := cfg.Normalize(); err == nil {
			t.Fatalf("invalid native config accepted: %+v", cfg)
		}
	}
}
