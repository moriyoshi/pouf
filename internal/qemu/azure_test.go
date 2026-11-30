// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"strings"
	"testing"

	"pouf/internal/provider/azure"
	"pouf/internal/report"
)

func TestAzureFabricUsesLatestHealthState(t *testing.T) {
	for _, tc := range []struct {
		name   string
		fabric *report.AzureFabric
		want   report.Status
	}{
		{"missing", nil, report.Inconclusive},
		{"initializing", &report.AzureFabric{GoalStates: 1, NotReady: 1, LastState: "NotReady"}, report.Failed},
		{"recovered", &report.AzureFabric{GoalStates: 1, Ready: 1, NotReady: 1, LastState: "Ready"}, report.Passed},
		{"regressed", &report.AzureFabric{GoalStates: 1, Ready: 1, NotReady: 1, LastState: "NotReady"}, report.Failed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &report.Report{AzureFabric: tc.fabric}
			err := recordAzureFabricReadiness(r)
			if len(r.Checks) != 1 || r.Checks[0].Status != tc.want || (err == nil) != (tc.want == report.Passed) {
				t.Fatalf("check: %+v %v", r.Checks, err)
			}
		})
	}
}

func TestAzureProfileDefaultsAndConstraints(t *testing.T) {
	base := Config{Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1}
	for _, metadataFirst := range []bool{false, true} {
		cfg := base
		if metadataFirst {
			cfg.Metadata = "azure"
		} else {
			cfg.Profile = "azure"
		}
		cfg.VerifyProvisioning = true
		cfg.SSHUser = "debian"
		got, err := cfg.Normalize()
		if err != nil || got.Profile != "azure" || got.Metadata != "azure" {
			t.Fatalf("Azure defaults: %+v %v", got, err)
		}
		identity, err := azure.NewIdentity("12345678-1234-4234-8234-123456789abc")
		if err != nil {
			t.Fatal(err)
		}
		args := strings.Join(identity.Args(), " ")
		if !strings.Contains(args, "asset="+azure.ChassisAssetTag) || !strings.Contains(args, "manufacturer=Microsoft Corporation") || !strings.Contains(args, "product=Virtual Machine") || !strings.Contains(args, "version="+azure.ProductVersion) || identity.ProductVersion != azure.ProductVersion {
			t.Fatalf("missing Azure SMBIOS: %s", args)
		}
	}
	base.Profile = "azure"
	base.SSHUser = "debian"
	if _, err := base.Normalize(); err != nil {
		t.Fatalf("observation user rejected: %v", err)
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.VerifyProvisioning = true; c.SSHUser = "" },
		func(c *Config) { c.VerifyReprovisioning = true },
		func(c *Config) { c.VerifyReboot = true; c.VerifyVMBusHeartbeat = true; c.QEMUBinary = "qemu" },
		func(c *Config) { c.VerifyGuestAgent = true }, func(c *Config) { c.VerifyStartupScript = true },
		func(c *Config) { c.Metadata = "gce" },
		func(c *Config) { c.SSHUser = "bad;name" }, func(c *Config) { c.VerifyProvisioning = true; c.Network = "none" },
	} {
		cfg := base
		change(&cfg)
		if _, err := cfg.Normalize(); err == nil {
			t.Fatalf("unsupported Azure scenario accepted: %+v", cfg)
		}
	}
}

func TestAzureRebootNormalization(t *testing.T) {
	cfg, err := (Config{Profile: "azure", Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 1024, CPUs: 2, VerifyReboot: true, SSHUser: "debian"}).Normalize()
	if err != nil || !cfg.VerifyReboot || !cfg.VerifyProvisioning || cfg.Metadata != "azure" {
		t.Fatalf("Azure reboot normalization: %+v %v", cfg, err)
	}
}
