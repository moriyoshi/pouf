// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"context"
	"fmt"
	"regexp"

	"pouf/internal/report"
)

var nitroEBSOption = regexp.MustCompile(`(?m)^\s*x-pouf-ebs=<bool>(?:\s|$)`)
var nvmeModelOption = regexp.MustCompile(`(?m)^\s*model=<str>(?:\s|$)`)

// recordProviderTopology records combinations that can be useful locally but
// do not describe a supported provider machine. It does not prevent a boot.
func recordProviderTopology(cfg Config, r *report.Report) {
	// Azure NVMe disks require Generation 2 (UEFI) VMs:
	// https://learn.microsoft.com/en-us/azure/virtual-machines/nvme-overview
	if cfg.Profile == "azure" && (cfg.RootDevice == "nvme" || cfg.RootDevice == "azure-nvme") && cfg.Boot == "bios" {
		r.Add("azure-nvme-firmware", report.Unsupported, true,
			"Azure NVMe requires Generation 2 UEFI firmware; this BIOS boot is only a local generic-device diagnostic.")
	}
}

// checkProviderDevices checks advertised QEMU options before any guest is
// started. Capability advertisements are not proof of device fidelity or
// successful guest driver binding.
func checkProviderDevices(ctx context.Context, binary string, cfg Config, r *report.Report) error {
	nic := ""
	if cfg.Network != "none" {
		switch cfg.NetworkDevice {
		case "ena":
			nic = "pouf-ena-experimental"
		case "ena-vfio", "gvnic-vfio":
			nic = "vfio-user-pci"
		case "gvnic":
			nic = "pouf-gve-experimental"
		}
	}
	if nic == "" && cfg.RootDevice != "nitro-ebs-vfio" && cfg.RootDevice != "gce-nvme-vfio" && cfg.RootDevice != "nitro-ebs" && cfg.RootDevice != "azure-nvme" {
		return nil
	}
	queryFailed := func(name string, err error) error {
		r.Add("provider-device-capabilities", report.Inconclusive, true, "Could not query selected QEMU's "+name+" capabilities.")
		return fmt.Errorf("query provider device capabilities: %w", err)
	}
	missing := func(name string) error {
		detail := "Selected QEMU does not advertise required provider capability " + name + "."
		r.Add("provider-device-capabilities", report.Unsupported, true, detail)
		return fmt.Errorf("%s", detail)
	}
	if (cfg.RootDevice == "nitro-ebs-vfio" || cfg.RootDevice == "gce-nvme-vfio") && nic == "" {
		nic = "vfio-user-pci"
	}
	if nic != "" {
		output, err := queryBinary(ctx, binary, "-device", "help")
		if err != nil {
			return queryFailed("device", err)
		}
		found := false
		for _, match := range deviceName.FindAllSubmatch(output, -1) {
			if string(match[1]) == nic {
				found = true
				break
			}
		}
		if !found {
			return missing(nic)
		}
	}
	if (cfg.RootDevice == "nitro-ebs-vfio" || cfg.RootDevice == "gce-nvme-vfio") && nic != "vfio-user-pci" {
		output, err := queryBinary(ctx, binary, "-device", "help")
		if err != nil {
			return queryFailed("device", err)
		}
		found := false
		for _, match := range deviceName.FindAllSubmatch(output, -1) {
			if string(match[1]) == "vfio-user-pci" {
				found = true
				break
			}
		}
		if !found {
			return missing("vfio-user-pci")
		}
	}
	if cfg.RootDevice == "nitro-ebs" || cfg.RootDevice == "azure-nvme" {
		output, err := queryBinary(ctx, binary, "-device", "nvme,help")
		if err != nil {
			return queryFailed("NVMe", err)
		}
		if cfg.RootDevice == "nitro-ebs" && !nitroEBSOption.Match(output) {
			return missing("NVMe x-pouf-ebs")
		}
		if cfg.RootDevice == "azure-nvme" && !nvmeModelOption.Match(output) {
			return missing("NVMe model")
		}
	}
	r.Add("provider-device-capabilities", report.Passed, true, "Selected QEMU advertises the requested experimental devices; guest behavior is checked separately.")
	return nil
}
