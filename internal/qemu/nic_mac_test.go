// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"strings"
	"testing"

	"pouf/internal/network"
)

// oneGuestNICAddr is the fixed one-guest GuestMAC as device-model bytes.
var oneGuestNICAddr = [6]byte{0x52, 0x54, 0x00, 0x12, 0x34, 0x56}

// overlayLeaseMAC is a non-default overlay lease MAC (slot 1).
const overlayLeaseMAC = "52:54:00:12:34:57"

func TestNICHardwareAddr(t *testing.T) {
	plain, err := (Config{Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1}).Normalize()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := nicHardwareAddr(plain.nicMAC()); err != nil || got != oneGuestNICAddr {
		t.Fatalf("one-guest NIC bytes: % x %v", got, err)
	}
	if got, err := nicHardwareAddr(network.GuestMAC); err != nil || got != oneGuestNICAddr {
		t.Fatalf("GuestMAC bytes: % x %v", got, err)
	}
	leased := plain
	leased.guestMAC = overlayLeaseMAC
	if got, err := nicHardwareAddr(leased.nicMAC()); err != nil || got != [6]byte{0x52, 0x54, 0x00, 0x12, 0x34, 0x57} {
		t.Fatalf("lease NIC bytes: % x %v", got, err)
	}
	for _, bad := range []string{"", "52:54:00:12:34", "53:54:00:12:34:56", "00:00:00:00:00:00", "52-54-00-12-34-56", "52:54:00:12:34:56,x", "52:54:00:12:34:56:00:00", "52:54:00:12:34:5A"} {
		if got, err := nicHardwareAddr(bad); err == nil {
			t.Errorf("accepted %q as % x", bad, got)
		}
	}
}

func TestAzureARM64TCGArgsNICMAC(t *testing.T) {
	c := Config{Arch: "arm64", Boot: "uefi", Accel: "tcg", CPUs: 1, MemoryMiB: 1024, Network: "isolated", RootDevice: "virtio", NetworkDevice: "virtio"}
	const oneGuestPlugin = "/tmp/plugin,guest=on,smccc11=on,kvp=on,disk=/tmp/disk,net=on,async-net=on"
	pluginArg := func(args []string) string {
		for i := 0; i+1 < len(args); i++ {
			if args[i] == "-plugin" {
				return args[i+1]
			}
		}
		t.Fatalf("no -plugin argument: %q", args)
		return ""
	}

	// One guest: the plugin argument is byte-for-byte the pre-overlay one,
	// so the plugin keeps its built-in 52:54:00:12:34:56 NetVSP MAC.
	args, err := azureARM64TCGArgs(c.Args("/tmp/boot", "/tmp/vars"), "/tmp/plugin", "/tmp/disk", "/tmp/install", c.nicMAC())
	if err != nil {
		t.Fatal(err)
	}
	if got := pluginArg(args); got != oneGuestPlugin {
		t.Fatalf("one-guest plugin argument: %q", got)
	}

	// Overlay lease: the generic NIC carrying the lease MAC is replaced and
	// the plugin is told to present that MAC.
	leased := c
	leased.guestMAC = overlayLeaseMAC
	args, err = azureARM64TCGArgs(leased.Args("/tmp/boot", "/tmp/vars"), "/tmp/plugin", "/tmp/disk", "/tmp/install", leased.nicMAC())
	if err != nil {
		t.Fatal(err)
	}
	if got := pluginArg(args); got != oneGuestPlugin+",mac="+overlayLeaseMAC {
		t.Fatalf("lease plugin argument: %q", got)
	}
	if joined := strings.Join(args, "\n"); strings.Contains(joined, "virtio-net-pci") || strings.Contains(joined, "stream,id=pouf-net") {
		t.Fatalf("generic network was not removed: %q", args)
	}

	// The MAC must be the one Args gave the generic NIC, and well formed.
	if _, err := azureARM64TCGArgs(leased.Args("/tmp/boot", "/tmp/vars"), "/tmp/plugin", "/tmp/disk", "/tmp/install", network.GuestMAC); err == nil {
		t.Fatal("accepted a MAC other than the generic NIC's")
	}
	for _, bad := range []string{"", overlayLeaseMAC + ",disk=/etc/shadow", "53:54:00:12:34:57"} {
		if _, err := azureARM64TCGArgs(leased.Args("/tmp/boot", "/tmp/vars"), "/tmp/plugin", "/tmp/disk", "/tmp/install", bad); err == nil {
			t.Errorf("accepted plugin MAC %q", bad)
		}
	}
}
