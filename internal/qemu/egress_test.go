// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pouf/internal/network"
)

func egressBase() Config {
	return Config{Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1}
}

func TestNormalizeEgressAccepted(t *testing.T) {
	for _, tc := range []struct {
		name string
		mod  func(*Config)
	}{
		{"default", func(*Config) {}},
		{"denied", func(c *Config) { c.Egress = "denied" }},
		{"public", func(c *Config) { c.Egress = "public" }},
		{"allow and dns", func(c *Config) {
			c.Egress, c.EgressAllow, c.EgressDNS = "public", []string{"10.1.0.0/16"}, []string{"1.1.1.1", "9.9.9.9:5353"}
		}},
	} {
		c := egressBase()
		tc.mod(&c)
		if _, err := c.Normalize(); err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

func TestNormalizeEgressRejected(t *testing.T) {
	for _, tc := range []struct {
		name string
		mod  func(*Config)
		want string
	}{
		{"unknown value", func(c *Config) { c.Egress = "open" }, "--egress must be denied or public"},
		{"allow without public", func(c *Config) { c.EgressAllow = []string{"10.1.0.0/16"} }, "require --egress public"},
		{"dns without public", func(c *Config) { c.Egress, c.EgressDNS = "denied", []string{"1.1.1.1"} }, "require --egress public"},
		{"none network", func(c *Config) { c.Egress, c.Network = "public", "none" }, "not --network none"},
		{"bad cidr", func(c *Config) { c.Egress, c.EgressAllow = "public", []string{"10.1.0.0"} }, "must be a CIDR"},
		{"ipv6 cidr", func(c *Config) { c.Egress, c.EgressAllow = "public", []string{"fd00::/8"} }, "IPv4"},
		{"never-allowed cidr", func(c *Config) { c.Egress, c.EgressAllow = "public", []string{"169.254.0.0/16"} }, "never-allowed"},
		{"bad dns", func(c *Config) { c.Egress, c.EgressDNS = "public", []string{"not-an-address"} }, "ADDR or ADDR:PORT"},
		{"bad dns port", func(c *Config) { c.Egress, c.EgressDNS = "public", []string{"1.1.1.1:0"} }, "ADDR or ADDR:PORT"},
		{"overlay public", func(c *Config) {
			c.Network, c.InstanceName, c.Egress = "overlay:lab", "web-1", "public"
		}, "egress is set by the overlay"},
		{"overlay allow", func(c *Config) {
			c.Network, c.InstanceName, c.EgressAllow = "overlay:lab", "web-1", []string{"10.1.0.0/16"}
		}, "egress is set by the overlay"},
	} {
		c := egressBase()
		tc.mod(&c)
		_, err := c.Normalize()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
	// An explicit denied on an overlay is the default and stays accepted.
	c := egressBase()
	c.Network, c.InstanceName, c.Egress = "overlay:lab", "web-1", "denied"
	if _, err := c.Normalize(); err != nil {
		t.Errorf("overlay with --egress denied: %v", err)
	}
}

func TestOpenEgressBuildsEngineConfig(t *testing.T) {
	dir := t.TempDir()
	cfg := egressBase()
	cfg.Egress, cfg.EgressAllow, cfg.EgressDNS = "public", []string{"10.1.5.0/24"}, []string{"1.1.1.1", "9.9.9.9:5353"}
	ec, f, err := openEgress(cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if len(ec.Allow) != 1 || ec.Allow[0] != netip.MustParsePrefix("10.1.5.0/24") {
		t.Errorf("allow = %v", ec.Allow)
	}
	if len(ec.DNS) != 2 || ec.DNS[0] != netip.MustParseAddrPort("1.1.1.1:53") || ec.DNS[1] != netip.MustParseAddrPort("9.9.9.9:5353") {
		t.Errorf("dns = %v", ec.DNS)
	}
	if ec.Trace != f {
		t.Error("trace is not the egress.jsonl file")
	}
	fi, err := os.Stat(filepath.Join(dir, "egress.jsonl"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("trace file: %v %v", fi, err)
	}
	if _, _, err := openEgress(cfg, dir); err == nil {
		t.Error("second open of the trace file must fail (O_EXCL)")
	}
	if got := ec.Label(); got != "public+allow:10.1.5.0/24" {
		t.Errorf("label = %q", got)
	}
}

func TestNetworkServicesDetailTexts(t *testing.T) {
	denied := network.Snapshot{Egress: "denied"}
	if got, want := networkServicesDetail("", denied, false, 0), "Isolated DHCP and local DNS started; host/internet egress is denied. Guest connectivity is not inferred from service startup."; got != want {
		t.Errorf("isolated denied:\n got %q\nwant %q", got, want)
	}
	joined := `Joined overlay "lab" as web-1 (10.0.2.5, 52:54:00:00:00:05)`
	if got, want := networkServicesDetail(joined, denied, false, 0), `Joined overlay "lab" as web-1 (10.0.2.5, 52:54:00:00:00:05); host/internet egress is denied. Guest connectivity is not inferred from service startup.`; got != want {
		t.Errorf("overlay denied:\n got %q\nwant %q", got, want)
	}
	// An empty label (older daemon) is treated as denied.
	if got := networkServicesDetail("", network.Snapshot{}, false, 0); !strings.Contains(got, "egress is denied") {
		t.Errorf("empty label: %q", got)
	}
	on := network.Snapshot{Egress: "public+allow:10.1.0.0/16", EgressTCPConnections: 3, EgressUDPFlows: 2, EgressDenied: 1}
	got := networkServicesDetail("", on, true, 4)
	for _, w := range []string{"public+allow:10.1.0.0/16", "not hermetic", "3 TCP connections", "2 UDP flows", "1 denied", "egress.jsonl", "4 trace records dropped"} {
		if !strings.Contains(got, w) {
			t.Errorf("enabled detail %q lacks %q", got, w)
		}
	}
	if d := networkServicesDetail("", on, true, 0); strings.Contains(d, "dropped") {
		t.Errorf("no drops expected: %q", d)
	}
	if d := egressDetail(on, false, 0); !strings.Contains(d, "kept by the overlay") || !strings.Contains(d, "3 TCP connections") {
		t.Errorf("egress detail %q", d)
	}
}
