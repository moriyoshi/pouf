// SPDX-License-Identifier: MIT OR Apache-2.0

package network

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// EgressConfig enables policy-controlled egress for guest-initiated TCP and
// UDP flows; see "Egress" in docs/networking/overlay-design.md. A nil *EgressConfig means egress
// is denied, which is the default and keeps the network hermetic.
type EgressConfig struct {
	// Allow lists IPv4 CIDRs of otherwise denied private ranges that guests may
	// reach. It can never open the never-allow set (loopback, link-local,
	// WireServer, multicast, reserved, host interface addresses, the overlay
	// subnet). A CIDR lying entirely inside that set is rejected as a
	// configuration error; a wider one is accepted but never overrides it.
	Allow []netip.Prefix
	// DNS lists the upstream resolvers for names outside the local fixtures.
	// Empty means the nameservers of /etc/resolv.conf; if there are none,
	// forwarding is disabled and such names are REFUSED.
	DNS []netip.AddrPort
	// Trace, if set, receives one JSON line per flow at its end. The trace is
	// capped at 8 MiB; later records are counted as dropped. Payloads are never
	// recorded.
	Trace io.Writer

	// Test-only injection points.
	dialer      func(ctx context.Context, network, address string) (net.Conn, error)
	hostAddrs   func() ([]netip.Addr, error)
	resolvConf  string        // path; default /etc/resolv.conf
	udpIdle     time.Duration // default 60s
	dialTimeout time.Duration // default 10s
	dnsTimeout  time.Duration // per upstream and transport; default 3s
	maxTCP      int           // per attachment; default 256
	maxUDP      int           // per attachment; default 256
}

const (
	egressMaxTCP       = 256
	egressMaxUDP       = 256
	egressDialTimeout  = 10 * time.Second
	egressUDPIdle      = 60 * time.Second
	egressDNSTimeout   = 3 * time.Second
	egressTraceLimit   = 8 << 20
	egressMaxDNSUpstrm = 3
)

func mustPrefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }

// neverAllow is the set of destinations no policy may open, with the default
// overlay subnet. A fabric with a custom subnet uses neverAllowIn instead.
// Host interface addresses are added at dial time.
var neverAllow = neverAllowIn(legacySubnet)

type deniedRange struct {
	prefix netip.Prefix
	reason string
}

// neverAllowIn is the never-allow set of an overlay whose subnet is subnet:
// the fixed ranges plus the overlay's own subnet, which is routed inside the
// overlay and never relayed.
func neverAllowIn(subnet netip.Prefix) []deniedRange {
	return append(slices.Clone(fixedNeverAllow), deniedRange{subnet, "overlay subnet"})
}

var fixedNeverAllow = []deniedRange{
	{mustPrefix("127.0.0.0/8"), "loopback"},
	{mustPrefix("0.0.0.0/8"), "this-network 0/8"},
	{mustPrefix("169.254.0.0/16"), "link-local (cloud metadata)"},
	{mustPrefix("168.63.129.16/32"), "Azure WireServer"},
	{mustPrefix("224.0.0.0/4"), "multicast"},
	{mustPrefix("240.0.0.0/4"), "reserved 240/4 or broadcast"},
}

// privateRanges are denied unless an allow CIDR contains the destination.
var privateRanges = []netip.Prefix{
	mustPrefix("10.0.0.0/8"), mustPrefix("172.16.0.0/12"), mustPrefix("192.168.0.0/16"),
	mustPrefix("100.64.0.0/10"), mustPrefix("198.18.0.0/15"), mustPrefix("192.0.0.0/24"),
}

// egressVerdict applies the egress policy table of docs/networking/overlay-design.md to one
// destination on the default subnet; see egressVerdictIn.
func egressVerdict(dst netip.Addr, allow []netip.Prefix, hostAddrs []netip.Addr) (allowed bool, reason string) {
	return egressVerdictIn(neverAllow, dst, allow, hostAddrs)
}

// egressVerdictIn applies the egress policy table of docs/networking/overlay-design.md to one
// destination. never is the never-allow set of the overlay (neverAllowIn) and
// hostAddrs are the addresses of the host's interfaces. The never-allow set
// is checked first, so an allow CIDR cannot override it.
func egressVerdictIn(never []deniedRange, dst netip.Addr, allow []netip.Prefix, hostAddrs []netip.Addr) (allowed bool, reason string) {
	dst = dst.Unmap().WithZone("")
	if !dst.Is4() {
		return false, "not IPv4"
	}
	for _, n := range never {
		if n.prefix.Contains(dst) {
			return false, n.reason
		}
	}
	for _, h := range hostAddrs {
		if h.Unmap().WithZone("") == dst {
			return false, "host interface address"
		}
	}
	for _, p := range privateRanges {
		if p.Contains(dst) {
			for _, a := range allow {
				if a.Contains(dst) {
					return true, "allow " + a.String()
				}
			}
			return false, "private range " + p.String() + " not in allow list"
		}
	}
	return true, "public"
}

// validate checks the configuration against the default subnet and returns a
// normalized copy; see validateIn.
func (c *EgressConfig) validate() (*EgressConfig, error) { return c.validateIn(legacySubnet) }

// validateIn checks the configuration for an overlay whose subnet is subnet
// and returns a normalized copy.
func (c *EgressConfig) validateIn(subnet netip.Prefix) (*EgressConfig, error) {
	never := neverAllowIn(subnet)
	out := *c
	out.Allow = nil
	for _, p := range c.Allow {
		if !p.IsValid() || !p.Addr().Is4() {
			return nil, fmt.Errorf("egress allow %v: must be an IPv4 CIDR", p)
		}
		p = p.Masked()
		for _, n := range never {
			if n.prefix.Bits() <= p.Bits() && n.prefix.Contains(p.Addr()) {
				return nil, fmt.Errorf("egress allow %s: inside never-allowed range %s (%s)", p, n.prefix, n.reason)
			}
		}
		out.Allow = append(out.Allow, p)
	}
	out.DNS = nil
	for _, d := range c.DNS {
		if !d.IsValid() || d.Port() == 0 {
			return nil, fmt.Errorf("egress DNS upstream %v is invalid", d)
		}
		out.DNS = append(out.DNS, d)
	}
	return &out, nil
}

// label is the Snapshot.Egress evidence string.
func (c *EgressConfig) label() string {
	if len(c.Allow) == 0 {
		return "public"
	}
	parts := make([]string, len(c.Allow))
	for i, p := range c.Allow {
		parts[i] = p.String()
	}
	return "public+allow:" + strings.Join(parts, ",")
}

func defaultHostAddrs() ([]netip.Addr, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if addr, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, addr.Unmap())
		}
	}
	return out, nil
}
