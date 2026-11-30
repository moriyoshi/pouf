// SPDX-License-Identifier: MIT OR Apache-2.0

package network

import (
	"fmt"
	"io"
	"net/netip"
	"strings"
)

// ParseEgressAllow parses IPv4 CIDR strings for EgressConfig.Allow.
func ParseEgressAllow(cidrs []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range cidrs {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("egress allow %q: must be a CIDR such as 10.1.0.0/16", s)
		}
		out = append(out, p)
	}
	return out, nil
}

// ParseEgressDNS parses upstream resolvers written ADDR or ADDR:PORT (an IPv6
// address with a port is written [ADDR]:PORT). The port defaults to 53.
func ParseEgressDNS(servers []string) ([]netip.AddrPort, error) {
	var out []netip.AddrPort
	for _, s := range servers {
		s = strings.TrimSpace(s)
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.AddrPortFrom(a, 53))
			continue
		}
		ap, err := netip.ParseAddrPort(s)
		if err != nil || ap.Port() == 0 {
			return nil, fmt.Errorf("egress DNS %q: must be ADDR or ADDR:PORT", s)
		}
		out = append(out, ap)
	}
	return out, nil
}

// NewEgressConfig builds a validated EgressConfig from textual CIDRs and DNS
// upstreams, applying the same checks as NewFabric and New. trace may be nil.
func NewEgressConfig(allow, dns []string, trace io.Writer) (*EgressConfig, error) {
	var c EgressConfig
	var err error
	if c.Allow, err = ParseEgressAllow(allow); err != nil {
		return nil, err
	}
	if c.DNS, err = ParseEgressDNS(dns); err != nil {
		return nil, err
	}
	c.Trace = trace
	if _, err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Label is the Snapshot.Egress evidence string for this configuration;
// a nil configuration is "denied".
func (c *EgressConfig) Label() string {
	if c == nil {
		return "denied"
	}
	return c.label()
}
