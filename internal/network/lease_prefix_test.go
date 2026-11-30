// SPDX-License-Identifier: MIT OR Apache-2.0

package network

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

// RFC 3442 option 121 encodings: a width octet, the significant destination
// octets, then the router.
var (
	route121GatewayOnLink = []byte{32, 10, 0, 2, 2, 0, 0, 0, 0}         // 10.0.2.2/32 via 0.0.0.0
	route121Default       = []byte{0, 10, 0, 2, 2}                      // 0.0.0.0/0 via 10.0.2.2
	route121Metadata      = []byte{32, 169, 254, 169, 254, 10, 0, 2, 2} // 169.254.169.254/32 via 10.0.2.2
	route121EC2DNS        = []byte{32, 169, 254, 169, 253, 10, 0, 2, 2} // 169.254.169.253/32 via 10.0.2.2
	route121WireServer    = []byte{32, 168, 63, 129, 16, 10, 0, 2, 2}   // 168.63.129.16/32 via 10.0.2.2
)

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// dhcpLease runs DISCOVER and REQUEST from the port's own MAC and returns
// the OFFER and ACK.
func dhcpLease(t *testing.T, conn net.PacketConn, mac net.HardwareAddr) (offer, ack *dhcpv4.DHCPv4) {
	t.Helper()
	discover, err := dhcpv4.NewDiscovery(mac)
	if err != nil {
		t.Fatal(err)
	}
	offer = exchangeDHCP(t, conn, discover)
	request, err := dhcpv4.NewRequestFromOffer(offer)
	if err != nil {
		t.Fatal(err)
	}
	return offer, exchangeDHCP(t, conn, request)
}

// TestDHCPLeasePrefixPerFabric checks the raw mask, router and RFC 3442
// options: a GCE overlay leases a /32 with an on-link gateway route, while
// the one-guest network (GCE included) and other overlays keep the /24.
func TestDHCPLeasePrefixPerFabric(t *testing.T) {
	handler := http.NotFoundHandler()
	for _, tc := range []struct {
		name       string
		legacy     *Config
		fabric     FabricConfig
		attach     AttachConfig
		wantMask   []byte
		wantRoutes []byte
	}{
		{
			name:       "gce-overlay",
			fabric:     FabricConfig{Name: "vpc", Provider: "gce", Metadata: true},
			attach:     AttachConfig{Name: "a", Metadata: handler},
			wantMask:   []byte{255, 255, 255, 255},
			wantRoutes: cat(route121GatewayOnLink, route121Default, route121Metadata),
		},
		{
			name:       "gce-overlay-explicit-24",
			fabric:     FabricConfig{Name: "vpc", Provider: "gce", Metadata: true, LeasePrefix: 24},
			attach:     AttachConfig{Name: "a", Metadata: handler},
			wantMask:   []byte{255, 255, 255, 0},
			wantRoutes: cat(route121Default, route121Metadata),
		},
		{
			name:       "gce-one-guest",
			legacy:     &Config{MetadataProvider: "gce", Metadata: handler},
			wantMask:   []byte{255, 255, 255, 0},
			wantRoutes: cat(route121Default, route121Metadata),
		},
		{
			name:       "ec2-overlay",
			fabric:     FabricConfig{Name: "vpc", Provider: "ec2", Metadata: true},
			attach:     AttachConfig{Name: "a", Metadata: handler},
			wantMask:   []byte{255, 255, 255, 0},
			wantRoutes: cat(route121Default, route121Metadata, route121EC2DNS),
		},
		{
			name:       "azure-overlay",
			fabric:     FabricConfig{Name: "vpc", Provider: "azure", Metadata: true, WireServer: true},
			attach:     AttachConfig{Name: "a", Metadata: handler, WireServer: handler},
			wantMask:   []byte{255, 255, 255, 0},
			wantRoutes: cat(route121Default, route121Metadata, route121WireServer),
		},
		{
			name:       "no-provider-overlay",
			fabric:     FabricConfig{Name: "vpc"},
			attach:     AttachConfig{Name: "a"},
			wantMask:   []byte{255, 255, 255, 0},
			wantRoutes: route121Default,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var conn net.PacketConn
			var mac net.HardwareAddr
			var snap func() Snapshot
			if tc.legacy != nil {
				n, err := New(context.Background(), *tc.legacy)
				if err != nil {
					t.Fatal(err)
				}
				guest := testGuest(t, n)
				c, err := listenUDP(guest, "", 68, true)
				if err != nil {
					t.Fatal(err)
				}
				conn, mac, snap = c, net.HardwareAddr{0x52, 0x54, 0x00, 0x12, 0x34, 0x56}, n.Snapshot
			} else {
				f := newTestFabric(t, tc.fabric)
				p := attachTestPort(t, f, tc.attach, true)
				c, err := listenUDP(p.stack, "", 68, true)
				if err != nil {
					t.Fatal(err)
				}
				conn, mac, snap = c, p.mac(), p.att.Snapshot
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(liveness))
			offer, ack := dhcpLease(t, conn, mac)
			for _, reply := range []*dhcpv4.DHCPv4{offer, ack} {
				if got := reply.Options.Get(dhcpv4.OptionSubnetMask); !bytes.Equal(got, tc.wantMask) {
					t.Errorf("%s subnet mask: %v, want %v", reply.MessageType(), got, tc.wantMask)
				}
				if got := reply.Options.Get(dhcpv4.OptionRouter); !bytes.Equal(got, []byte{10, 0, 2, 2}) {
					t.Errorf("%s router: %v", reply.MessageType(), got)
				}
				if got := reply.Options.Get(dhcpv4.OptionClasslessStaticRoute); !bytes.Equal(got, tc.wantRoutes) {
					t.Errorf("%s option 121: %v, want %v", reply.MessageType(), got, tc.wantRoutes)
				}
				if got := reply.Options.Get(dhcpv4.OptionInterfaceMTU); !bytes.Equal(got, []byte{0x05, 0xdc}) {
					t.Errorf("%s MTU: %v", reply.MessageType(), got)
				}
			}
			s := snap()
			wantPrefix := 0 // omitted on the one-guest network
			if tc.legacy == nil {
				ones, _ := net.IPMask(tc.wantMask).Size()
				wantPrefix = ones
			}
			if s.Subnet != Subnet || s.LeasePrefix != wantPrefix {
				t.Fatalf("snapshot subnet %q lease prefix %d, want %q %d", s.Subnet, s.LeasePrefix, Subnet, wantPrefix)
			}
			if raw, _ := json.Marshal(s); tc.legacy != nil && strings.Contains(string(raw), "lease_prefix") {
				t.Fatalf("one-guest snapshot gained lease_prefix: %s", raw)
			}
		})
	}
}

// The DNS, metadata search domains and resolver options of a GCE /32 lease
// are those of the /24 lease.
func TestGCEHostLeaseKeepsServiceOptions(t *testing.T) {
	mac, _ := net.ParseMAC(GuestMAC)
	discover, _ := dhcpv4.NewDiscovery(mac)
	host := dhcpReplyFor(discover, mac, net.ParseIP(GuestIP), 32, true, "gce", MTU, MetadataIP)
	subnet := dhcpReplyFor(discover, mac, net.ParseIP(GuestIP), 24, true, "gce", MTU, MetadataIP)
	for _, code := range []dhcpv4.OptionCode{dhcpv4.OptionDomainNameServer, dhcpv4.OptionDomainName, dhcpv4.OptionDNSDomainSearchList, dhcpv4.OptionInterfaceMTU, dhcpv4.OptionRouter, dhcpv4.OptionServerIdentifier, dhcpv4.OptionIPAddressLeaseTime} {
		if a, b := host.Options.Get(code), subnet.Options.Get(code); !bytes.Equal(a, b) || len(a) == 0 {
			t.Errorf("option %v: /32 %v, /24 %v", code, a, b)
		}
	}
	if !bytes.Equal(host.Options.Get(dhcpv4.OptionDomainNameServer), []byte{169, 254, 169, 254}) {
		t.Fatalf("DNS: %v", host.DNS())
	}
}

func TestFabricLeasePrefixValidation(t *testing.T) {
	if _, err := NewFabric(context.Background(), FabricConfig{Provider: "gce", LeasePrefix: 16}); err == nil {
		t.Fatal("lease prefix 16 accepted")
	}
	for provider, want := range map[string]int{"gce": 32, "ec2": 24, "azure": 24, "": 24} {
		f := newTestFabric(t, FabricConfig{Provider: provider})
		if got := f.Config().LeasePrefix; got != want || f.Snapshot().LeasePrefix != want || f.Snapshot().Subnet != Subnet {
			t.Errorf("provider %q: lease prefix %d, want %d", provider, got, want)
		}
	}
	n, err := New(context.Background(), Config{MetadataProvider: "gce", Metadata: http.NotFoundHandler()})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if got := n.fabric.Config().LeasePrefix; got != 24 {
		t.Fatalf("one-guest GCE lease prefix %d, want 24", got)
	}
}

// applyLease configures the synthetic guest as a Linux DHCP client would: the
// leased address with the offered mask, and, because option 121 is present,
// only its classless routes (RFC 3442 section 3 ignores the router option).
func applyLease(t *testing.T, p *testPort, ack *dhcpv4.DHCPv4) {
	t.Helper()
	if err := p.stack.RemoveAddress(1, address(p.att.IP())); err != nil {
		t.Fatal(err)
	}
	ones, _ := ack.SubnetMask().Size()
	if err := addAddress(p.stack, ack.YourIPAddr.String(), ones); err != nil {
		t.Fatal(err)
	}
	routes := []tcpip.Route{{Destination: tcpip.AddressWithPrefix{Address: address("255.255.255.255"), PrefixLen: 32}.Subnet(), NIC: 1}}
	if ones < 32 {
		routes = append(routes, tcpip.Route{Destination: tcpip.AddressWithPrefix{Address: address(ack.YourIPAddr.String()), PrefixLen: ones}.Subnet(), NIC: 1})
	}
	for _, r := range ack.ClasslessStaticRoute() {
		prefix, _ := r.Dest.Mask.Size()
		route := tcpip.Route{Destination: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4Slice(r.Dest.IP.To4()), PrefixLen: prefix}.Subnet(), NIC: 1}
		if !r.Router.To4().Equal(net.IPv4zero.To4()) {
			route.Gateway = tcpip.AddrFrom4Slice(r.Router.To4())
		}
		routes = append(routes, route)
	}
	// gVisor picks the first matching route rather than the longest prefix.
	for i := range routes {
		for j := i + 1; j < len(routes); j++ {
			if routes[j].Destination.Prefix() > routes[i].Destination.Prefix() {
				routes[i], routes[j] = routes[j], routes[i]
			}
		}
	}
	p.stack.SetRouteTable(routes)
}

type arpLog struct {
	mu     sync.Mutex
	events []ARPEvent
}

func (l *arpLog) observe(e ARPEvent) { l.mu.Lock(); l.events = append(l.events, e); l.mu.Unlock() }

func (l *arpLog) snapshot() []ARPEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]ARPEvent(nil), l.events...)
}

// TestGCEHostLeaseGuestsReachEachOtherThroughGateway configures two synthetic
// guests from their GCE overlay leases (/32 plus RFC 3442 routes). Neither
// guest sees its peer on-link, so each ARPs only for the gateway and sends
// peer traffic to the gateway MAC, which the router forwards.
func TestGCEHostLeaseGuestsReachEachOtherThroughGateway(t *testing.T) {
	f := newTestFabric(t, FabricConfig{Name: "vpc", Provider: "gce", Metadata: true})
	named := func(name string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, name) })
	}
	var arpA, arpB arpLog
	a := attachTestPort(t, f, AttachConfig{Name: "a", Metadata: named("a"), ObserveARP: arpA.observe}, true)
	b := attachTestPort(t, f, AttachConfig{Name: "b", Metadata: named("b"), ObserveARP: arpB.observe}, true)
	for _, p := range []*testPort{a, b} {
		conn, err := listenUDP(p.stack, "", 68, true)
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(liveness))
		_, ack := dhcpLease(t, conn, p.mac())
		conn.Close()
		if ones, _ := ack.SubnetMask().Size(); ones != 32 || !ack.YourIPAddr.Equal(net.ParseIP(p.att.IP())) {
			t.Fatalf("%s lease: %s", p.att.Name(), ack.Summary())
		}
		applyLease(t, p, ack)
	}

	if err := a.echo(b.att.IP()); err != nil {
		t.Fatalf("A to B echo: %v", err)
	}
	if err := b.echo(a.att.IP()); err != nil {
		t.Fatalf("B to A echo: %v", err)
	}
	ln, err := gonet.ListenTCP(b.stack, tcpip.FullAddress{NIC: 1, Port: 22}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "SSH-2.0-synthetic\r\n")
	}()
	ctx, cancel := context.WithTimeout(context.Background(), liveness)
	defer cancel()
	c, err := a.dialTCP(ctx, b.att.IP()+":22")
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(liveness))
	banner, err := io.ReadAll(c)
	c.Close()
	if err != nil || !strings.HasPrefix(string(banner), "SSH-2.0-") {
		t.Fatalf("banner %q: %v", banner, err)
	}
	// Per-instance services still work through the gateway routes.
	if ip, _ := a.dns("b.pouf.internal."); !ip.Equal(net.ParseIP(b.att.IP())) {
		t.Fatalf("b.pouf.internal from A: %v", ip)
	}
	if code, body, err := b.get("http://" + MetadataIP + "/"); err != nil || code != 200 || body != "b" {
		t.Fatalf("B metadata: %d %q %v", code, body, err)
	}

	gw := [4]byte{10, 0, 2, 2}
	for _, tc := range []struct {
		p    *testPort
		peer *testPort
		log  *arpLog
	}{{a, b, &arpA}, {b, a, &arpB}} {
		name := tc.p.att.Name()
		var gatewayRequests int
		for _, e := range tc.log.snapshot() {
			if e.Sent || e.Opcode != 1 {
				continue
			}
			if e.Target != gw {
				t.Errorf("%s ARPed for %v; a /32 guest should ARP only for the gateway", name, net.IP(e.Target[:]))
			}
			gatewayRequests++
		}
		if gatewayRequests == 0 {
			t.Errorf("%s never ARPed for the gateway", name)
		}
		// The gateway's ARP reply carries the gateway MAC.
		if !tc.p.anyFrame(func(fr []byte) bool {
			op, sha, spa, ok := frameARP(fr)
			return ok && op == 2 && bytes.Equal(spa, gw[:]) && net.HardwareAddr(sha).String() == GatewayMAC
		}) {
			t.Errorf("%s saw no ARP reply for the gateway", name)
		}
		// Peer traffic arrives from the gateway MAC with the peer's source IP.
		if !tc.p.anyFrame(func(fr []byte) bool {
			ip, _, ok := ipv4Datagram(fr)
			return ok && bytes.Equal(ip[12:16], net.ParseIP(tc.peer.att.IP()).To4()) &&
				net.HardwareAddr(fr[6:12]).String() == GatewayMAC && net.HardwareAddr(fr[0:6]).String() == tc.p.att.MAC()
		}) {
			t.Errorf("%s saw no peer traffic from the gateway MAC", name)
		}
		s := tc.p.att.Snapshot()
		if s.SpoofedFramesDropped != 0 || s.UnroutableFramesDropped != 0 || s.LeasePrefix != 32 {
			t.Errorf("%s snapshot: %+v", name, s)
		}
	}
	if fs := f.Snapshot(); fs.LeasePrefix != 32 || fs.Subnet != Subnet {
		t.Fatalf("fabric snapshot: lease prefix %d subnet %q", fs.LeasePrefix, fs.Subnet)
	}
}
