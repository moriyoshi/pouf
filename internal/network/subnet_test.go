// SPDX-License-Identifier: MIT OR Apache-2.0

package network

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

var vpcSubnet = netip.MustParsePrefix("172.31.16.0/20")

func ip4(s string) netip.Addr { return netip.MustParseAddr(s) }

// leaseAll attaches unnamed-by-reservation ports until the fabric is full and
// returns the leased addresses in order.
func leaseAll(t *testing.T, f *Fabric) []string {
	t.Helper()
	var ips []string
	for i := 0; ; i++ {
		a, err := f.Attach(AttachConfig{Name: fmt.Sprintf("n%d", i)})
		if err != nil {
			if len(ips) != f.MaxLeases() {
				t.Fatalf("attachment %d failed after %d leases (max %d): %v", i, len(ips), f.MaxLeases(), err)
			}
			return ips
		}
		ips = append(ips, a.IP())
	}
}

// TestCustomSubnetAddressingPerProvider checks the gateway, the reserved
// addresses and the automatic lease order of each provider on a /28, where
// every address can be enumerated.
func TestCustomSubnetAddressingPerProvider(t *testing.T) {
	sub := netip.MustParsePrefix("192.168.7.16/28")
	for _, tc := range []struct {
		provider string
		reserved []string // besides network and broadcast
		leases   []string // first leases, in order
	}{
		{"ec2", []string{"192.168.7.17", "192.168.7.18", "192.168.7.19"}, []string{"192.168.7.20", "192.168.7.21"}},
		{"azure", []string{"192.168.7.17", "192.168.7.18", "192.168.7.19"}, []string{"192.168.7.20", "192.168.7.21"}},
		{"gce", []string{"192.168.7.17", "192.168.7.30"}, []string{"192.168.7.18", "192.168.7.19"}},
		{"", []string{"192.168.7.17"}, []string{"192.168.7.18", "192.168.7.19"}},
	} {
		t.Run("provider="+tc.provider, func(t *testing.T) {
			f := newTestFabric(t, FabricConfig{Name: "vpc", Provider: tc.provider, Subnet: sub})
			if f.Gateway() != ip4("192.168.7.17") || f.Subnet() != sub {
				t.Fatalf("gateway %s subnet %s", f.Gateway(), f.Subnet())
			}
			reserved := append([]string{"192.168.7.16", "192.168.7.31"}, tc.reserved...)
			if want := 16 - len(reserved); f.MaxLeases() != want {
				t.Fatalf("max leases %d, want %d", f.MaxLeases(), want)
			}
			ips := leaseAll(t, f)
			for i, want := range tc.leases {
				if ips[i] != want {
					t.Fatalf("lease %d is %s, want %s (all: %v)", i, ips[i], want, ips)
				}
			}
			got := map[string]bool{}
			for _, ip := range ips {
				got[ip] = true
			}
			for _, r := range reserved {
				if got[r] {
					t.Errorf("reserved address %s was leased", r)
				}
			}
			if len(got) != len(ips) {
				t.Fatalf("duplicate leases: %v", ips)
			}
			if fs := f.Snapshot(); fs.Subnet != "192.168.7.16/28" || fs.Gateway != "192.168.7.17" {
				t.Fatalf("snapshot subnet %q gateway %q", fs.Subnet, fs.Gateway)
			}
		})
	}
}

// A large subnet is still bounded by MaxAttachments, and GCE's second-to-last
// address is never leased while EC2's is leasable.
func TestCustomSubnetLeaseBoundsAndLastAddresses(t *testing.T) {
	f := newTestFabric(t, FabricConfig{Provider: "ec2", Subnet: vpcSubnet})
	if f.MaxLeases() != MaxAttachments {
		t.Fatalf("max leases %d", f.MaxLeases())
	}
	if ips := leaseAll(t, f); ips[0] != "172.31.16.4" || ips[len(ips)-1] != "172.31.16.67" {
		t.Fatalf("ec2 leases %s..%s", ips[0], ips[len(ips)-1])
	}
	ec2 := newTestFabric(t, FabricConfig{Provider: "ec2", Subnet: vpcSubnet})
	if _, err := ec2.Reserve("last", ip4("172.31.31.254")); err != nil {
		t.Fatalf("ec2 second-to-last: %v", err)
	}
	gce := newTestFabric(t, FabricConfig{Provider: "gce", Subnet: vpcSubnet})
	if _, err := gce.Reserve("last", ip4("172.31.31.254")); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("gce second-to-last: %v", err)
	}
	if _, err := gce.Reserve("third", ip4("172.31.16.3")); err != nil {
		t.Fatalf("gce .3: %v", err)
	}
}

func TestFabricSubnetValidation(t *testing.T) {
	for _, s := range []string{"2001:db8::/48", "10.0.0.0/15", "10.1.2.0/29", "172.31.16.5/20", "169.254.0.0/16", "169.0.0.0/8", "168.63.0.0/16", "127.0.0.0/16", "0.0.0.0/16", "224.0.0.0/16", "240.0.0.0/16", "255.255.0.0/16"} {
		if _, err := NewFabric(context.Background(), FabricConfig{Provider: "ec2", Subnet: netip.MustParsePrefix(s)}); err == nil {
			t.Errorf("subnet %s accepted", s)
		}
	}
	for _, s := range []string{"10.0.0.0/16", "192.168.7.16/28", "10.0.2.0/24", "100.64.0.0/20"} {
		newTestFabric(t, FabricConfig{Provider: "ec2", Subnet: netip.MustParsePrefix(s)})
	}
	// The lease prefix is the subnet's own length or 32.
	if _, err := NewFabric(context.Background(), FabricConfig{Provider: "ec2", Subnet: vpcSubnet, LeasePrefix: 24}); err == nil {
		t.Error("lease prefix 24 accepted on a /20")
	}
	for provider, want := range map[string]int{"ec2": 20, "azure": 20, "": 20, "gce": 32} {
		if got := newTestFabric(t, FabricConfig{Provider: provider, Subnet: vpcSubnet}).Config().LeasePrefix; got != want {
			t.Errorf("provider %q lease prefix %d, want %d", provider, got, want)
		}
	}
	if got := newTestFabric(t, FabricConfig{Provider: "gce", Subnet: vpcSubnet, LeasePrefix: 20}).Config().LeasePrefix; got != 20 {
		t.Errorf("explicit gce /20 lease prefix %d", got)
	}
	// A custom-subnet egress allow CIDR is checked against that subnet.
	if _, err := NewFabric(context.Background(), FabricConfig{Provider: "ec2", Subnet: vpcSubnet, Egress: &EgressConfig{Allow: []netip.Prefix{netip.MustParsePrefix("172.31.16.0/24")}}}); err == nil || !strings.Contains(err.Error(), "overlay subnet") {
		t.Errorf("allow inside the custom subnet: %v", err)
	}
}

func TestFabricReserveErrors(t *testing.T) {
	f := newTestFabric(t, FabricConfig{Provider: "ec2", Subnet: vpcSubnet})
	if _, err := f.Reserve("a", ip4("172.31.16.10")); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Attach(AttachConfig{Name: "attached"}); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		name, ip, want string
	}{
		"outside subnet":  {"x", "172.31.32.4", "outside the overlay subnet"},
		"ipv6":            {"x", "2001:db8::1", "IPv4"},
		"network":         {"x", "172.31.16.0", "reserved"},
		"gateway":         {"x", "172.31.16.1", "gateway"},
		"dns reserved":    {"x", "172.31.16.2", "reserved"},
		"future reserved": {"x", "172.31.16.3", "reserved"},
		"broadcast":       {"x", "172.31.31.255", "reserved"},
		"duplicate ip":    {"x", "172.31.16.10", "already reserved or leased"},
		"leased ip":       {"x", "172.31.16.4", "already reserved or leased"},
		"duplicate name":  {"a", "172.31.16.11", "already reserved"},
		"attached name":   {"attached", "", "already attached"},
		"invalid name":    {"Bad", "", "must match"},
		"reserved name":   {"gateway", "", "reserved"},
	} {
		t.Run(name, func(t *testing.T) {
			var ip netip.Addr
			if tc.ip != "" {
				ip = ip4(tc.ip)
			}
			if _, err := f.Reserve(tc.name, ip); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Reserve(%q, %s): %v, want %q", tc.name, tc.ip, err, tc.want)
			}
		})
	}
	// The default subnet keeps the legacy MAC formula, so explicit leases
	// must lie in 10.0.2.15-10.0.2.78.
	legacy := newTestFabric(t, FabricConfig{Provider: "ec2"})
	for _, s := range []string{"10.0.2.2", "10.0.2.14", "10.0.2.79", "10.0.2.255", "10.0.3.15"} {
		if _, err := legacy.Reserve("x", ip4(s)); err == nil {
			t.Errorf("default subnet accepted %s", s)
		}
	}
	// Leases run out: a /28 EC2 subnet has 11.
	small := newTestFabric(t, FabricConfig{Provider: "ec2", Subnet: netip.MustParsePrefix("10.9.0.0/28")})
	for i := range 11 {
		if _, err := small.Reserve(fmt.Sprintf("r%d", i), netip.Addr{}); err != nil {
			t.Fatalf("reservation %d: %v", i, err)
		}
	}
	if _, err := small.Reserve("more", netip.Addr{}); err == nil {
		t.Fatal("a 12th reservation on a /28 was accepted")
	}
	if _, err := small.Attach(AttachConfig{Name: "unreserved"}); err == nil {
		t.Fatal("an unreserved attachment was leased on a full fabric")
	}
	if _, err := small.Attach(AttachConfig{Name: "r3"}); err != nil {
		t.Fatalf("a reserved name could not attach on a full fabric: %v", err)
	}
	// FabricConfig.Reservations fail NewFabric with their index.
	_, err := NewFabric(context.Background(), FabricConfig{Provider: "ec2", Subnet: vpcSubnet, Reservations: []LeaseReservation{{"a", ip4("172.31.16.9")}, {"b", ip4("172.31.16.9")}}})
	if err == nil || !strings.Contains(err.Error(), "reservation 1") {
		t.Fatalf("duplicate config reservation: %v", err)
	}
}

// Reserved names get their leases whatever order they attach in, and an
// unreserved name gets the next free address. Without reservations the lease
// would follow attachment order.
func TestFabricReservationsIgnoreAttachOrder(t *testing.T) {
	f := newTestFabric(t, FabricConfig{Provider: "ec2", Subnet: vpcSubnet, Reservations: []LeaseReservation{
		{Name: "a", IP: ip4("172.31.16.10")},
		{Name: "b"},
	}})
	if _, err := f.Reserve("c", netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	c, _ := f.Attach(AttachConfig{Name: "c"})
	b, _ := f.Attach(AttachConfig{Name: "b"})
	d, _ := f.Attach(AttachConfig{Name: "d"})
	a, err := f.Attach(AttachConfig{Name: "a"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		att      *Attachment
		ip, mac  string
		wantSlot int
	}{
		{c, "172.31.16.5", "02:00:ac:1f:10:05", 0},
		{b, "172.31.16.4", "02:00:ac:1f:10:04", 1},
		{d, "172.31.16.6", "02:00:ac:1f:10:06", 2},
		{a, "172.31.16.10", "02:00:ac:1f:10:0a", 3},
	} {
		if tc.att.IP() != tc.ip || tc.att.MAC() != tc.mac || tc.att.slot != tc.wantSlot {
			t.Errorf("%s: %s %s slot %d, want %s %s slot %d", tc.att.Name(), tc.att.IP(), tc.att.MAC(), tc.att.slot, tc.ip, tc.mac, tc.wantSlot)
		}
		if s := tc.att.Snapshot(); s.GuestIP != tc.ip || s.GuestMAC != tc.mac || s.Subnet != "172.31.16.0/20" || s.Gateway != "172.31.16.1" || s.LeasePrefix != 20 {
			t.Errorf("%s snapshot %+v", tc.att.Name(), s)
		}
		if tc.att.Subnet() != "172.31.16.0/20" || tc.att.Gateway() != "172.31.16.1" {
			t.Errorf("%s subnet %s gateway %s", tc.att.Name(), tc.att.Subnet(), tc.att.Gateway())
		}
	}
	// A detached reservation-made lease is not reused, and its name stays taken.
	a.Close()
	if _, err := f.Reserve("a", netip.Addr{}); err == nil {
		t.Fatal("re-reserved a detached name")
	}
	if _, err := f.Reserve("e", ip4("172.31.16.10")); err == nil {
		t.Fatal("re-reserved a detached lease address")
	}

	// The default subnet: reservations in order, attachment in reverse order,
	// and the legacy MAC formula 52:54:00:12:34:(0x56+i) for 10.0.2.(15+i).
	legacy := newTestFabric(t, FabricConfig{Provider: "ec2"})
	for _, r := range []LeaseReservation{{"a", netip.Addr{}}, {"b", netip.Addr{}}, {"x", ip4("10.0.2.20")}} {
		if _, err := legacy.Reserve(r.Name, r.IP); err != nil {
			t.Fatal(err)
		}
	}
	lx, _ := legacy.Attach(AttachConfig{Name: "x"})
	lb, _ := legacy.Attach(AttachConfig{Name: "b"})
	la, _ := legacy.Attach(AttachConfig{Name: "a"})
	ln, _ := legacy.Attach(AttachConfig{Name: "n"})
	for att, want := range map[*Attachment]string{la: "10.0.2.15 52:54:00:12:34:56", lb: "10.0.2.16 52:54:00:12:34:57", lx: "10.0.2.20 52:54:00:12:34:5b", ln: "10.0.2.17 52:54:00:12:34:58"} {
		if got := att.IP() + " " + att.MAC(); got != want {
			t.Errorf("%s: %s, want %s", att.Name(), got, want)
		}
	}
}

// Custom-subnet lease MACs are locally administered unicast, derived from
// the address, unique, and never the gateway or Azure proxy MAC.
func TestCustomSubnetMACs(t *testing.T) {
	a, err := newAddressing(vpcSubnet, "ec2")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{GatewayMAC: true, azureProxyMAC.String(): true}
	for ip := ip4("172.31.16.0"); vpcSubnet.Contains(ip); ip = ip.Next() {
		mac := a.mac(ip)
		if mac[0]&1 != 0 || mac[0]&2 == 0 {
			t.Fatalf("%s: MAC %s is not locally administered unicast", ip, mac)
		}
		if b := ip.As4(); !bytes.Equal(mac[2:], b[:]) {
			t.Fatalf("%s: MAC %s does not carry the address", ip, mac)
		}
		if seen[mac.String()] {
			t.Fatalf("%s: MAC %s collides", ip, mac)
		}
		seen[mac.String()] = true
	}
	if got := a.mac(ip4("172.31.16.10")).String(); got != "02:00:ac:1f:10:0a" {
		t.Fatalf("MAC %s", got)
	}
}

// TestCustomSubnetDHCPOptions checks the raw mask, router, server identifier
// and option 121 routes on a custom subnet for each provider.
func TestCustomSubnetDHCPOptions(t *testing.T) {
	gw := []byte{172, 31, 16, 1}
	handler := http.NotFoundHandler()
	for _, tc := range []struct {
		name       string
		fabric     FabricConfig
		attach     AttachConfig
		wantMask   []byte
		wantDNS    []byte
		wantRoutes []byte
	}{
		{"ec2", FabricConfig{Provider: "ec2", Metadata: true}, AttachConfig{Metadata: handler}, []byte{255, 255, 240, 0}, gw,
			cat([]byte{0}, gw, []byte{32, 169, 254, 169, 254}, gw, []byte{32, 169, 254, 169, 253}, gw)},
		{"gce", FabricConfig{Provider: "gce", Metadata: true}, AttachConfig{Metadata: handler}, []byte{255, 255, 255, 255}, []byte{169, 254, 169, 254},
			cat([]byte{32}, gw, []byte{0, 0, 0, 0}, []byte{0}, gw, []byte{32, 169, 254, 169, 254}, gw)},
		{"azure", FabricConfig{Provider: "azure", Metadata: true, WireServer: true}, AttachConfig{Metadata: handler, WireServer: handler}, []byte{255, 255, 240, 0}, []byte{168, 63, 129, 16},
			cat([]byte{0}, gw, []byte{32, 169, 254, 169, 254}, gw, []byte{32, 168, 63, 129, 16}, gw)},
		{"none", FabricConfig{}, AttachConfig{}, []byte{255, 255, 240, 0}, gw, cat([]byte{0}, gw)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.fabric.Name, tc.fabric.Subnet = "vpc", vpcSubnet
			tc.attach.Name = "a"
			f := newTestFabric(t, tc.fabric)
			p := attachTestPort(t, f, tc.attach, true)
			conn, err := listenUDP(p.stack, "", 68, true)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(liveness))
			offer, ack := dhcpLease(t, conn, p.mac())
			for _, reply := range []*dhcpv4.DHCPv4{offer, ack} {
				// The first free address: after .0-.3 on EC2 and Azure, after
				// the network and gateway otherwise.
				want := "172.31.16.4"
				if tc.name == "gce" || tc.name == "none" {
					want = "172.31.16.2"
				}
				if !reply.YourIPAddr.Equal(net.ParseIP(want)) {
					t.Errorf("%s yiaddr %s, want %s", reply.MessageType(), reply.YourIPAddr, want)
				}
				for code, want := range map[dhcpv4.OptionCode][]byte{
					dhcpv4.OptionSubnetMask:           tc.wantMask,
					dhcpv4.OptionRouter:               gw,
					dhcpv4.OptionServerIdentifier:     gw,
					dhcpv4.OptionDomainNameServer:     tc.wantDNS,
					dhcpv4.OptionClasslessStaticRoute: tc.wantRoutes,
				} {
					if got := reply.Options.Get(code); !bytes.Equal(got, want) {
						t.Errorf("%s option %v: %v, want %v", reply.MessageType(), code, got, want)
					}
				}
				if !reply.ServerIPAddr.Equal(net.IP(gw)) {
					t.Errorf("%s siaddr %s", reply.MessageType(), reply.ServerIPAddr)
				}
			}
			// The DHCP server identifies as the custom gateway: a request
			// naming the default gateway is for another server.
			request, _ := dhcpv4.NewRequestFromOffer(offer)
			request.UpdateOption(dhcpv4.OptServerIdentifier(net.ParseIP(GatewayIP)))
			if reply := dhcpReplyVia(request, p.mac(), net.ParseIP(p.att.IP()), 20, net.IP(gw), false, "", MTU, "172.31.16.1"); reply != nil {
				t.Fatalf("answered a request for server %s", GatewayIP)
			}
		})
	}
}

// TestCustomSubnetGuestsReachEachOtherAndGateway configures two synthetic
// guests from their DHCP leases on a custom-subnet overlay and checks that
// each reaches its peer (ICMP and TCP), the gateway (ICMP and DNS) and its own
// metadata. GCE leases a /32, so the peer is reached through the gateway.
func TestCustomSubnetGuestsReachEachOtherAndGateway(t *testing.T) {
	for _, provider := range []string{"ec2", "gce"} {
		t.Run(provider, func(t *testing.T) {
			f := newTestFabric(t, FabricConfig{Name: "vpc", Provider: provider, Metadata: true, Subnet: vpcSubnet,
				Reservations: []LeaseReservation{{Name: "a", IP: ip4("172.31.16.10")}, {Name: "b"}}})
			named := func(name string) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, name) })
			}
			// b attaches first; the reservations still decide the leases.
			b := attachTestPort(t, f, AttachConfig{Name: "b", Metadata: named("b")}, true)
			a := attachTestPort(t, f, AttachConfig{Name: "a", Metadata: named("a")}, true)
			wantB := "172.31.16.4"
			if provider == "gce" {
				wantB = "172.31.16.2"
			}
			if a.att.IP() != "172.31.16.10" || b.att.IP() != wantB {
				t.Fatalf("leases a %s b %s", a.att.IP(), b.att.IP())
			}
			wantPrefix := 20
			if provider == "gce" {
				wantPrefix = 32
			}
			for _, p := range []*testPort{a, b} {
				conn, err := listenUDP(p.stack, "", 68, true)
				if err != nil {
					t.Fatal(err)
				}
				_ = conn.SetDeadline(time.Now().Add(liveness))
				_, ack := dhcpLease(t, conn, p.mac())
				conn.Close()
				if ones, _ := ack.SubnetMask().Size(); ones != wantPrefix || !ack.YourIPAddr.Equal(net.ParseIP(p.att.IP())) {
					t.Fatalf("%s lease: %s", p.att.Name(), ack.Summary())
				}
				applyLease(t, p, ack)
			}
			for _, tc := range []struct{ p, peer *testPort }{{a, b}, {b, a}} {
				name := tc.p.att.Name()
				if err := tc.p.echo(tc.peer.att.IP()); err != nil {
					t.Fatalf("%s to peer echo: %v", name, err)
				}
				if err := tc.p.echo("172.31.16.1"); err != nil {
					t.Fatalf("%s to gateway echo: %v", name, err)
				}
				if ip, _ := tc.p.dns(tc.peer.att.Name() + ".pouf.internal."); !ip.Equal(net.ParseIP(tc.peer.att.IP())) {
					t.Fatalf("%s resolved its peer to %v", name, ip)
				}
				if ip, _ := tc.p.dns("gateway.pouf.internal."); !ip.Equal(net.ParseIP("172.31.16.1")) {
					t.Fatalf("%s resolved the gateway to %v", name, ip)
				}
				if code, body, err := tc.p.get("http://" + MetadataIP + "/"); err != nil || code != 200 || body != name {
					t.Fatalf("%s metadata: %d %q %v", name, code, body, err)
				}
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
			for _, p := range []*testPort{a, b} {
				if s := p.att.Snapshot(); s.SpoofedFramesDropped != 0 || s.UnroutableFramesDropped != 0 {
					t.Errorf("%s snapshot: %+v", p.att.Name(), s)
				}
			}
			if fs := f.Snapshot(); fs.Subnet != "172.31.16.0/20" || fs.Gateway != "172.31.16.1" || fs.DNS == GatewayIP || fs.LeasePrefix != wantPrefix {
				t.Fatalf("fabric snapshot %+v", fs)
			}
		})
	}
}

// The egress policy never relays a custom overlay's own subnet, while the
// default subnet becomes an ordinary private range there.
func TestCustomSubnetEgressPolicy(t *testing.T) {
	never := neverAllowIn(vpcSubnet)
	allow := []netip.Prefix{netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("10.0.0.0/8")}
	for _, tc := range []struct {
		dst  string
		want bool
		why  string
	}{
		{"172.31.16.1", false, "overlay subnet"},
		{"172.31.20.7", false, "overlay subnet"},
		{"172.31.31.255", false, "overlay subnet"},
		{"172.31.32.1", true, "allow"},
		{"10.0.2.15", true, "allow"},
		{"169.254.169.254", false, "link-local"},
	} {
		if got, why := egressVerdictIn(never, ip4(tc.dst), allow, nil); got != tc.want || !strings.Contains(why, tc.why) {
			t.Errorf("%s: %v %q, want %v %q", tc.dst, got, why, tc.want, tc.why)
		}
	}
	if _, err := (&EgressConfig{Allow: []netip.Prefix{netip.MustParsePrefix("10.0.2.0/24")}}).validateIn(vpcSubnet); err != nil {
		t.Errorf("10.0.2.0/24 rejected on a custom subnet: %v", err)
	}

	x := newEgressFixture(t, FabricConfig{Name: "vpc", Provider: "ec2", Subnet: vpcSubnet}, nil, nil)
	for dst, want := range map[string]bool{"172.31.20.7": false, "10.0.2.15": true, "8.8.8.8": true} {
		if got := x.f.offSubnetUnicast(ip4(dst).AsSlice()); got != want {
			t.Errorf("offSubnetUnicast(%s) = %v", dst, got)
		}
	}
	if x.f.egressFlowDestination(ip4("172.31.31.255")) || !x.f.egressFlowDestination(ip4("10.0.2.255")) {
		t.Error("egress flow destinations ignore the custom broadcast address")
	}
	if ok, why := x.f.egress.verdict(ip4("172.31.16.10")); ok || why != "overlay subnet" {
		t.Errorf("fabric verdict for its own subnet: %v %q", ok, why)
	}
	// An in-subnet unleased destination is unroutable, not relayed.
	raw := attachTestPort(t, x.f, AttachConfig{Name: "raw"}, false)
	if err := raw.send(udpFrame(raw.mac(), gatewayMACAddr, raw.att.IP(), "172.31.20.7", 1000, 53, []byte("x"))); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "unroutable", func() bool { return raw.att.Snapshot().UnroutableFramesDropped >= 1 })
	if s := raw.att.Snapshot(); s.EgressDenied != 0 || len(x.dials()) != 0 {
		t.Fatalf("in-subnet frame was relayed: %+v dials %v", s, x.dials())
	}
}

// The reply-routability check follows the subnet: its network, broadcast and
// gateway addresses and anything outside it are unroutable.
func TestCustomSubnetReplyRoutable(t *testing.T) {
	a, _ := newAddressing(vpcSubnet, "ec2")
	for s, want := range map[string]bool{"172.31.16.4": true, "172.31.31.254": true, "172.31.16.0": false, "172.31.16.1": false, "172.31.31.255": false, "10.0.2.15": false} {
		if got := a.replyRoutable(net.ParseIP(s)); got != want {
			t.Errorf("%s: %v", s, got)
		}
	}
}
