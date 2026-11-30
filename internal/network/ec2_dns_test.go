// SPDX-License-Identifier: MIT OR Apache-2.0

package network

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"reflect"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

func TestEC2LinkLocalDNSOverPrivateNetwork(t *testing.T) {
	// DNS remains available even when EC2 metadata itself is disabled.
	n, err := New(context.Background(), Config{MetadataProvider: "ec2"})
	if err != nil {
		t.Fatal(err)
	}
	guest := testGuest(t, n)
	dhcp, err := listenUDP(guest, "", 68, true)
	if err != nil {
		t.Fatal(err)
	}
	defer dhcp.Close()
	_ = dhcp.SetDeadline(time.Now().Add(2 * time.Second))
	mac, _ := net.ParseMAC(GuestMAC)
	discover, err := dhcpv4.NewDiscovery(mac)
	if err != nil {
		t.Fatal(err)
	}
	offer := exchangeDHCP(t, dhcp, discover)
	request, err := dhcpv4.NewRequestFromOffer(offer)
	if err != nil {
		t.Fatal(err)
	}
	ack := exchangeDHCP(t, dhcp, request)
	if !reflect.DeepEqual(ack.DNS(), []net.IP{net.ParseIP(GatewayIP).To4()}) || n.Snapshot().DNS != GatewayIP {
		t.Fatalf("EC2 DNS advertisement: %v, snapshot=%q", ack.DNS(), n.Snapshot().DNS)
	}
	found := false
	for _, route := range ack.ClasslessStaticRoute() {
		ones, bits := route.Dest.Mask.Size()
		if route.Dest.IP.Equal(net.ParseIP(EC2DNSIP)) && ones == 32 && bits == 32 && route.Router.Equal(net.ParseIP(GatewayIP)) {
			found = true
		}
	}
	if !found {
		t.Fatal("missing EC2 link-local DNS host route")
	}
	query := dnsQuery(t, "gateway.pouf.internal.")
	for _, protocol := range []string{"udp", "tcp"} {
		t.Run(protocol, func(t *testing.T) {
			dst := tcpip.FullAddress{NIC: 1, Addr: address(EC2DNSIP), Port: 53}
			var c net.Conn
			var err error
			if protocol == "udp" {
				c, err = gonet.DialUDP(guest, nil, &dst, ipv4.ProtocolNumber)
			} else {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				c, err = gonet.DialContextTCP(ctx, guest, dst, ipv4.ProtocolNumber)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			if protocol == "tcp" {
				var prefix [2]byte
				binary.BigEndian.PutUint16(prefix[:], uint16(len(query)))
				if err := writeAll(c, prefix[:]); err != nil {
					t.Fatal(err)
				}
			}
			if err := writeAll(c, query); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 4096)
			var size int
			if protocol == "udp" {
				size, err = c.Read(buf)
			} else {
				var prefix [2]byte
				if _, err = io.ReadFull(c, prefix[:]); err == nil {
					size = int(binary.BigEndian.Uint16(prefix[:]))
					if size > len(buf) {
						t.Fatalf("oversized DNS reply: %d", size)
					}
					_, err = io.ReadFull(c, buf[:size])
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			var reply dnsmessage.Message
			if err := reply.Unpack(buf[:size]); err != nil {
				t.Fatal(err)
			}
			if len(reply.Answers) != 1 || reply.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{10, 0, 2, 2} {
				t.Fatalf("EC2 DNS reply: %+v", reply)
			}
		})
	}
	if n.Snapshot().DNSQueries != 2 {
		t.Fatalf("DNS query count: %d", n.Snapshot().DNSQueries)
	}
}

func TestEC2LinkLocalDNSRouteIsScoped(t *testing.T) {
	mac, _ := net.ParseMAC(GuestMAC)
	discover, err := dhcpv4.NewDiscovery(mac)
	if err != nil {
		t.Fatal(err)
	}
	for _, profile := range []string{"", "gce", "azure"} {
		reply := dhcpReplyProfile(discover, true, profile)
		for _, route := range reply.ClasslessStaticRoute() {
			if route.Dest.IP.Equal(net.ParseIP(EC2DNSIP)) {
				t.Fatalf("EC2 DNS route in profile %q", profile)
			}
		}
	}
}
