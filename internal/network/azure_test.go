// SPDX-License-Identifier: MIT OR Apache-2.0

package network

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"pouf/internal/provider/azure"
)

func TestAzureServicesUseDestinationAddress(t *testing.T) {
	// A forged Host header must never switch between IMDS and WireServer.
	svc, err := azure.New(azure.Config{VMID: "12345678-1234-4234-8234-123456789abc"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	n, err := New(context.Background(), Config{MetadataProvider: "azure", Metadata: svc, WireServer: svc.WireHandler(), HostPlugin: svc.HostPluginHandler()})
	if err != nil {
		t.Fatal(err)
	}
	guest := testGuest(t, n)
	httpClient := client(t, guest)
	cases := []struct {
		ip, host, path, header, value string
		code                          int
	}{
		{MetadataIP, WireServerIP, "/metadata/instance?api-version=2021-08-01", "Metadata", "true", 200},
		{WireServerIP, MetadataIP, "/machine/?comp=goalstate", "x-ms-version", "2012-11-30", 200},
		{MetadataIP, WireServerIP, "/machine/?comp=goalstate", "Metadata", "true", 400},
		{WireServerIP, MetadataIP, "/metadata/instance?api-version=2021-08-01", "x-ms-version", "2012-11-30", 404},
	}
	for _, tc := range cases {
		req, _ := http.NewRequest("GET", "http://"+tc.ip+tc.path, nil)
		req.Host = tc.host
		req.Header.Set(tc.header, tc.value)
		out, err := httpClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, out.Body)
		out.Body.Close()
		if out.StatusCode != tc.code {
			t.Fatalf("%s%s with host %s: %d", tc.ip, tc.path, tc.host, out.StatusCode)
		}
	}
	pluginReq, _ := http.NewRequest("GET", "http://"+WireServerIP+":32526/versions", nil)
	pluginReq.Host = MetadataIP
	pluginResp, err := httpClient.Do(pluginReq)
	if err != nil {
		t.Fatal(err)
	}
	pluginResp.Body.Close()
	if pluginResp.StatusCode != 200 {
		t.Fatalf("host plugin status %d", pluginResp.StatusCode)
	}
	got := n.Snapshot()
	if got.WireServerRequests != 2 || got.HostPluginRequests != 1 || got.MetadataRequests != 2 || got.WireServerURL != "http://"+WireServerIP || got.SSHAddress != "" {
		t.Fatalf("network evidence: %+v", got)
	}
	if fabric := svc.Snapshot(); fabric.GoalStates != 1 || fabric.Ready != 0 {
		t.Fatalf("fabric state: %+v", fabric)
	}
	// Another private stack has no Azure address or WireServer.
	other, otherGuest := newFixture(t, false)
	req, _ := http.NewRequest("GET", "http://"+WireServerIP+"/?comp=versions", nil)
	out, err := client(t, otherGuest).Do(req)
	if err == nil {
		out.Body.Close()
		t.Fatal("WireServer reached from a non-Azure stack")
	}
	if other.Snapshot().WireServerURL != "" {
		t.Fatal("non-Azure run advertises WireServer")
	}
	pluginReq, _ = http.NewRequest("GET", "http://"+WireServerIP+":32526/versions", nil)
	if out, err := client(t, otherGuest).Do(pluginReq); err == nil {
		out.Body.Close()
		t.Fatal("host plugin reached from a non-Azure stack")
	}
	// Cancellation joins both HTTP servers and leaves counters readable.
	n.Close()
	if n.Snapshot().WireServerRequests != 2 {
		t.Fatal("counter lost on shutdown")
	}
}
func TestWireServerRequiresAzureMetadata(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	for _, cfg := range []Config{
		{HostPlugin: handler},
		{WireServer: handler},
		{MetadataProvider: "ec2", Metadata: handler, WireServer: handler},
		{MetadataProvider: "azure", WireServer: handler},
	} {
		n, err := New(context.Background(), cfg)
		if err == nil {
			n.Close()
			t.Fatalf("accepted invalid WireServer configuration: %+v", cfg)
		}
	}
}
func TestAzureDHCPDiscoveryAndRoutes(t *testing.T) {
	mac, _ := net.ParseMAC(GuestMAC)
	discover, err := dhcpv4.NewDiscovery(mac)
	if err != nil {
		t.Fatal(err)
	}
	for _, profile := range []string{"ec2", "gce", "azure", ""} {
		reply := dhcpReplyProfile(discover, true, profile)
		if reply == nil {
			t.Fatal("no DHCP response")
		}
		option := reply.Options.Get(dhcpv4.GenericOptionCode(245))
		if profile == "azure" {
			if !net.IP(option).Equal(net.ParseIP(WireServerIP)) {
				t.Fatalf("option 245: %v", option)
			}
		} else if option != nil {
			t.Fatalf("%s leaked Azure discovery", profile)
		}
		// Inspect the encoded classless routes through the parser.
		routes := reply.ClasslessStaticRoute()
		found := false
		for _, route := range routes {
			if strings.Split(route.Dest.String(), "/")[0] == WireServerIP {
				found = true
				ones, bits := route.Dest.Mask.Size()
				if ones != 32 || bits != 32 || !route.Router.Equal(net.ParseIP(GatewayIP)) {
					t.Fatalf("bad WireServer route: %+v", route)
				}
			}
		}
		if found != (profile == "azure") {
			t.Fatalf("%s WireServer route present: %t", profile, found)
		}
	}
}

func TestAzurePlatformDNSOverPrivateNetwork(t *testing.T) {
	svc, err := azure.New(azure.Config{VMID: "12345678-1234-4234-8234-123456789abc"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	n, err := New(context.Background(), Config{MetadataProvider: "azure", Metadata: svc, WireServer: svc.WireHandler()})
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
	if !reflect.DeepEqual(ack.DNS(), []net.IP{net.ParseIP(WireServerIP).To4()}) || n.Snapshot().DNS != WireServerIP {
		t.Fatalf("Azure DNS advertisement: %v, snapshot=%q", ack.DNS(), n.Snapshot().DNS)
	}
	query := dnsQuery(t, "gateway.pouf.internal.")
	for _, protocol := range []string{"udp", "tcp"} {
		t.Run(protocol, func(t *testing.T) {
			dst := tcpip.FullAddress{NIC: 1, Addr: address(WireServerIP), Port: 53}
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
				t.Fatalf("Azure DNS response: %+v", reply)
			}
		})
	}
	if n.Snapshot().DNSQueries != 2 {
		t.Fatalf("DNS queries: %d", n.Snapshot().DNSQueries)
	}
}

func TestAzureDNSWithoutWireServerUsesGateway(t *testing.T) {
	svc, err := azure.New(azure.Config{VMID: "12345678-1234-4234-8234-123456789abc"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	n, err := New(context.Background(), Config{MetadataProvider: "azure", Metadata: svc})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if n.Snapshot().DNS != GatewayIP {
		t.Fatalf("DNS: %s", n.Snapshot().DNS)
	}
}
