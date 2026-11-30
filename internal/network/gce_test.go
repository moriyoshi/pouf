// SPDX-License-Identifier: MIT OR Apache-2.0

package network

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"

	"pouf/internal/provider/gce"
)

func TestGCENameIsScopedToSelectedProvider(t *testing.T) {
	for _, tc := range []struct {
		provider          string
		metadata, allowed bool
	}{
		{"gce", true, true}, {"gce", false, false}, {"ec2", true, false}, {"none", false, false},
	} {
		for _, name := range []string{"metadata.google.internal.", "metadata."} {
			var response dnsmessage.Message
			response.Unpack(dnsReply(dnsQuery(t, name), tc.metadata, tc.provider))
			if tc.allowed {
				if len(response.Answers) != 1 || response.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{169, 254, 169, 254} {
					t.Fatal("GCE metadata DNS missing")
				}
			} else if response.RCode != dnsmessage.RCodeRefused {
				t.Fatal("GCE name exposed without GCE metadata")
			}
		}
	}
}

func TestGCEHTTPOverPrivateNetwork(t *testing.T) {
	service, err := gce.New(gce.Config{InstanceID: "1234567890123456789"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	n, err := New(context.Background(), Config{Metadata: service, MetadataProvider: "gce"})
	if err != nil {
		t.Fatal(err)
	}
	guest := testGuest(t, n)
	httpClient := client(t, guest)
	for _, flavor := range []string{"", "Google"} {
		req, _ := http.NewRequest("GET", "http://"+MetadataIP+"/computeMetadata/v1/instance/id", nil)
		req.Header.Set("Metadata-Flavor", flavor)
		res, err := httpClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		want := 403
		if flavor == "Google" {
			want = 200
			if string(body) != "1234567890123456789" {
				t.Fatal("wrong instance ID")
			}
		}
		if res.StatusCode != want || res.Header.Get("Metadata-Flavor") != "Google" {
			t.Fatalf("status=%d header=%v", res.StatusCode, res.Header)
		}
	}
	if n.Snapshot().MetadataRequests != 2 {
		t.Fatal("metadata request counters missing")
	}
}

func TestGCEPendingPollIsJoinedOnNetworkClose(t *testing.T) {
	service, _ := gce.New(gce.Config{}, nil)
	n, err := New(context.Background(), Config{Metadata: service, MetadataProvider: "gce"})
	if err != nil {
		t.Fatal(err)
	}
	guest := testGuest(t, n)
	httpClient := client(t, guest)
	peerCtx, cancelPeer := context.WithCancel(context.Background())
	defer cancelPeer()
	req, _ := http.NewRequestWithContext(peerCtx, "GET", "http://"+MetadataIP+"/computeMetadata/v1/instance/tags?wait_for_change=true", nil)
	req.Header.Set("Metadata-Flavor", "Google")
	peerDone := make(chan struct{})
	go func() {
		defer close(peerDone)
		res, _ := httpClient.Do(req)
		if res != nil {
			res.Body.Close()
		}
	}()
	deadline := time.Now().Add(time.Second)
	for service.Status().Waiters != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if service.Status().Waiters != 1 {
		t.Fatal("guest long poll did not start")
	}
	done := make(chan struct{})
	go func() { n.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("network waited for long-poll timeout during close")
	}
	if service.Status().Waiters != 0 {
		t.Fatal("network close returned before metadata waiter finished")
	}
	// The peer stack has an independent lifetime; cancellation releases its
	// client even if network teardown discarded the final FIN.
	cancelPeer()
	select {
	case <-peerDone:
	case <-time.After(time.Second):
		t.Fatal("peer request did not cancel")
	}
}

// Exercise DHCP and both DNS transports through the same guest-facing network
// path used by the VM, including the link-local route to the metadata address.
func TestGCEMetadataDNSOverPrivateNetwork(t *testing.T) {
	service, err := gce.New(gce.Config{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	n, err := New(context.Background(), Config{Metadata: service, MetadataProvider: "gce"})
	if err != nil {
		t.Fatal(err)
	}
	guest := testGuest(t, n)
	conn, err := listenUDP(guest, "", 68, true)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	mac, _ := net.ParseMAC(GuestMAC)
	discover, err := dhcpv4.NewDiscovery(mac)
	if err != nil {
		t.Fatal(err)
	}
	offer := exchangeDHCP(t, conn, discover)
	request, err := dhcpv4.NewRequestFromOffer(offer)
	if err != nil {
		t.Fatal(err)
	}
	ack := exchangeDHCP(t, conn, request)
	if got := ack.DNS(); !reflect.DeepEqual(got, []net.IP{net.ParseIP(MetadataIP).To4()}) || n.Snapshot().DNS != MetadataIP {
		t.Fatalf("GCE DNS advertisement: %v, snapshot=%q", got, n.Snapshot().DNS)
	}
	if search := ack.DomainSearch(); search == nil || !reflect.DeepEqual(search.Labels, []string{"google.internal", "pouf.internal"}) {
		t.Fatalf("GCE search domains: %v", search)
	}
	query := dnsQuery(t, "metadata.google.internal.")
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			var c net.Conn
			var err error
			dst := tcpip.FullAddress{NIC: 1, Addr: address(MetadataIP), Port: 53}
			if network == "udp" {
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
			if network == "tcp" {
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
			if network == "udp" {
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
			if len(reply.Answers) != 1 || reply.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{169, 254, 169, 254} {
				t.Fatalf("metadata DNS response: %+v", reply)
			}
		})
	}
	if n.Snapshot().DNSQueries != 2 {
		t.Fatalf("DNS counter: %d", n.Snapshot().DNSQueries)
	}
}

func TestGCEDNSSearchNegativeAnswers(t *testing.T) {
	for _, tc := range []struct {
		name, provider string
		metadata       bool
		want           dnsmessage.RCode
	}{
		{"gateway.google.internal.", "gce", true, dnsmessage.RCodeNameError},
		{"unknown.pouf.internal.", "gce", true, dnsmessage.RCodeNameError},
		{"unknown.google.internal.", "ec2", true, dnsmessage.RCodeRefused},
		{"unknown.google.internal.", "gce", false, dnsmessage.RCodeRefused},
		{"outside.example.", "gce", true, dnsmessage.RCodeRefused},
	} {
		var response dnsmessage.Message
		if err := response.Unpack(dnsReply(dnsQuery(t, tc.name), tc.metadata, tc.provider)); err != nil {
			t.Fatal(err)
		}
		if response.RCode != tc.want {
			t.Errorf("%s (%s): got %v, want %v", tc.name, tc.provider, response.RCode, tc.want)
		}
	}
}

func TestGCEDNSAdvertisementRequiresMetadata(t *testing.T) {
	mac, _ := net.ParseMAC(GuestMAC)
	request, err := dhcpv4.NewDiscovery(mac)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		provider string
		metadata bool
	}{
		{"gce", false}, {"ec2", true}, {"azure", true},
	} {
		offer := dhcpReplyProfile(request, tc.metadata, tc.provider)
		if offer == nil || !reflect.DeepEqual(offer.DNS(), []net.IP{net.ParseIP(GatewayIP).To4()}) || offer.DomainSearch() != nil {
			t.Errorf("unexpected DNS options for provider=%s metadata=%v", tc.provider, tc.metadata)
		}
	}
}
