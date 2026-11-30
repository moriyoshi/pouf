// SPDX-License-Identifier: MIT OR Apache-2.0

package network

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"golang.org/x/net/dns/dnsmessage"
)

func expectNoNetworkError(t *testing.T, n *Network, wait time.Duration) {
	t.Helper()
	select {
	case err := <-n.Errors():
		t.Fatalf("guest-sourced packet reported as a network failure: %v", err)
	case <-time.After(wait):
	}
}

func waitUnroutable(t *testing.T, n *Network, want uint64) {
	t.Helper()
	until := time.Now().Add(2 * time.Second)
	for n.Snapshot().UnroutableGuestReplies < want && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if got := n.Snapshot().UnroutableGuestReplies; got != want {
		t.Fatalf("unroutable guest replies: %d, want %d", got, want)
	}
}

// A guest DNS query from an address outside the private subnet cannot be
// answered; it is dropped and counted rather than failing the network, and
// the server keeps answering on-subnet queries.
func TestOffSubnetDNSSourceIsDropped(t *testing.T) {
	n, err := New(context.Background(), Config{})
	if err != nil {
		t.Fatal(err)
	}
	guest := testGuest(t, n)
	if err := addAddress(guest, "192.0.2.1", 32); err != nil {
		t.Fatal(err)
	}
	off, err := listenUDP(guest, "192.0.2.1", 5353, false)
	if err != nil {
		t.Fatal(err)
	}
	defer off.Close()
	if _, err := off.WriteTo(dnsQuery(t, "gateway.pouf.internal."), &net.UDPAddr{IP: net.ParseIP(GatewayIP), Port: 53}); err != nil {
		t.Fatal(err)
	}
	expectNoNetworkError(t, n, 300*time.Millisecond)
	waitUnroutable(t, n, 1)

	on, err := listenUDP(guest, GuestIP, 5354, false)
	if err != nil {
		t.Fatal(err)
	}
	defer on.Close()
	_ = on.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := on.WriteTo(dnsQuery(t, "gateway.pouf.internal."), &net.UDPAddr{IP: net.ParseIP(GatewayIP), Port: 53}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	size, _, err := on.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	var response dnsmessage.Message
	if err := response.Unpack(buf[:size]); err != nil || len(response.Answers) != 1 {
		t.Fatalf("on-subnet DNS after drop: %+v %v", response, err)
	}
	if n.Snapshot().DNSQueries != 2 {
		t.Fatalf("DNS queries: %d", n.Snapshot().DNSQueries)
	}
}

// DHCP replies are unicast only to the fixed lease; an off-subnet ciaddr gets
// a broadcast reply instead of an unroutable unicast that failed the network.
func TestDHCPOffSubnetClientAddressBroadcasts(t *testing.T) {
	n, guest := newFixture(t, false)
	conn, err := listenUDP(guest, "", 68, true)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	mac, _ := net.ParseMAC(GuestMAC)
	inform, err := dhcpv4.NewInform(mac, net.IPv4(192, 0, 2, 1))
	if err != nil {
		t.Fatal(err)
	}
	ack := exchangeDHCP(t, conn, inform)
	if ack.MessageType() != dhcpv4.MessageTypeAck {
		t.Fatalf("inform reply: %s", ack.Summary())
	}
	waitUnroutable(t, n, 1)
	expectNoNetworkError(t, n, 200*time.Millisecond)

	// The leased address is still answered by unicast and not counted.
	renew, err := dhcpv4.NewInform(mac, net.ParseIP(GuestIP))
	if err != nil {
		t.Fatal(err)
	}
	if reply := exchangeDHCP(t, conn, renew); reply.MessageType() != dhcpv4.MessageTypeAck {
		t.Fatalf("lease inform reply: %s", reply.Summary())
	}
	waitUnroutable(t, n, 1)
	expectNoNetworkError(t, n, 100*time.Millisecond)
}

func TestGuestReplyRoutable(t *testing.T) {
	for ip, want := range map[string]bool{
		GuestIP: true, "10.0.2.99": true, "10.0.2.1": true,
		"10.0.2.0": false, "10.0.2.255": false, GatewayIP: false,
		"192.0.2.1": false, MetadataIP: false, "255.255.255.255": false, "::1": false,
	} {
		if got := guestReplyRoutable(net.ParseIP(ip)); got != want {
			t.Errorf("%s: %v, want %v", ip, got, want)
		}
	}
	if guestReplyRoutable(nil) {
		t.Error("nil address routable")
	}
}
