// SPDX-License-Identifier: MIT OR Apache-2.0

package network

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/ethernet"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const liveness = 10 * time.Second

func newTestFabric(t *testing.T, cfg FabricConfig) *Fabric {
	t.Helper()
	f, err := NewFabric(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Close)
	return f
}

// testPort is one synthetic guest connected to an attachment's Unix socket.
// With a stack it behaves like a VM; without one it only records frames and
// sends the raw frames a test writes.
type testPort struct {
	t     *testing.T
	att   *Attachment
	stack *stack.Stack
	conn  net.Conn

	wmu sync.Mutex
	rmu sync.Mutex
	rx  [][]byte
}

func attachTestPort(t *testing.T, f *Fabric, cfg AttachConfig, withStack bool) *testPort {
	t.Helper()
	cfg.SocketPath = filepath.Join(t.TempDir(), "p.sock")
	att, err := f.Attach(cfg)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("unix", cfg.SocketPath)
	if err != nil {
		t.Fatal(err)
	}
	p := &testPort{t: t, att: att, conn: conn}
	ctx, cancel := context.WithCancel(context.Background())
	var link *channel.Endpoint
	if withStack {
		mac, _ := net.ParseMAC(att.MAC())
		link = channel.New(256, MTU+header.EthernetMinimumSize, tcpip.LinkAddress(mac))
		p.stack = stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, arp.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
		})
		if err := p.stack.CreateNIC(1, ethernet.New(link)); err != nil {
			t.Fatal(err)
		}
		// The guest starts on its lease with the subnet's mask, as if
		// configured by a /N DHCP lease; applyLease can reconfigure it.
		subnet := f.Subnet()
		if err := addAddress(p.stack, att.IP(), subnet.Bits()); err != nil {
			t.Fatal(err)
		}
		p.stack.SetRouteTable([]tcpip.Route{
			{Destination: tcpip.AddressWithPrefix{Address: address(subnet.Addr().String()), PrefixLen: subnet.Bits()}.Subnet(), NIC: 1},
			{Destination: tcpip.AddressWithPrefix{Address: address("255.255.255.255"), PrefixLen: 32}.Subnet(), NIC: 1},
			{Destination: tcpip.AddressWithPrefix{Address: address("0.0.0.0"), PrefixLen: 0}.Subnet(), Gateway: address(f.Gateway().String()), NIC: 1},
		})
	}
	var wg sync.WaitGroup
	if withStack {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				pkt := link.ReadContext(ctx)
				if pkt == nil {
					return
				}
				view := pkt.ToView()
				pkt.DecRef()
				err := p.send(view.AsSlice())
				view.Release()
				if err != nil {
					return
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			data, err := readFrame(conn)
			if err != nil {
				return
			}
			p.rmu.Lock()
			p.rx = append(p.rx, data)
			p.rmu.Unlock()
			if withStack {
				pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
				link.InjectInbound(0, pkt)
				pkt.DecRef()
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = conn.Close()
		wg.Wait()
		if withStack {
			p.stack.Close()
			link.Close()
			p.stack.Wait()
		}
	})
	return p
}

func (p *testPort) send(frame []byte) error {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	return writeFrame(p.conn, frame)
}

func (p *testPort) mac() net.HardwareAddr { m, _ := net.ParseMAC(p.att.MAC()); return m }

// waitFrame polls the frames received so far; the deadline is for liveness only.
func (p *testPort) waitFrame(pred func([]byte) bool) bool {
	until := time.Now().Add(liveness)
	for time.Now().Before(until) {
		if p.anyFrame(pred) {
			return true
		}
		time.Sleep(time.Millisecond)
	}
	return false
}

func (p *testPort) anyFrame(pred func([]byte) bool) bool {
	p.rmu.Lock()
	defer p.rmu.Unlock()
	for _, fr := range p.rx {
		if pred(fr) {
			return true
		}
	}
	return false
}

func (p *testPort) dialTCP(ctx context.Context, addr string) (net.Conn, error) {
	host, port, _ := net.SplitHostPort(addr)
	var n int
	_, _ = fmt.Sscan(port, &n)
	return gonet.DialContextTCP(ctx, p.stack, tcpip.FullAddress{NIC: 1, Addr: address(host), Port: uint16(n)}, ipv4.ProtocolNumber)
}

func (p *testPort) get(url string) (int, string, error) {
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		return p.dialTCP(ctx, addr)
	}}, Timeout: liveness}
	resp, err := client.Get(url)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), nil
}

func (p *testPort) dns(name string) (net.IP, dnsmessage.RCode) {
	p.t.Helper()
	conn, err := gonet.DialUDP(p.stack, nil, &tcpip.FullAddress{NIC: 1, Addr: address(p.att.Gateway()), Port: 53}, ipv4.ProtocolNumber)
	if err != nil {
		p.t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(liveness))
	if _, err := conn.Write(dnsQuery(p.t, name)); err != nil {
		p.t.Fatal(err)
	}
	buf := make([]byte, 4096)
	size, err := conn.Read(buf)
	if err != nil {
		p.t.Fatal(err)
	}
	var msg dnsmessage.Message
	if err := msg.Unpack(buf[:size]); err != nil {
		p.t.Fatal(err)
	}
	for _, answer := range msg.Answers {
		if a, ok := answer.Body.(*dnsmessage.AResource); ok {
			return net.IP(a.A[:]), msg.Header.RCode
		}
	}
	return nil, msg.Header.RCode
}

func (p *testPort) dhcp(request *dhcpv4.DHCPv4) *dhcpv4.DHCPv4 {
	p.t.Helper()
	conn, err := listenUDP(p.stack, "", 68, true)
	if err != nil {
		p.t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(liveness))
	return exchangeDHCP(p.t, conn, request)
}

// echo sends an ICMP echo request from this guest and waits for the reply.
func (p *testPort) echo(dst string) error {
	var q waiter.Queue
	ep, tcpErr := p.stack.NewEndpoint(icmp.ProtocolNumber4, ipv4.ProtocolNumber, &q)
	if tcpErr != nil {
		return fmt.Errorf("%s", tcpErr)
	}
	conn := gonet.NewUDPConn(&q, ep)
	defer conn.Close()
	if tcpErr := ep.Connect(tcpip.FullAddress{NIC: 1, Addr: address(dst)}); tcpErr != nil {
		return fmt.Errorf("%s", tcpErr)
	}
	_ = conn.SetDeadline(time.Now().Add(liveness))
	packet := make([]byte, header.ICMPv4MinimumSize+4)
	h := header.ICMPv4(packet)
	h.SetType(header.ICMPv4Echo)
	h.SetSequence(7)
	copy(packet[header.ICMPv4MinimumSize:], "ping")
	// ARP resolution may drop the first datagram; retry until the deadline.
	buf := make([]byte, 256)
	for {
		if _, err := conn.Write(packet); err != nil {
			return err
		}
		_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		size, err := conn.Read(buf)
		if err == nil && header.ICMPv4(buf[:size]).Type() == header.ICMPv4EchoReply {
			return nil
		}
		if dl, _ := ctxDeadlineExceeded(err); dl {
			continue
		}
		if err != nil {
			return err
		}
	}
}

func ctxDeadlineExceeded(err error) (bool, error) {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout(), err
}

func hasDHCPReply(frame []byte) bool { _, ok := dhcpClientReply(frame); return ok }

func TestFabricDHCPLeasesByMAC(t *testing.T) {
	f := newTestFabric(t, FabricConfig{Provider: "ec2"})
	a := attachTestPort(t, f, AttachConfig{Name: "a"}, true)
	b := attachTestPort(t, f, AttachConfig{Name: "b"}, true)
	if a.att.IP() == b.att.IP() || a.att.MAC() == b.att.MAC() {
		t.Fatalf("leases not distinct: %s %s", a.att.IP(), b.att.IP())
	}
	// An unknown chaddr gets no reply. Replies are ordered, so if the next
	// reply read answers the legitimate request, the unknown one was ignored.
	unknown, _ := net.ParseMAC("52:54:00:99:99:99")
	ghost, _ := dhcpv4.NewDiscovery(unknown)
	conn, err := listenUDP(a.stack, "", 68, true)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(liveness))
	if _, err := conn.WriteTo(ghost.ToBytes(), &net.UDPAddr{IP: net.IPv4bcast, Port: 67}); err != nil {
		t.Fatal(err)
	}
	// A port may not solicit another port's lease: chaddr is bound to the
	// sending port's MAC, so this never reaches the DHCP server.
	stolen, _ := dhcpv4.NewDiscovery(b.mac())
	if _, err := conn.WriteTo(stolen.ToBytes(), &net.UDPAddr{IP: net.IPv4bcast, Port: 67}); err != nil {
		t.Fatal(err)
	}
	discoverA, _ := dhcpv4.NewDiscovery(a.mac())
	offerA := exchangeDHCP(t, conn, discoverA) // fails on a foreign transaction ID
	if spoofed := a.att.Snapshot().SpoofedFramesDropped; spoofed != 2 {
		t.Fatalf("foreign-chaddr DHCP frames dropped: %d, want 2", spoofed)
	}
	if offerA.MessageType() != dhcpv4.MessageTypeOffer || !offerA.YourIPAddr.Equal(net.ParseIP(a.att.IP())) {
		t.Fatalf("offer for A: %s", offerA.Summary())
	}
	requestA, _ := dhcpv4.NewRequestFromOffer(offerA)
	if ack := exchangeDHCP(t, conn, requestA); ack.MessageType() != dhcpv4.MessageTypeAck || !ack.YourIPAddr.Equal(net.ParseIP(a.att.IP())) {
		t.Fatalf("ack for A: %s", ack.Summary())
	}
	discoverB, _ := dhcpv4.NewDiscovery(b.mac())
	offerB := b.dhcp(discoverB)
	if offerB.MessageType() != dhcpv4.MessageTypeOffer || !offerB.YourIPAddr.Equal(net.ParseIP(b.att.IP())) {
		t.Fatalf("offer for B: %s", offerB.Summary())
	}
	if as, bs := a.att.Snapshot(), b.att.Snapshot(); as.DHCPOffers != 1 || as.DHCPACKs != 1 || bs.DHCPOffers != 1 || bs.DHCPACKs != 0 {
		t.Fatalf("lease counters: A %+v B %+v", as, bs)
	}
	// A's reply left only A's port. B's echo reply is queued behind anything
	// wrongly flooded to B, so once it arrives the port has seen all earlier
	// DHCP traffic.
	if err := b.echo(GatewayIP); err != nil {
		t.Fatal(err)
	}
	var offersToB int
	b.rmu.Lock()
	for _, fr := range b.rx {
		if chaddr, ok := dhcpClientReply(fr); ok && chaddr == a.att.macKey {
			offersToB++
		}
	}
	b.rmu.Unlock()
	if offersToB != 0 {
		t.Fatalf("B's port received %d DHCP replies for A", offersToB)
	}
	if !a.anyFrame(hasDHCPReply) {
		t.Fatal("A's port saw no DHCP reply")
	}
}

func frameARP(fr []byte) (op uint16, sha, spa []byte, ok bool) {
	if len(fr) < 42 || fr[12] != 0x08 || fr[13] != 0x06 {
		return 0, nil, nil, false
	}
	return binary.BigEndian.Uint16(fr[20:22]), fr[22:28], fr[28:32], true
}

// TestFabricProxyARPPerProvider checks the provider rule table: the MAC the
// fabric answers ARP with for a peer, and the MACs a receiver sees.
func TestFabricProxyARPPerProvider(t *testing.T) {
	for _, tc := range []struct {
		provider string
		visible  func(p *testPort) string
	}{
		{"ec2", func(p *testPort) string { return p.att.MAC() }},
		{"", func(p *testPort) string { return p.att.MAC() }},
		{"gce", func(*testPort) string { return GatewayMAC }},
		{"azure", func(*testPort) string { return "12:34:56:78:9a:bc" }},
	} {
		t.Run("provider="+tc.provider, func(t *testing.T) {
			f := newTestFabric(t, FabricConfig{Provider: tc.provider})
			a := attachTestPort(t, f, AttachConfig{Name: "a"}, true)
			b := attachTestPort(t, f, AttachConfig{Name: "b"}, true)
			if err := a.echo(b.att.IP()); err != nil {
				t.Fatalf("A to B echo: %v", err)
			}
			if err := b.echo(a.att.IP()); err != nil {
				t.Fatalf("B to A echo: %v", err)
			}
			ln, err := gonet.ListenTCP(b.stack, tcpip.FullAddress{NIC: 1, Port: 8080}, ipv4.ProtocolNumber)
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
				_, _ = io.Copy(c, c)
			}()
			ctx, cancel := context.WithTimeout(context.Background(), liveness)
			defer cancel()
			c, err := a.dialTCP(ctx, b.att.IP()+":8080")
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(liveness))
			if _, err := c.Write([]byte("hello b")); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, 7)
			if _, err := io.ReadFull(c, got); err != nil || string(got) != "hello b" {
				t.Fatalf("TCP echo: %q %v", got, err)
			}
			// A learned B's address through the fabric's ARP reply.
			wantARP := tc.visible(b)
			if !a.anyFrame(func(fr []byte) bool {
				op, sha, spa, ok := frameARP(fr)
				return ok && op == 2 && bytes.Equal(spa, net.ParseIP(b.att.IP()).To4()) && net.HardwareAddr(sha).String() == wantARP && net.HardwareAddr(fr[6:12]).String() == wantARP
			}) {
				t.Fatalf("A saw no ARP reply for B from %s", wantARP)
			}
			// B saw A's ICMP request from the provider's source MAC, addressed
			// to B's lease MAC, with the IP packet untouched.
			wantSrc := tc.visible(a)
			if !b.anyFrame(func(fr []byte) bool {
				ip, ihl, ok := ipv4Datagram(fr)
				return ok && ip[9] == 1 && ip[ihl] == 8 && bytes.Equal(ip[12:16], net.ParseIP(a.att.IP()).To4()) &&
					net.HardwareAddr(fr[6:12]).String() == wantSrc && net.HardwareAddr(fr[0:6]).String() == b.att.MAC()
			}) {
				t.Fatalf("B saw no echo request from %s", wantSrc)
			}
			// No guest ever sees another guest's ARP request or broadcast; both
			// ports received unicast IPv4 and ARP replies only.
			for _, p := range []*testPort{a, b} {
				p.rmu.Lock()
				for _, fr := range p.rx {
					if isGroupMAC(fr) {
						t.Errorf("%s received a broadcast or multicast frame: %x", p.att.Name(), fr)
					}
					if op, _, spa, ok := frameARP(fr); ok && op == 1 {
						t.Errorf("%s received an ARP request for %v", p.att.Name(), net.IP(spa))
					}
				}
				p.rmu.Unlock()
			}
			if a.att.Snapshot().SpoofedFramesDropped != 0 || b.att.Snapshot().SpoofedFramesDropped != 0 || a.att.Snapshot().UnroutableFramesDropped != 0 {
				t.Fatal("legitimate guest traffic dropped")
			}
		})
	}
}

// TestFabricUnroutableAndConsumedFrames sends broadcasts and ARP that must be
// consumed, then a routed frame as an ordering barrier.
func TestFabricUnroutableAndConsumedFrames(t *testing.T) {
	f := newTestFabric(t, FabricConfig{Provider: "ec2"})
	a := attachTestPort(t, f, AttachConfig{Name: "a"}, false)
	b := attachTestPort(t, f, AttachConfig{Name: "b"}, false)
	gw := gatewayMACAddr
	bcast := net.HardwareAddr{255, 255, 255, 255, 255, 255}
	other, _ := net.ParseMAC("52:54:00:aa:bb:cc")
	for _, fr := range [][]byte{
		udpFrame(a.mac(), bcast, a.att.IP(), "10.0.2.255", 1000, 2000, []byte("x")), // non-DHCP broadcast
		arpFrame(a.mac(), a.mac(), a.att.IP(), "10.0.2.200"),                        // unleased target
		arpFrame(a.mac(), a.mac(), a.att.IP(), a.att.IP()),                          // gratuitous
		arpFrame(a.mac(), a.mac(), "0.0.0.0", b.att.IP()),                           // probe
	} {
		if err := a.send(fr); err != nil {
			t.Fatal(err)
		}
	}
	for _, fr := range [][]byte{
		udpFrame(a.mac(), gw, a.att.IP(), "10.0.2.200", 1000, 2000, []byte("x")),  // unleased IP
		udpFrame(a.mac(), other, a.att.IP(), b.att.IP(), 1000, 2000, []byte("x")), // MAC never learned
		udpFrame(a.mac(), gw, a.att.IP(), "8.8.8.8", 1000, 2000, []byte("x")),     // no egress
		udpFrame(a.mac(), other, a.att.IP(), GatewayIP, 1000, 2000, []byte("x")),  // service, wrong MAC
	} {
		if err := a.send(fr); err != nil {
			t.Fatal(err)
		}
	}
	// A request for B's address is answered by the fabric (ec2: B's MAC).
	if err := a.send(arpFrame(a.mac(), a.mac(), a.att.IP(), b.att.IP())); err != nil {
		t.Fatal(err)
	}
	if !a.waitFrame(func(fr []byte) bool {
		op, sha, _, ok := frameARP(fr)
		return ok && op == 2 && net.HardwareAddr(sha).String() == b.att.MAC()
	}) {
		t.Fatal("no proxy ARP reply for B")
	}
	// Barrier: the same reader goroutine judged every earlier frame.
	if err := a.send(udpFrame(a.mac(), b.mac(), a.att.IP(), b.att.IP(), 1000, 2000, []byte("ok"))); err != nil {
		t.Fatal(err)
	}
	if !b.waitFrame(func(fr []byte) bool { _, _, ok := ipv4Datagram(fr); return ok }) {
		t.Fatal("routed frame never reached B")
	}
	b.rmu.Lock()
	if len(b.rx) != 1 {
		t.Errorf("B received %d frames, want only the routed one", len(b.rx))
	}
	if len(b.rx) > 0 && (net.HardwareAddr(b.rx[0][6:12]).String() != a.att.MAC() || net.HardwareAddr(b.rx[0][0:6]).String() != b.att.MAC()) {
		t.Errorf("routed frame MACs: %x", b.rx[0][:12])
	}
	b.rmu.Unlock()
	a.rmu.Lock()
	if len(a.rx) != 1 {
		t.Errorf("A received %d frames, want only the proxy ARP reply", len(a.rx))
	}
	a.rmu.Unlock()
	if got := a.att.Snapshot().UnroutableFramesDropped; got != 4 {
		t.Fatalf("unroutable frames: %d, want 4", got)
	}
	if a.att.Snapshot().SpoofedFramesDropped != 0 {
		t.Fatal("unexpected spoof count")
	}
}

func TestFabricMetadataDispatchByRemoteIP(t *testing.T) {
	f := newTestFabric(t, FabricConfig{Provider: "ec2", Metadata: true})
	reply := func(s string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, s) })
	}
	a := attachTestPort(t, f, AttachConfig{Name: "a", Metadata: reply("metadata for a")}, true)
	b := attachTestPort(t, f, AttachConfig{Name: "b", Metadata: reply("metadata for b")}, true)
	c := attachTestPort(t, f, AttachConfig{Name: "c"}, true)
	for i := 0; i < 2; i++ {
		if code, body, err := a.get("http://" + MetadataIP + "/"); err != nil || code != 200 || body != "metadata for a" {
			t.Fatalf("A: %d %q %v", code, body, err)
		}
	}
	if code, body, err := b.get("http://" + MetadataIP + "/"); err != nil || code != 200 || body != "metadata for b" {
		t.Fatalf("B: %d %q %v", code, body, err)
	}
	if code, _, err := c.get("http://" + MetadataIP + "/"); err != nil || code != 404 {
		t.Fatalf("C without a handler: %d %v", code, err)
	}
	if as, bs, cs := a.att.Snapshot(), b.att.Snapshot(), c.att.Snapshot(); as.MetadataRequests != 2 || bs.MetadataRequests != 1 || cs.MetadataRequests != 0 || cs.MetadataURL != "" || as.MetadataURL == "" {
		t.Fatalf("metadata counters: A %d B %d C %d", as.MetadataRequests, bs.MetadataRequests, cs.MetadataRequests)
	}
}

func TestFabricWireServerAndHostPluginDispatch(t *testing.T) {
	f := newTestFabric(t, FabricConfig{Provider: "azure", Metadata: true, WireServer: true, HostPlugin: true})
	reply := func(s string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, s) })
	}
	a := attachTestPort(t, f, AttachConfig{Name: "a", Metadata: reply("imds a"), WireServer: reply("wire a"), HostPlugin: reply("plugin a")}, true)
	b := attachTestPort(t, f, AttachConfig{Name: "b", Metadata: reply("imds b"), WireServer: reply("wire b")}, true)
	for _, tc := range []struct {
		p    *testPort
		url  string
		code int
		body string
	}{
		{a, "http://" + WireServerIP + "/", 200, "wire a"},
		{b, "http://" + WireServerIP + "/", 200, "wire b"},
		{a, fmt.Sprintf("http://%s:%d/", WireServerIP, HostPluginPort), 200, "plugin a"},
		{b, fmt.Sprintf("http://%s:%d/", WireServerIP, HostPluginPort), 404, ""},
		{b, "http://" + MetadataIP + "/", 200, "imds b"},
	} {
		code, body, err := tc.p.get(tc.url)
		if err != nil || code != tc.code || (tc.code == 200 && body != tc.body) {
			t.Fatalf("%s %s: %d %q %v", tc.p.att.IP(), tc.url, code, body, err)
		}
	}
	as, bs := a.att.Snapshot(), b.att.Snapshot()
	if as.WireServerRequests != 1 || as.HostPluginRequests != 1 || as.MetadataRequests != 0 ||
		bs.WireServerRequests != 1 || bs.HostPluginRequests != 0 || bs.MetadataRequests != 1 {
		t.Fatalf("counters: A %+v B %+v", as, bs)
	}
}

func TestFabricDNSNamesAndRequester(t *testing.T) {
	f := newTestFabric(t, FabricConfig{})
	a := attachTestPort(t, f, AttachConfig{Name: "alpha"}, true)
	b := attachTestPort(t, f, AttachConfig{Name: "beta-2"}, true)
	for _, tc := range []struct {
		from  *testPort
		name  string
		want  string
		rcode dnsmessage.RCode
	}{
		{a, "alpha.pouf.internal.", a.att.IP(), dnsmessage.RCodeSuccess},
		{a, "beta-2.pouf.internal.", b.att.IP(), dnsmessage.RCodeSuccess},
		{b, "Alpha.Pouf.Internal.", a.att.IP(), dnsmessage.RCodeSuccess},
		{a, "guest.pouf.internal.", a.att.IP(), dnsmessage.RCodeSuccess},
		{b, "guest.pouf.internal.", b.att.IP(), dnsmessage.RCodeSuccess},
		{b, "pouf.local.", b.att.IP(), dnsmessage.RCodeSuccess},
		{a, "gateway.pouf.internal.", GatewayIP, dnsmessage.RCodeSuccess},
		{a, "nobody.pouf.internal.", "", dnsmessage.RCodeNameError},
		{a, "x.alpha.pouf.internal.", "", dnsmessage.RCodeNameError},
	} {
		ip, rcode := tc.from.dns(tc.name)
		if rcode != tc.rcode || (tc.want != "" && !ip.Equal(net.ParseIP(tc.want))) || (tc.want == "" && ip != nil) {
			t.Errorf("%s asked %s: %v %v, want %s %v", tc.from.att.Name(), tc.name, ip, rcode, tc.want, tc.rcode)
		}
	}
	if as, bs := a.att.Snapshot().DNSQueries, b.att.Snapshot().DNSQueries; as != 6 || bs != 3 {
		t.Fatalf("DNS counters: A %d B %d", as, bs)
	}
}

// ethernet builds an Ethernet frame around payload.
func ethernet2(dst, src net.HardwareAddr, proto uint16, payload []byte) []byte {
	frame := make([]byte, 14+len(payload))
	copy(frame[0:], dst)
	copy(frame[6:], src)
	binary.BigEndian.PutUint16(frame[12:], proto)
	copy(frame[14:], payload)
	return frame
}

func arpFrame(src net.HardwareAddr, sha net.HardwareAddr, spa, tpa string) []byte {
	p := make([]byte, 28)
	binary.BigEndian.PutUint16(p[0:], 1)
	binary.BigEndian.PutUint16(p[2:], 0x0800)
	p[4], p[5] = 6, 4
	binary.BigEndian.PutUint16(p[6:], 1)
	copy(p[8:], sha)
	copy(p[14:], net.ParseIP(spa).To4())
	copy(p[24:], net.ParseIP(tpa).To4())
	return ethernet2(net.HardwareAddr{255, 255, 255, 255, 255, 255}, src, 0x0806, p)
}

func udpFrame(src, dst net.HardwareAddr, sip, dip string, sport, dport uint16, payload []byte) []byte {
	ip := make([]byte, header.IPv4MinimumSize+header.UDPMinimumSize+len(payload))
	h := header.IPv4(ip)
	h.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(ip)), TTL: 64, Protocol: uint8(header.UDPProtocolNumber),
		SrcAddr: tcpip.AddrFrom4Slice(net.ParseIP(sip).To4()), DstAddr: tcpip.AddrFrom4Slice(net.ParseIP(dip).To4()),
	})
	h.SetChecksum(^h.CalculateChecksum())
	u := header.UDP(ip[header.IPv4MinimumSize:])
	u.Encode(&header.UDPFields{SrcPort: sport, DstPort: dport, Length: uint16(header.UDPMinimumSize + len(payload))})
	copy(ip[header.IPv4MinimumSize+header.UDPMinimumSize:], payload)
	return ethernet2(dst, src, 0x0800, ip)
}

// igmpFrame is an IGMPv3 membership report (RFC 3376 §4.2) with no group
// records, sent to the IPv4 multicast address dip.
func igmpFrame(src net.HardwareAddr, sip, dip string) []byte {
	report := []byte{0x22, 0, 0, 0, 0, 0, 0, 0}
	ip := make([]byte, header.IPv4MinimumSize+len(report))
	h := header.IPv4(ip)
	h.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(ip)), TTL: 1, Protocol: 2,
		SrcAddr: tcpip.AddrFrom4Slice(net.ParseIP(sip).To4()), DstAddr: tcpip.AddrFrom4Slice(net.ParseIP(dip).To4()),
	})
	h.SetChecksum(^h.CalculateChecksum())
	copy(ip[header.IPv4MinimumSize:], report)
	d := net.ParseIP(dip).To4()
	return ethernet2(net.HardwareAddr{0x01, 0x00, 0x5e, d[1] & 0x7f, d[2], d[3]}, src, 0x0800, ip)
}

func TestFabricPortSecurity(t *testing.T) {
	f := newTestFabric(t, FabricConfig{})
	a := attachTestPort(t, f, AttachConfig{Name: "a"}, false)
	b := attachTestPort(t, f, AttachConfig{Name: "b"}, false)
	bcast := net.HardwareAddr{255, 255, 255, 255, 255, 255}
	spoofs := [][]byte{
		// Foreign source MAC (B's) in an ARP request and in a UDP broadcast.
		arpFrame(b.mac(), b.mac(), a.att.IP(), GatewayIP),
		udpFrame(b.mac(), bcast, a.att.IP(), "10.0.2.255", 1000, 2000, []byte("x")),
		// Own MAC but a foreign IPv4 source, and a foreign ARP sender IP.
		udpFrame(a.mac(), bcast, "10.0.2.99", "10.0.2.255", 1000, 2000, []byte("x")),
		arpFrame(a.mac(), a.mac(), "10.0.2.99", GatewayIP),
		// 0.0.0.0 is for DHCP clients only.
		udpFrame(a.mac(), bcast, "0.0.0.0", "10.0.2.255", 1000, 2000, []byte("x")),
		// Own MAC but another guest's hardware address as ARP sender.
		arpFrame(a.mac(), b.mac(), a.att.IP(), GatewayIP),
		// 0.0.0.0 IGMP is allowed only to link-local multicast, and IGMP
		// from a foreign address is spoofed like any other datagram.
		igmpFrame(a.mac(), "0.0.0.0", "239.1.2.3"),
		igmpFrame(a.mac(), "10.0.2.99", "224.0.0.22"),
	}
	for _, fr := range spoofs {
		if err := a.send(fr); err != nil {
			t.Fatal(err)
		}
	}
	// A host without an address yet sends IGMPv3 reports from 0.0.0.0
	// (RFC 3376 §4.2.13); they are not spoofing and are not forwarded.
	if err := a.send(igmpFrame(a.mac(), "0.0.0.0", "224.0.0.22")); err != nil {
		t.Fatal(err)
	}
	// A DHCP discover from 0.0.0.0 is allowed. The port reader is sequential,
	// so once its reply arrives every earlier frame has been judged.
	discover, _ := dhcpv4.NewDiscovery(a.mac())
	if err := a.send(udpFrame(a.mac(), bcast, "0.0.0.0", "255.255.255.255", 68, 67, discover.ToBytes())); err != nil {
		t.Fatal(err)
	}
	if !a.waitFrame(hasDHCPReply) {
		t.Fatal("DHCP from 0.0.0.0 got no reply")
	}
	as := a.att.Snapshot()
	if as.SpoofedFramesDropped != uint64(len(spoofs)) || as.DHCPOffers != 1 {
		t.Fatalf("A: spoofed %d (want %d), offers %d", as.SpoofedFramesDropped, len(spoofs), as.DHCPOffers)
	}
	// Barrier: a routed frame to B arrives after anything wrongly forwarded
	// earlier, so B must have received nothing but that frame.
	if err := a.send(udpFrame(a.mac(), b.mac(), a.att.IP(), b.att.IP(), 1000, 2000, []byte("ok"))); err != nil {
		t.Fatal(err)
	}
	if !b.waitFrame(func(fr []byte) bool { _, _, ok := ipv4Datagram(fr); return ok }) {
		t.Fatal("routed frame never reached B")
	}
	b.rmu.Lock()
	defer b.rmu.Unlock()
	if len(b.rx) != 1 {
		t.Fatalf("B received %d frames, want 1", len(b.rx))
	}
	if bs := b.att.Snapshot(); bs.SpoofedFramesDropped != 0 {
		t.Fatalf("B counted spoofed frames: %d", bs.SpoofedFramesDropped)
	}
}

func TestFabricFailureIsolation(t *testing.T) {
	f := newTestFabric(t, FabricConfig{})
	a := attachTestPort(t, f, AttachConfig{Name: "a"}, true)
	b := attachTestPort(t, f, AttachConfig{Name: "b"}, true)
	ctx, cancel := context.WithTimeout(context.Background(), liveness)
	defer cancel()
	if err := a.att.WaitGuest(ctx); err != nil {
		t.Fatal(err)
	}
	_ = a.conn.Close() // A's QEMU goes away.
	select {
	case err := <-a.att.Errors():
		if err == nil {
			t.Fatal("nil error")
		}
	case <-ctx.Done():
		t.Fatal("A's stream failure was not reported on A")
	}
	if a.att.FirstErrorTime().IsZero() {
		t.Fatal("A has no first error time")
	}
	if err := b.att.WaitGuest(ctx); err != nil {
		t.Fatalf("B broke with A: %v", err)
	}
	short, stop := context.WithTimeout(ctx, 300*time.Millisecond)
	defer stop()
	if err := a.att.ProbeGuest(short); err == nil {
		t.Fatal("detached A still answers probes")
	}
	snap := f.Snapshot()
	if len(snap.Attachments) != 2 || snap.Attachments[0].Attached || !snap.Attachments[1].Attached || snap.Attachments[0].Name != "a" {
		t.Fatalf("fabric snapshot: %+v", snap)
	}
	select {
	case err := <-b.att.Errors():
		t.Fatalf("B received A's failure: %v", err)
	default:
	}
	if !b.att.FirstErrorTime().IsZero() {
		t.Fatal("B has an error time")
	}
	// A services-stack failure is reported to every live attachment.
	c := attachTestPort(t, f, AttachConfig{Name: "c"}, true)
	f.fail(errors.New("services failed"))
	for _, p := range []*testPort{b, c} {
		select {
		case err := <-p.att.Errors():
			if !strings.Contains(err.Error(), "services failed") {
				t.Fatalf("%s: %v", p.att.Name(), err)
			}
		case <-ctx.Done():
			t.Fatalf("%s did not receive the services failure", p.att.Name())
		}
	}
	// Detaching one attachment leaves the others running.
	c.att.Close()
	if err := b.att.WaitGuest(ctx); err != nil {
		t.Fatalf("B broke after C detached: %v", err)
	}
}

func TestFabricAttachValidation(t *testing.T) {
	f := newTestFabric(t, FabricConfig{Provider: "ec2", Metadata: true})
	for _, name := range []string{"", "UPPER", "a_b", "a.b", "with space", strings.Repeat("x", 64), "gateway", "guest", "metadata"} {
		if _, err := f.Attach(AttachConfig{Name: name}); err == nil {
			t.Errorf("accepted name %q", name)
		}
	}
	if _, err := f.Attach(AttachConfig{Name: "ok", SSHPort: 70000}); err == nil {
		t.Error("accepted SSH port 70000")
	}
	if _, err := f.Attach(AttachConfig{Name: "ok", WireServer: http.NotFoundHandler()}); err == nil {
		t.Error("accepted a WireServer handler on a fabric without WireServer")
	}
	first, err := f.Attach(AttachConfig{Name: strings.Repeat("x", 63)})
	if err != nil {
		t.Fatal(err)
	}
	if first.IP() != GuestIP || first.MAC() != GuestMAC {
		t.Fatalf("slot 0 is %s %s, want the legacy lease", first.IP(), first.MAC())
	}
	if _, err := f.Attach(AttachConfig{Name: strings.Repeat("x", 63)}); err == nil {
		t.Error("accepted a duplicate name")
	}
	var last *Attachment
	for i := 1; i < MaxAttachments; i++ {
		if last, err = f.Attach(AttachConfig{Name: fmt.Sprintf("n%d", i)}); err != nil {
			t.Fatalf("attachment %d: %v", i, err)
		}
	}
	if last.IP() != "10.0.2.78" || last.MAC() != "52:54:00:12:34:95" {
		t.Fatalf("slot 63 is %s %s", last.IP(), last.MAC())
	}
	if _, err := f.Attach(AttachConfig{Name: "overflow"}); err == nil {
		t.Fatal("accepted the 65th attachment")
	}
	// Slots are not reused: detaching does not free one.
	last.Close()
	if _, err := f.Attach(AttachConfig{Name: "again"}); err == nil {
		t.Fatal("reused a detached slot")
	}
	if _, err := NewFabric(context.Background(), FabricConfig{Provider: "nope"}); err == nil {
		t.Error("accepted an unknown provider")
	}
	if _, err := NewFabric(context.Background(), FabricConfig{Provider: "ec2", WireServer: true}); err == nil {
		t.Error("accepted WireServer for ec2")
	}
}

func TestFabricSocketAcceptsOneConnection(t *testing.T) {
	f := newTestFabric(t, FabricConfig{})
	a := attachTestPort(t, f, AttachConfig{Name: "a"}, true)
	path := a.att.cfg.SocketPath
	// Once a frame arrived the accept ran, and the listener closes before
	// the connection is served.
	if err := a.echo(GatewayIP); err != nil {
		t.Fatal(err)
	}
	if conn, err := net.Dial("unix", path); err == nil {
		conn.Close()
		t.Fatal("a second QEMU connection was accepted")
	}
}

func TestFabricSSHAndProbePerAttachment(t *testing.T) {
	f := newTestFabric(t, FabricConfig{})
	a := attachTestPort(t, f, AttachConfig{Name: "a", SSH: true}, true)
	b := attachTestPort(t, f, AttachConfig{Name: "b", SSH: true}, true)
	if a.att.Snapshot().SSHAddress == "" || a.att.Snapshot().SSHAddress == b.att.Snapshot().SSHAddress {
		t.Fatalf("SSH listeners: %q %q", a.att.Snapshot().SSHAddress, b.att.Snapshot().SSHAddress)
	}
	for _, p := range []*testPort{a, b} {
		ln, err := gonet.ListenTCP(p.stack, tcpip.FullAddress{NIC: 1, Port: 22}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		banner := "SSH-" + p.att.Name()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_, _ = io.WriteString(c, banner)
				_ = c.Close()
			}
		}()
	}
	ctx, cancel := context.WithTimeout(context.Background(), liveness)
	defer cancel()
	for _, p := range []*testPort{a, b} {
		if err := p.att.WaitGuest(ctx); err != nil {
			t.Fatal(err)
		}
		c, err := p.att.DialGuestSSH(ctx)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(c)
		c.Close()
		if string(got) != "SSH-"+p.att.Name() {
			t.Fatalf("DialGuestSSH to %s read %q", p.att.Name(), got)
		}
		// The loopback listener forwards to the same attachment's guest only.
		host, err := net.DialTimeout("tcp4", p.att.Snapshot().SSHAddress, liveness)
		if err != nil {
			t.Fatal(err)
		}
		_ = host.SetDeadline(time.Now().Add(liveness))
		got, _ = io.ReadAll(host)
		host.Close()
		if string(got) != "SSH-"+p.att.Name() {
			t.Fatalf("SSH listener of %s read %q", p.att.Name(), got)
		}
	}
}

func TestLegacyNetworkIsFabricSlotZero(t *testing.T) {
	n, err := New(context.Background(), Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	s := n.Snapshot()
	if s.GuestIP != GuestIP || s.GuestMAC != GuestMAC || n.att.slot != 0 || len(n.fabric.Snapshot().Attachments) != 1 {
		t.Fatalf("legacy network: %+v", s)
	}
}

// TestFabricDNSKeepsReservedAndDetachedNames: a name resolves from its
// reservation until the fabric closes, so instances of a run-to-completion
// cluster can resolve a peer that already finished (or has not attached
// yet); unknown names are still NXDOMAIN.
func TestFabricDNSKeepsReservedAndDetachedNames(t *testing.T) {
	f := newTestFabric(t, FabricConfig{})
	a := attachTestPort(t, f, AttachConfig{Name: "alpha"}, true)
	b := attachTestPort(t, f, AttachConfig{Name: "beta"}, true)
	reserved, err := f.Reserve("gamma", netip.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	if ip, rcode := a.dns("gamma.pouf.internal."); rcode != dnsmessage.RCodeSuccess || !ip.Equal(net.IP(reserved.AsSlice())) {
		t.Fatalf("reserved name: %v %v, want %s", ip, rcode, reserved)
	}
	ctx, cancel := context.WithTimeout(context.Background(), liveness)
	defer cancel()
	if err := b.att.WaitGuest(ctx); err != nil {
		t.Fatal(err)
	}
	bip := b.att.IP()
	_ = b.conn.Close() // beta's QEMU goes away: the port detaches.
	select {
	case <-b.att.Errors():
	case <-ctx.Done():
		t.Fatal("beta did not detach")
	}
	if ip, rcode := a.dns("beta.pouf.internal."); rcode != dnsmessage.RCodeSuccess || !ip.Equal(net.ParseIP(bip)) {
		t.Fatalf("detached name: %v %v, want %s", ip, rcode, bip)
	}
	if ip, rcode := a.dns("nobody.pouf.internal."); rcode != dnsmessage.RCodeNameError || ip != nil {
		t.Fatalf("unknown name: %v %v", ip, rcode)
	}
}
