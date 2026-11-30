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
	"reflect"
	"strings"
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

	"pouf/internal/provider/ec2"
)

func testGuest(t *testing.T, n *Network) *stack.Stack {
	t.Helper()
	mac, _ := net.ParseMAC(GuestMAC)
	link := channel.New(256, uint32(n.config.MTU)+header.EthernetMinimumSize, tcpip.LinkAddress(mac))
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, arp.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
	})
	if err := s.CreateNIC(1, ethernet.New(link)); err != nil {
		t.Fatal(err)
	}
	if err := addAddress(s, GuestIP, 24); err != nil {
		t.Fatal(err)
	}
	s.SetRouteTable([]tcpip.Route{
		{Destination: tcpip.AddressWithPrefix{Address: address("10.0.2.0"), PrefixLen: 24}.Subnet(), NIC: 1},
		{Destination: tcpip.AddressWithPrefix{Address: address("255.255.255.255"), PrefixLen: 32}.Subnet(), NIC: 1},
		{Destination: tcpip.AddressWithPrefix{Address: address("0.0.0.0"), PrefixLen: 0}.Subnet(), Gateway: address(GatewayIP), NIC: 1},
	})
	ctx, cancel := context.WithCancel(context.Background())
	client, server := net.Pipe()
	n.goRun(func() { n.serveConn(server) })
	inDone, outDone := make(chan struct{}), make(chan struct{})

	go func() {
		defer close(outDone)
		for {
			pkt := link.ReadContext(ctx)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			pkt.DecRef()
			err := writeFrame(client, view.AsSlice())
			view.Release()
			if err != nil {
				return
			}
		}
	}()
	go func() {
		defer close(inDone)
		for {
			data, err := readFrame(client)
			if err != nil {
				return
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
			link.InjectInbound(0, pkt)
			pkt.DecRef()
		}
	}()
	t.Cleanup(func() {
		cancel()
		_ = client.Close()
		n.Close()
		s.Close()
		link.Close()
		<-inDone
		<-outDone
		s.Wait()

	})
	return s
}

func newFixture(t *testing.T, ssh bool) (*Network, *stack.Stack) {
	t.Helper()
	service, err := ec2.New(ec2.Config{InstanceID: "i-network-test", RequireToken: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	n, err := New(context.Background(), Config{Metadata: service, SSH: ssh})
	if err != nil {
		t.Fatal(err)
	}
	return n, testGuest(t, n)
}

func TestProbeGuest(t *testing.T) {
	n, _ := newFixture(t, false)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := n.ProbeGuest(ctx); err != nil {
		t.Fatalf("guest echo probe: %v", err)
	}
}

func TestProbeGuestUnavailableAndCanceled(t *testing.T) {
	n, err := New(context.Background(), Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	if err := n.WaitGuest(nil); err == nil {
		t.Fatal("accepted a nil probe context")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := n.ProbeGuest(ctx); err == nil {
		t.Fatal("unreachable guest was reported reachable")
	}
	canceled, stop := context.WithCancel(context.Background())
	stop()
	if err := n.ProbeGuest(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled probe: %v", err)
	}
}

func TestWaitGuestRetriesAndStops(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	calls := 0
	if err := waitGuest(ctx, func(context.Context) error {
		calls++
		if calls == 1 {
			return errors.New("not ready")
		}
		return nil
	}); err != nil || calls != 2 {
		t.Fatalf("retry: %d calls, %v", calls, err)
	}
	canceled, stop := context.WithCancel(context.Background())
	stop()
	if err := waitGuest(canceled, func(ctx context.Context) error { return ctx.Err() }); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
}

func client(t *testing.T, s *stack.Stack) *http.Client {
	t.Helper()
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, target string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(target)
			if err != nil {
				return nil, err
			}
			var p int
			if _, err := fmt.Sscan(port, &p); err != nil {
				return nil, err
			}
			return gonet.DialContextTCP(ctx, s, tcpip.FullAddress{NIC: 1, Addr: address(host), Port: uint16(p)}, ipv4.ProtocolNumber)
		},
	}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 2 * time.Second}
}

func TestMetadataOverEthernetAndInstanceIsolation(t *testing.T) {
	n, guest := newFixture(t, false)
	httpClient := client(t, guest)
	url := "http://" + MetadataIP
	req, _ := http.NewRequest("PUT", url+"/latest/api/token", nil)
	req.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "60")
	response, err := httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	token, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatalf("token status %d", response.StatusCode)
	}
	req, _ = http.NewRequest("GET", url+"/latest/meta-data/instance-id", nil)
	req.Header.Set("X-aws-ec2-metadata-token", string(token))
	response, err = httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if string(body) != "i-network-test" {
		t.Fatalf("metadata response: %s", body)
	}

	other, otherGuest := newFixture(t, false)
	response, err = client(t, otherGuest).Do(req.Clone(context.Background()))
	if err != nil {
		var networkErr error
		select {
		case networkErr = <-other.Errors():
		default:
		}
		t.Fatalf("second metadata stack request: %v; network=%+v; stream error=%v", err, other.Snapshot(), networkErr)
	}
	response.Body.Close()
	if response.StatusCode != 401 {
		t.Fatal("token accepted by another run")
	}
	stats := n.Snapshot()
	if stats.MetadataRequests != 2 || stats.FramesSent == 0 || stats.FramesReceived == 0 {
		t.Fatalf("stats: %+v", stats)
	}
}

func TestDHCPExchangeOverEthernet(t *testing.T) {
	n, guest := newFixture(t, false)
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
	if offer.MessageType() != dhcpv4.MessageTypeOffer || !offer.YourIPAddr.Equal(net.ParseIP(GuestIP)) {
		t.Fatalf("offer: %s", offer.Summary())
	}
	request, err := dhcpv4.NewRequestFromOffer(offer)
	if err != nil {
		t.Fatal(err)
	}
	ack := exchangeDHCP(t, conn, request)
	if ack.MessageType() != dhcpv4.MessageTypeAck || !ack.YourIPAddr.Equal(net.ParseIP(GuestIP)) {
		t.Fatalf("ack: %s", ack.Summary())
	}
	if mtu := ack.Options.Get(dhcpv4.OptionInterfaceMTU); len(mtu) != 2 || binary.BigEndian.Uint16(mtu) != MTU || n.Snapshot().MTU != MTU {
		t.Fatal("default DHCP MTU mismatch")
	}
	if !reflect.DeepEqual(ack.DNS(), []net.IP{net.ParseIP(GatewayIP).To4()}) {
		t.Fatalf("DNS: %v", ack.DNS())
	}
	// The guest can read the queued ACK before the serving goroutine
	// increments its successful-send counter.
	until := time.Now().Add(time.Second)
	for n.Snapshot().DHCPACKs == 0 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if n.Snapshot().DHCPACKs != 1 {
		t.Fatal("ACK counter missing")
	}
}

func exchangeDHCP(t *testing.T, conn net.PacketConn, request *dhcpv4.DHCPv4) *dhcpv4.DHCPv4 {
	t.Helper()
	if _, err := conn.WriteTo(request.ToBytes(), &net.UDPAddr{IP: net.IPv4bcast, Port: 67}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	size, _, err := conn.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	response, err := dhcpv4.FromBytes(buf[:size])
	if err != nil {
		t.Fatal(err)
	}
	if response.TransactionID != request.TransactionID {
		t.Fatal("transaction ID changed")
	}
	return response
}

func TestDHCPRejectsOtherClientsAndLeases(t *testing.T) {
	mac, _ := net.ParseMAC(GuestMAC)
	discover, _ := dhcpv4.NewDiscovery(mac)
	offer := dhcpReply(discover, true)
	request, _ := dhcpv4.NewRequestFromOffer(offer)
	request.UpdateOption(dhcpv4.OptRequestedIPAddress(net.IPv4(10, 0, 2, 99)))
	if reply := dhcpReply(request, true); reply == nil || reply.MessageType() != dhcpv4.MessageTypeNak {
		t.Fatal("wrong requested address was not NAKed")
	}
	request.UpdateOption(dhcpv4.OptServerIdentifier(net.IPv4(10, 0, 2, 99)))
	if dhcpReply(request, true) != nil {
		t.Fatal("request for another server accepted")
	}
	discover.ClientHWAddr[5] ^= 1
	if dhcpReply(discover, true) != nil {
		t.Fatal("different guest MAC accepted")
	}
}

func dnsQuery(t *testing.T, name string) []byte {
	t.Helper()
	question := dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	packet, err := (&dnsmessage.Message{Header: dnsmessage.Header{ID: 123, RecursionDesired: true}, Questions: []dnsmessage.Question{question}}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	return packet
}

func TestDNSOverUDPAndTCP(t *testing.T) {
	n, guest := newFixture(t, false)
	conn, err := gonet.DialUDP(guest, nil, &tcpip.FullAddress{NIC: 1, Addr: address(GatewayIP), Port: 53}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(dnsQuery(t, "metadata.pouf.internal.")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	size, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	var response dnsmessage.Message
	if err := response.Unpack(buf[:size]); err != nil {
		t.Fatal(err)
	}
	if len(response.Answers) != 1 || response.Answers[0].Body.(*dnsmessage.AResource).A != [4]byte{169, 254, 169, 254} {
		t.Fatalf("DNS: %+v", response)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tcpConn, err := gonet.DialContextTCP(ctx, guest, tcpip.FullAddress{NIC: 1, Addr: address(GatewayIP), Port: 53}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer tcpConn.Close()
	_ = tcpConn.SetDeadline(time.Now().Add(2 * time.Second))
	query := dnsQuery(t, "outside.example.")
	var prefix [2]byte
	binary.BigEndian.PutUint16(prefix[:], uint16(len(query)))
	if err := writeAll(tcpConn, append(prefix[:], query...)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(tcpConn, prefix[:]); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, binary.BigEndian.Uint16(prefix[:]))
	if _, err := io.ReadFull(tcpConn, reply); err != nil {
		t.Fatal(err)
	}
	if err := response.Unpack(reply); err != nil {
		t.Fatal(err)
	}
	if response.RCode != dnsmessage.RCodeRefused {
		t.Fatal("external DNS was not refused")
	}
	if n.Snapshot().DNSQueries != 2 {
		t.Fatal("DNS counter missing")
	}
}

func TestLoopbackSSHForwardAndHostIsolation(t *testing.T) {
	n, guest := newFixture(t, true)
	ln, err := gonet.ListenTCP(guest, tcpip.FullAddress{NIC: 1, Addr: address(GuestIP), Port: 22}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	served := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_, err = io.WriteString(c, "SSH-2.0-pouf-test\r\n")
			c.Close()
		}
		served <- err
	}()
	c, err := net.DialTimeout("tcp", n.Snapshot().SSHAddress, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	body, err := io.ReadAll(c)
	c.Close()
	if err != nil || !strings.HasPrefix(string(body), "SSH-2.0-") {
		t.Fatalf("SSH forwarding: %q %v", body, err)
	}
	if err := <-served; err != nil {
		t.Fatal(err)
	}

	hostListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hostListener.Close()
	port := uint16(hostListener.Addr().(*net.TCPAddr).Port)
	for _, ip := range []string{GatewayIP, "127.0.0.1", "192.0.2.1"} {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		unexpected, err := gonet.DialContextTCP(ctx, guest, tcpip.FullAddress{NIC: 1, Addr: address(ip), Port: port}, ipv4.ProtocolNumber)
		cancel()
		if unexpected != nil {
			unexpected.Close()
		}
		if err == nil {
			t.Fatalf("guest reached host/external socket through %s", ip)
		}
	}
	_ = hostListener.(*net.TCPListener).SetDeadline(time.Now().Add(30 * time.Millisecond))
	if c, err := hostListener.Accept(); err == nil {
		c.Close()
		t.Fatal("host listener received a guest connection")
	}
}

func TestCloseCancelsBlockedIOAndReleasesPort(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	n, err := New(ctx, Config{SSH: true})
	if err != nil {
		t.Fatal(err)
	}
	addr := n.Snapshot().SSHAddress
	cancel()
	done := make(chan struct{})
	go func() { n.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("network shutdown blocked")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("SSH listener leaked: %v", err)
	}
	ln.Close()
	n.Close()
}

func TestFramingRejectsMalformedLengthsAndHandlesPartialIO(t *testing.T) {
	for _, size := range []uint32{0, 13, 65536, 0xffffffff} {
		var data [4]byte
		binary.BigEndian.PutUint32(data[:], size)
		if _, err := readFrame(bytes.NewReader(data[:])); err == nil {
			t.Errorf("accepted length %d", size)
		}
	}
	payload := bytes.Repeat([]byte{0x42}, 60)
	var stream bytes.Buffer
	if err := writeFrame(&stream, payload); err != nil {
		t.Fatal(err)
	}
	got, err := readFrame(&stream)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("frame roundtrip: %v", err)
	}
}

func TestCloseWaitsForActiveMetadataHandler(t *testing.T) {
	started, finished := make(chan struct{}), make(chan struct{})
	handler := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
		close(finished)
	})
	n, err := New(context.Background(), Config{Metadata: handler})
	if err != nil {
		t.Fatal(err)
	}
	guest := testGuest(t, n)
	httpClient := client(t, guest)
	requestDone := make(chan struct{})
	go func() {
		defer close(requestDone)
		response, _ := httpClient.Get("http://" + MetadataIP + "/blocked")
		if response != nil {
			response.Body.Close()
		}
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("handler not entered")
	}
	done := make(chan struct{})
	go func() { n.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("network close blocked")
	}
	select {
	case <-finished:
	default:
		t.Fatal("close returned before active metadata handler finished")
	}
	select {
	case <-requestDone:
	case <-time.After(3 * time.Second):
		// Stack teardown may discard FIN; allow the peer's 2s HTTP timeout
		// to expire before diagnosing a leaked request.
		t.Fatal("client request leaked")
	}
}

func TestJumboMTUDatagramsAndDHCP(t *testing.T) {
	for _, mtu := range []uint16{1, 9002} {
		if _, err := New(context.Background(), Config{MTU: mtu}); err == nil {
			t.Fatalf("accepted MTU %d", mtu)
		}
	}
	n, err := New(context.Background(), Config{MTU: 9001})
	if err != nil {
		t.Fatal(err)
	}
	guest := testGuest(t, n)
	mac, _ := net.ParseMAC(GuestMAC)
	discover, _ := dhcpv4.NewDiscovery(mac)
	reply := dhcpReplyProfileMTU(discover, false, "gce", n.config.MTU)
	if got := reply.Options.Get(dhcpv4.OptionInterfaceMTU); len(got) != 2 || binary.BigEndian.Uint16(got) != 9001 {
		t.Fatal("DHCP MTU mismatch")
	}
	server, err := listenUDP(n.stack, GatewayIP, 24000, false)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := gonet.DialUDP(guest, nil, &tcpip.FullAddress{NIC: 1, Addr: address(GatewayIP), Port: 24000}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	_ = server.SetDeadline(time.Now().Add(3 * time.Second))
	payload := append(bytes.Repeat([]byte{1, 2, 3, 4}, 2243), 1)
	if _, err := client.Write(payload); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 9001)
	size, peer, err := server.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:size], payload) {
		t.Fatalf("server received %d: %v", size, err)
	}
	if _, err := server.WriteTo(payload, peer); err != nil {
		t.Fatal(err)
	}
	size, err = client.Read(buf)
	if err != nil || !bytes.Equal(buf[:size], payload) {
		t.Fatalf("client received %d: %v", size, err)
	}
	until := time.Now().Add(time.Second)
	for n.Snapshot().JumboFramesSent == 0 && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if s := n.Snapshot(); s.MTU != 9001 || s.JumboFramesReceived == 0 || s.JumboFramesSent == 0 {
		t.Fatalf("jumbo evidence: %+v", s)
	}
}

func TestFirstErrorTime(t *testing.T) {
	n := &Network{ctx: context.Background(), errors: make(chan error, 1)}
	if !n.FirstErrorTime().IsZero() {
		t.Fatal("unexpected error timestamp before failure")
	}
	before := time.Now()
	n.fail(io.EOF)
	first := n.FirstErrorTime()
	if first.Before(before) || first.IsZero() {
		t.Fatal("first network failure was not timestamped")
	}
	<-n.Errors()
	n.fail(errors.New("second"))
	if !n.FirstErrorTime().Equal(first) {
		t.Fatal("later network failure replaced the first timestamp")
	}
}

func TestARPObservationParsing(t *testing.T) {
	frame := make([]byte, 42)
	binary.BigEndian.PutUint16(frame[12:], 0x0806)
	binary.BigEndian.PutUint16(frame[14:], 1)
	binary.BigEndian.PutUint16(frame[16:], 0x0800)
	frame[18], frame[19] = 6, 4
	binary.BigEndian.PutUint16(frame[20:], 1)
	copy(frame[28:], []byte{10, 0, 2, 15})
	copy(frame[38:], []byte{10, 0, 2, 2})
	event, ok := parseARP(frame, false)
	if !ok || event.Sent || event.Opcode != 1 || event.Sender != [4]byte{10, 0, 2, 15} || event.Target != [4]byte{10, 0, 2, 2} {
		t.Fatalf("request: %+v %v", event, ok)
	}
	binary.BigEndian.PutUint16(frame[20:], 2)
	event, ok = parseARP(frame, true)
	if !ok || !event.Sent || event.Opcode != 2 {
		t.Fatalf("reply: %+v %v", event, ok)
	}
	for _, bad := range [][]byte{frame[:41], append([]byte(nil), frame...)} {
		if len(bad) == 42 {
			bad[19] = 16
		}
		if _, ok := parseARP(bad, false); ok {
			t.Fatalf("accepted malformed ARP: %x", bad)
		}
	}
}

func TestARPObserverSeesNetworkExchange(t *testing.T) {
	events := make(chan ARPEvent, 16)
	n, err := New(context.Background(), Config{ObserveARP: func(e ARPEvent) {
		select {
		case events <- e:
		default:
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	_ = testGuest(t, n)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := n.ProbeGuest(ctx); err != nil {
		t.Fatal(err)
	}
	request, reply := false, false
	for !request || !reply {
		select {
		case e := <-events:
			if e.Sent && e.Opcode == 1 && e.Target == [4]byte{10, 0, 2, 15} {
				request = true
			}
			if !e.Sent && e.Opcode == 2 && e.Sender == [4]byte{10, 0, 2, 15} {
				reply = true
			}
		case <-ctx.Done():
			t.Fatalf("ARP observation incomplete: request=%v reply=%v", request, reply)
		}
	}
}

func TestICMPEchoObservationParsing(t *testing.T) {
	frame := make([]byte, 14+24+8)
	binary.BigEndian.PutUint16(frame[12:], 0x0800)
	ip := frame[14:]
	ip[0], ip[9] = 0x46, 1 // IPv4 with options and ICMP.
	binary.BigEndian.PutUint16(ip[2:], 32)
	binary.BigEndian.PutUint16(ip[6:], 0x4000) // Don't fragment is valid.
	copy(ip[12:], []byte{10, 0, 2, 15})
	copy(ip[16:], []byte{10, 0, 2, 2})
	icmp := ip[24:]
	icmp[0] = 8
	binary.BigEndian.PutUint16(icmp[4:], 123)
	binary.BigEndian.PutUint16(icmp[6:], 456)
	event, ok := parseICMPEcho(frame, false)
	if !ok || event.Sent || event.Type != 8 || event.Source != [4]byte{10, 0, 2, 15} || event.Destination != [4]byte{10, 0, 2, 2} || event.Identifier != 123 || event.Sequence != 456 {
		t.Fatalf("request: %+v %v", event, ok)
	}
	icmp[0] = 0
	if event, ok = parseICMPEcho(frame, true); !ok || !event.Sent || event.Type != 0 {
		t.Fatalf("reply: %+v %v", event, ok)
	}
	for _, mutate := range []func([]byte){
		func(p []byte) { p[12] = 0 },
		func(p []byte) { p[14] = 0x44 },
		func(p []byte) { p[14] = 0x65 },
		func(p []byte) { p[23] = 17 },
		func(p []byte) { binary.BigEndian.PutUint16(p[20:], 0x2000) },
		func(p []byte) { binary.BigEndian.PutUint16(p[20:], 1) },
		func(p []byte) { binary.BigEndian.PutUint16(p[16:], 31) },
		func(p []byte) { binary.BigEndian.PutUint16(p[16:], 33) },
		func(p []byte) { p[38] = 3 },
		func(p []byte) { p[39] = 1 },
	} {
		bad := append([]byte(nil), frame...)
		mutate(bad)
		if _, ok := parseICMPEcho(bad, false); ok {
			t.Fatalf("accepted malformed or unrelated frame %x", bad)
		}
	}
	if _, ok := parseICMPEcho(frame[:len(frame)-1], false); ok {
		t.Fatal("accepted truncated echo")
	}
}

func TestICMPEchoObserverSeesNetworkExchange(t *testing.T) {
	events := make(chan ICMPEchoEvent, 16)
	n, err := New(context.Background(), Config{ObserveICMPEcho: func(e ICMPEchoEvent) {
		select {
		case events <- e:
		default:
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	_ = testGuest(t, n)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := n.ProbeGuest(ctx); err != nil {
		t.Fatal(err)
	}
	var request, reply *ICMPEchoEvent
	for request == nil || reply == nil {
		select {
		case event := <-events:
			if event.Sent && event.Type == 8 && event.Destination == [4]byte{10, 0, 2, 15} {
				copy := event
				request = &copy
			}
			if !event.Sent && event.Type == 0 && event.Source == [4]byte{10, 0, 2, 15} {
				copy := event
				reply = &copy
			}
		case <-ctx.Done():
			t.Fatalf("ICMP observation incomplete: request=%+v reply=%+v", request, reply)
		}
	}
	if request.Identifier != reply.Identifier || request.Sequence != reply.Sequence {
		t.Fatalf("mismatched ICMP echo: request=%+v reply=%+v", request, reply)
	}
}
