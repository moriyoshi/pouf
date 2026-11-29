// Package network provides a private, IPv4-only network for one VM.
// It never installs host routes, opens TAP devices, or forwards guest-initiated
// connections to host sockets. Only an explicitly requested loopback SSH listener is exposed.
package network

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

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

const (
	Subnet         = "10.0.2.0/24"
	GatewayIP      = "10.0.2.2"
	GuestIP        = "10.0.2.15"
	MetadataIP     = "169.254.169.254"
	EC2DNSIP       = "169.254.169.253"
	WireServerIP   = "168.63.129.16"
	HostPluginPort = 32526
	GuestMAC       = "52:54:00:12:34:56"
	GatewayMAC     = "52:54:00:12:34:01"
	MTU            = 1500
	MaxMTU         = 9001
	maxFrame       = 65535
)

// ARPEvent describes an IPv4 ARP frame at the guest network boundary.
// Sent is true for frames going to the guest. Callbacks may run concurrently
// and must not block or reenter the network.
type ARPEvent struct {
	Sent           bool
	Opcode         uint16
	Sender, Target [4]byte
}

// ICMPEchoEvent describes an unfragmented IPv4 echo at the guest network
// boundary. Sent is true toward the guest; observation does not prove delivery.
// Callbacks may run concurrently and must not block or reenter the network.
type ICMPEchoEvent struct {
	Sent                 bool
	Type                 uint8
	Source, Destination  [4]byte
	Identifier, Sequence uint16
}

type Config struct {
	MetadataProvider string
	SocketPath       string
	Metadata         http.Handler
	WireServer       http.Handler
	HostPlugin       http.Handler
	SSH              bool
	SSHPort          int
	MTU              uint16
	ObserveARP       func(ARPEvent)
	ObserveICMPEcho  func(ICMPEchoEvent)
}

type Snapshot struct {
	WireServerURL       string `json:"wire_server_url,omitempty"`
	WireServerRequests  uint64 `json:"wire_server_requests,omitempty"`
	HostPluginRequests  uint64 `json:"host_plugin_requests,omitempty"`
	Mode                string `json:"mode"`
	MTU                 uint16 `json:"mtu,omitempty"`
	Subnet              string `json:"subnet,omitempty"`
	GuestIP             string `json:"guest_ip,omitempty"`
	GuestMAC            string `json:"guest_mac,omitempty"`
	Gateway             string `json:"gateway,omitempty"`
	DNS                 string `json:"dns,omitempty"`
	MetadataURL         string `json:"metadata_url,omitempty"`
	SSHAddress          string `json:"ssh_address,omitempty"`
	Egress              string `json:"egress"`
	FramesReceived      uint64 `json:"frames_received"`
	FramesSent          uint64 `json:"frames_sent"`
	JumboFramesReceived uint64 `json:"jumbo_frames_received,omitempty"`
	JumboFramesSent     uint64 `json:"jumbo_frames_sent,omitempty"`
	DHCPOffers          uint64 `json:"dhcp_offers_sent"`
	DHCPACKs            uint64 `json:"dhcp_acks_sent"`
	DNSQueries          uint64 `json:"dns_queries"`
	MetadataRequests    uint64 `json:"metadata_requests"`
	// UnroutableGuestReplies counts DNS replies dropped and DHCP replies
	// broadcast instead of unicast because the guest-supplied address lies
	// outside the private subnet's unicast hosts.
	UnroutableGuestReplies uint64 `json:"unroutable_guest_replies,omitempty"`
}

// Network owns the netstack, listeners, accepted streams, and their goroutines.
type Network struct {
	ctx            context.Context
	cancel         context.CancelFunc
	stack          *stack.Stack
	link           *channel.Endpoint
	config         Config
	info           Snapshot
	listener       net.Listener
	http           *http.Server
	metadataTCP    net.Listener
	wireTCP        net.Listener
	hostPluginTCP  net.Listener
	dhcp           *gonet.UDPConn
	dnsUDP         *gonet.UDPConn
	dnsTCP         net.Listener
	providerDNSUDP *gonet.UDPConn
	providerDNSTCP net.Listener
	ssh            net.Listener

	mu           sync.Mutex
	conns        map[net.Conn]struct{}
	closing      bool
	joinOnce     sync.Once
	closeOnce    sync.Once
	wg           sync.WaitGroup
	stopContext  func() bool
	errors       chan error
	errorMu      sync.Mutex
	firstErrorAt time.Time

	received           atomic.Uint64
	sent               atomic.Uint64
	jumboReceived      atomic.Uint64
	jumboSent          atomic.Uint64
	offers             atomic.Uint64
	acks               atomic.Uint64
	queries            atomic.Uint64
	metadata           atomic.Uint64
	wireRequests       atomic.Uint64
	hostPluginRequests atomic.Uint64
	unroutable         atomic.Uint64
}

func New(ctx context.Context, cfg Config) (_ *Network, err error) {
	if cfg.MTU == 0 {
		cfg.MTU = MTU
	}
	if cfg.MTU < 68 || cfg.MTU > MaxMTU {
		return nil, fmt.Errorf("network MTU must be between 68 and %d", MaxMTU)
	}
	if cfg.SSHPort < 0 || cfg.SSHPort > 65535 {
		return nil, fmt.Errorf("SSH port must be between 0 and 65535")
	}
	if cfg.WireServer != nil && (cfg.MetadataProvider != "azure" || cfg.Metadata == nil) {
		return nil, fmt.Errorf("WireServer requires Azure metadata")
	}
	if cfg.HostPlugin != nil && cfg.WireServer == nil {
		return nil, fmt.Errorf("host plugin requires Azure WireServer")
	}
	ctx, cancel := context.WithCancel(ctx)
	mac, _ := net.ParseMAC(GatewayMAC)
	link := channel.New(256, uint32(cfg.MTU)+header.EthernetMinimumSize, tcpip.LinkAddress(mac))
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, arp.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
	})
	n := &Network{
		ctx: ctx, cancel: cancel, stack: s, link: link, config: cfg,
		conns: make(map[net.Conn]struct{}), errors: make(chan error, 1),
		info: Snapshot{MTU: cfg.MTU, Mode: "isolated", Subnet: Subnet, GuestIP: GuestIP, GuestMAC: GuestMAC, Gateway: GatewayIP, DNS: GatewayIP, Egress: "denied"},
	}
	defer func() {
		if err != nil {
			n.Close()
		}
	}()
	if tcpErr := s.CreateNIC(1, ethernet.New(link)); tcpErr != nil {
		return nil, fmt.Errorf("create virtual NIC: %s", tcpErr)
	}
	if err = addAddress(s, GatewayIP, 24); err != nil {
		return nil, err
	}
	if cfg.Metadata != nil && cfg.MetadataProvider == "gce" {
		n.info.DNS = MetadataIP
	} else if cfg.WireServer != nil {
		n.info.DNS = WireServerIP
	}
	if cfg.MetadataProvider == "ec2" {
		if err = addAddress(s, EC2DNSIP, 32); err != nil {
			return nil, err
		}
	}
	if cfg.Metadata != nil {
		if err = addAddress(s, MetadataIP, 32); err != nil {
			return nil, err
		}
		n.info.MetadataURL = "http://" + MetadataIP
	}
	if cfg.WireServer != nil {
		if err = addAddress(s, WireServerIP, 32); err != nil {
			return nil, err
		}
		n.info.WireServerURL = "http://" + WireServerIP
	}
	subnet := tcpip.AddressWithPrefix{Address: address("10.0.2.0"), PrefixLen: 24}.Subnet()
	s.SetRouteTable([]tcpip.Route{
		{Destination: subnet, NIC: 1},
		{Destination: tcpip.AddressWithPrefix{Address: address("255.255.255.255"), PrefixLen: 32}.Subnet(), NIC: 1},
	})
	// There is no forwarding/NAT handler, promiscuous mode, or default route.
	// Packets to anything except the explicitly assigned local addresses stop here.
	n.dhcp, err = listenUDP(s, "", 67, true)
	if err != nil {
		return nil, err
	}
	n.dnsUDP, err = listenUDP(s, GatewayIP, 53, false)
	if err != nil {
		return nil, err
	}
	n.dnsTCP, err = n.listen(GatewayIP, 53)
	if err != nil {
		return nil, err
	}
	providerDNS := n.info.DNS
	if cfg.MetadataProvider == "ec2" {
		providerDNS = EC2DNSIP
	}
	if providerDNS != GatewayIP {
		n.providerDNSUDP, err = listenUDP(s, providerDNS, 53, false)
		if err != nil {
			return nil, err
		}
		n.providerDNSTCP, err = n.listen(providerDNS, 53)
		if err != nil {
			return nil, err
		}
	}
	if cfg.Metadata != nil {
		ln, listenErr := n.listen(MetadataIP, 80)
		if listenErr != nil {
			return nil, listenErr
		}
		n.http = &http.Server{
			BaseContext: func(net.Listener) context.Context { return n.ctx },
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok && cfg.WireServer != nil {
					host, port, _ := net.SplitHostPort(local.String())
					if host == WireServerIP {
						if port == "32526" && cfg.HostPlugin != nil {
							n.hostPluginRequests.Add(1)
							cfg.HostPlugin.ServeHTTP(w, r)
							return
						}
						n.wireRequests.Add(1)
						cfg.WireServer.ServeHTTP(w, r)
						return
					}
				}
				n.metadata.Add(1)
				cfg.Metadata.ServeHTTP(w, r)
			}),
			// New is reported in Serve's accept loop before its worker starts.
			// Counting connections keeps Close from returning before active handlers
			// finish writing their request traces, including on cancellation.
			ConnState: func(_ net.Conn, state http.ConnState) {
				switch state {
				case http.StateNew:
					n.wg.Add(1)
				case http.StateClosed, http.StateHijacked:
					n.wg.Done()
				}
			},
			ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
			WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 * 1024,
		}
		n.metadataTCP = ln
		if cfg.WireServer != nil {
			wire, wireErr := n.listen(WireServerIP, 80)
			if wireErr != nil {
				return nil, wireErr
			}
			n.wireTCP = wire
			n.goRun(func() {
				if err := n.http.Serve(wire); err != nil && !errors.Is(err, http.ErrServerClosed) {
					n.fail(err)
				}
			})
			if cfg.HostPlugin != nil {
				plugin, pluginErr := n.listen(WireServerIP, HostPluginPort)
				if pluginErr != nil {
					return nil, pluginErr
				}
				n.hostPluginTCP = plugin
				n.goRun(func() {
					if err := n.http.Serve(plugin); err != nil && !errors.Is(err, http.ErrServerClosed) {
						n.fail(err)
					}
				})
			}
		}
		n.goRun(func() {
			if serveErr := n.http.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				n.fail(serveErr)
			}
		})
	}
	if cfg.SSH {
		n.ssh, err = net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", cfg.SSHPort))
		if err != nil {
			return nil, fmt.Errorf("SSH forwarding: %w", err)
		}
		n.info.SSHAddress = n.ssh.Addr().String()
		n.goRun(n.serveSSH)
	}
	if cfg.SocketPath != "" {
		n.listener, err = net.Listen("unix", cfg.SocketPath)
		if err != nil {
			return nil, fmt.Errorf("network socket: %w", err)
		}
		n.goRun(func() {
			conn, acceptErr := n.listener.Accept()
			if acceptErr != nil {
				if n.ctx.Err() == nil {
					n.fail(acceptErr)
				}
				return
			}
			_ = n.listener.Close() // One guest only.
			n.serveConn(conn)
		})
	}
	n.goRun(n.serveDHCP)
	n.goRun(func() { n.serveDNSUDP(n.dnsUDP) })
	n.goRun(func() { n.serveDNSTCP(n.dnsTCP) })
	if n.providerDNSUDP != nil {
		n.goRun(func() { n.serveDNSUDP(n.providerDNSUDP) })
		n.goRun(func() { n.serveDNSTCP(n.providerDNSTCP) })
	}
	// Cancellation closes blocking I/O. Close additionally joins every worker.
	n.stopContext = context.AfterFunc(ctx, n.closeResources)
	return n, nil
}

func address(ip string) tcpip.Address { return tcpip.AddrFrom4Slice(net.ParseIP(ip).To4()) }

func addAddress(s *stack.Stack, ip string, prefix int) error {
	err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: address(ip), PrefixLen: prefix},
	}, stack.AddressProperties{})
	if err != nil {
		return fmt.Errorf("assign %s: %s", ip, err)
	}
	return nil
}

func listenUDP(s *stack.Stack, ip string, port uint16, broadcast bool) (*gonet.UDPConn, error) {
	var q waiter.Queue
	ep, err := s.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &q)
	if err != nil {
		return nil, fmt.Errorf("UDP endpoint: %s", err)
	}
	ep.SocketOptions().SetBroadcast(broadcast)
	addr := tcpip.FullAddress{NIC: 1, Port: port}
	if ip != "" {
		addr.Addr = address(ip)
	}
	if err := ep.Bind(addr); err != nil {
		ep.Close()
		return nil, fmt.Errorf("UDP bind: %s", err)
	}
	return gonet.NewUDPConn(&q, ep), nil
}

func (n *Network) listen(ip string, port uint16) (net.Listener, error) {
	return gonet.ListenTCP(n.stack, tcpip.FullAddress{NIC: 1, Addr: address(ip), Port: port}, ipv4.ProtocolNumber)
}

func (n *Network) Snapshot() Snapshot {
	s := n.info
	s.FramesReceived = n.received.Load()
	s.FramesSent = n.sent.Load()
	s.JumboFramesReceived = n.jumboReceived.Load()
	s.JumboFramesSent = n.jumboSent.Load()
	s.DHCPOffers = n.offers.Load()
	s.DHCPACKs = n.acks.Load()
	s.DNSQueries = n.queries.Load()
	s.MetadataRequests = n.metadata.Load()
	s.WireServerRequests = n.wireRequests.Load()
	s.HostPluginRequests = n.hostPluginRequests.Load()
	s.UnroutableGuestReplies = n.unroutable.Load()
	return s
}

// guestReplyRoutable reports whether a reply to a guest-supplied source
// address can be routed: the private stack routes only unicast hosts of the
// guest subnet. The gateway's own address is excluded as a spoofed source.
func guestReplyRoutable(ip net.IP) bool {
	ip4 := ip.To4()
	_, subnet, _ := net.ParseCIDR(Subnet)
	if ip4 == nil || !subnet.Contains(ip4) {
		return false
	}
	last := make(net.IP, len(subnet.IP))
	for i := range last {
		last[i] = subnet.IP[i] | ^subnet.Mask[i]
	}
	return !ip4.Equal(subnet.IP) && !ip4.Equal(last) && !ip4.Equal(net.ParseIP(GatewayIP))
}

func (n *Network) Errors() <-chan error { return n.errors }

// FirstErrorTime records when the first error was reported, with its monotonic
// clock component, so an owner can distinguish a guest failure from an EOF
// observed after an intentional VM stop. It is zero if no error was reported.
func (n *Network) FirstErrorTime() time.Time {
	n.errorMu.Lock()
	defer n.errorMu.Unlock()
	return n.firstErrorAt
}

func (n *Network) fail(err error) {
	if n.ctx.Err() == nil {
		n.errorMu.Lock()
		defer n.errorMu.Unlock()
		observed := time.Now()
		select {
		case n.errors <- err:
			if n.firstErrorAt.IsZero() {
				n.firstErrorAt = observed
			}
		default:
		}
	}
}

func (n *Network) goRun(fn func()) { n.wg.Add(1); go func() { defer n.wg.Done(); fn() }() }

func (n *Network) track(c net.Conn) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closing {
		_ = c.Close()
		return false
	}
	n.conns[c] = struct{}{}
	return true
}

func (n *Network) untrack(c net.Conn) {
	_ = c.Close()
	n.mu.Lock()
	delete(n.conns, c)
	n.mu.Unlock()
}

func (n *Network) closeResources() {
	n.closeOnce.Do(func() {
		n.cancel()
		n.mu.Lock()
		n.closing = true
		for conn := range n.conns {
			_ = conn.Close()
		}
		n.mu.Unlock()
		if n.listener != nil {
			_ = n.listener.Close()
		}
		if n.ssh != nil {
			_ = n.ssh.Close()
		}
		if n.http != nil {
			_ = n.http.Close()
		}
		if n.metadataTCP != nil {
			_ = n.metadataTCP.Close()
		}
		if n.wireTCP != nil {
			_ = n.wireTCP.Close()
		}
		if n.hostPluginTCP != nil {
			_ = n.hostPluginTCP.Close()
		}
		if n.dhcp != nil {
			_ = n.dhcp.Close()
		}
		if n.dnsUDP != nil {
			_ = n.dnsUDP.Close()
		}
		if n.dnsTCP != nil {
			_ = n.dnsTCP.Close()
		}
		if n.providerDNSUDP != nil {
			_ = n.providerDNSUDP.Close()
		}
		if n.providerDNSTCP != nil {
			_ = n.providerDNSTCP.Close()
		}
		n.stack.Close()
		n.link.Close()
	})
}

func (n *Network) Close() {
	n.closeResources()
	n.joinOnce.Do(func() {
		if n.stopContext != nil {
			n.stopContext()
		}
		n.wg.Wait()
		n.stack.Wait()
	})
}

// serveConn uses QEMU's stream netdev framing: a 32-bit big-endian length
// followed by one Ethernet frame. All Ethernet parsing stays in netstack.
func (n *Network) serveConn(conn net.Conn) {
	if !n.track(conn) {
		return
	}
	defer n.untrack(conn)
	outputDone := make(chan struct{})
	go func() {
		defer close(outputDone)
		for {
			pkt := n.link.ReadContext(n.ctx)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			pkt.DecRef()
			data := view.AsSlice()
			jumbo := len(data) > 1522
			err := writeFrame(conn, data)
			if err == nil && n.config.ObserveARP != nil {
				if event, ok := parseARP(data, true); ok {
					n.config.ObserveARP(event)
				}
			}
			if err == nil && n.config.ObserveICMPEcho != nil {
				if event, ok := parseICMPEcho(data, true); ok {
					n.config.ObserveICMPEcho(event)
				}
			}
			view.Release()
			if err != nil {
				n.fail(fmt.Errorf("write guest network stream: %w", err))
				_ = conn.Close()
				return
			}
			n.sent.Add(1)
			if jumbo {
				n.jumboSent.Add(1)
			}
		}
	}()
	// Closing the socket unblocks the output pump even if QEMU stops reading.
	// A per-connection context also stops the pump on ordinary guest shutdown.
	defer func() { _ = conn.Close(); n.cancel(); <-outputDone }()
	for {
		frame, err := readFrame(conn)
		if err != nil {
			if n.ctx.Err() == nil {
				n.fail(fmt.Errorf("guest network stream: %w", err))
			}
			return
		}
		if len(frame) < header.EthernetMinimumSize {
			continue
		}
		if n.config.ObserveARP != nil {
			if event, ok := parseARP(frame, false); ok {
				n.config.ObserveARP(event)
			}
		}
		if n.config.ObserveICMPEcho != nil {
			if event, ok := parseICMPEcho(frame, false); ok {
				n.config.ObserveICMPEcho(event)
			}
		}
		n.received.Add(1)
		if len(frame) > 1522 {
			n.jumboReceived.Add(1)
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
		n.link.InjectInbound(0, pkt)
		pkt.DecRef()
	}
}

// parseARP accepts only Ethernet/IPv4 ARP packets with the standard address
// lengths. Invalid or unrelated frames are ignored by the diagnostic observer.
func parseARP(frame []byte, sent bool) (ARPEvent, bool) {
	var event ARPEvent
	if len(frame) < 42 || binary.BigEndian.Uint16(frame[12:14]) != 0x0806 || binary.BigEndian.Uint16(frame[14:16]) != 1 || binary.BigEndian.Uint16(frame[16:18]) != 0x0800 || frame[18] != 6 || frame[19] != 4 {
		return event, false
	}
	op := binary.BigEndian.Uint16(frame[20:22])
	if op != 1 && op != 2 {
		return event, false
	}
	event.Sent, event.Opcode = sent, op
	copy(event.Sender[:], frame[28:32])
	copy(event.Target[:], frame[38:42])
	return event, true
}

// parseICMPEcho recognizes only complete, unfragmented Ethernet/IPv4 echo
// messages. It does not validate checksums or report payload contents.
func parseICMPEcho(frame []byte, sent bool) (ICMPEchoEvent, bool) {
	var event ICMPEchoEvent
	if len(frame) < 14+20 || binary.BigEndian.Uint16(frame[12:14]) != 0x0800 {
		return event, false
	}
	ip := frame[14:]
	headerLen := int(ip[0]&15) * 4
	if ip[0]>>4 != 4 || headerLen < 20 || headerLen > len(ip) || ip[9] != 1 || binary.BigEndian.Uint16(ip[6:8])&0x3fff != 0 {
		return event, false
	}
	total := int(binary.BigEndian.Uint16(ip[2:4]))
	if total < headerLen+8 || total > len(ip) {
		return event, false
	}
	p := ip[headerLen:total]
	if (p[0] != 0 && p[0] != 8) || p[1] != 0 {
		return event, false
	}
	event.Sent, event.Type = sent, p[0]
	copy(event.Source[:], ip[12:16])
	copy(event.Destination[:], ip[16:20])
	event.Identifier = binary.BigEndian.Uint16(p[4:6])
	event.Sequence = binary.BigEndian.Uint16(p[6:8])
	return event, true
}

func readFrame(r io.Reader) ([]byte, error) {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(size[:])
	if length < header.EthernetMinimumSize || length > maxFrame {
		return nil, fmt.Errorf("invalid Ethernet frame length %d", length)
	}
	data := make([]byte, int(length))
	_, err := io.ReadFull(r, data)
	return data, err
}

func writeFrame(w io.Writer, data []byte) error {
	if len(data) < header.EthernetMinimumSize || len(data) > maxFrame {
		return fmt.Errorf("invalid Ethernet frame length %d", len(data))
	}
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(data)))
	if err := writeAll(w, size[:]); err != nil {
		return err
	}
	return writeAll(w, data)
}

func writeAll(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

func (n *Network) serveSSH() {
	for {
		conn, err := n.ssh.Accept()
		if err != nil {
			if n.ctx.Err() == nil {
				n.fail(err)
			}
			return
		}
		if !n.track(conn) {
			continue
		}
		n.goRun(func() {
			defer n.untrack(conn)
			ctx, cancel := context.WithTimeout(n.ctx, 5*time.Second)
			guest, err := gonet.DialContextTCP(ctx, n.stack, tcpip.FullAddress{NIC: 1, Addr: address(GuestIP), Port: 22}, ipv4.ProtocolNumber)
			cancel()
			if err != nil {
				return
			}
			if !n.track(guest) {
				return
			}
			defer n.untrack(guest)
			copied := make(chan struct{})
			go func() { _, _ = io.Copy(guest, conn); _ = guest.Close(); close(copied) }()
			_, _ = io.Copy(conn, guest)
			_ = conn.Close()
			<-copied
		})
	}
}

// DialGuestSSH opens SSH directly on the private stack without a host listener.
func (n *Network) DialGuestSSH(ctx context.Context) (net.Conn, error) {
	return gonet.DialContextTCP(ctx, n.stack, tcpip.FullAddress{NIC: 1, Addr: address(GuestIP), Port: 22}, ipv4.ProtocolNumber)
}
