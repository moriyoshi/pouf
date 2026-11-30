// SPDX-License-Identifier: MIT OR Apache-2.0

package network

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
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

// MaxAttachments bounds the leases a fabric makes over its lifetime. The
// default subnet leases 10.0.2.15 through 10.0.2.78; a custom subnet leases at
// most this many, or fewer if it has fewer usable addresses.
const MaxAttachments = 64

// portQueueFrames bounds the frames queued toward one port. A full queue drops
// frames, as a switch port would, so one stalled QEMU cannot block the others.
const portQueueFrames = 256

// FabricConfig selects the provider profile and the shared service addresses.
type FabricConfig struct {
	Name     string // overlay name reported in attachment snapshots; may be empty
	Provider string // "ec2", "gce", "azure" or "" for no metadata
	MTU      uint16 // 0 means MTU
	// Metadata, WireServer and HostPlugin select which service addresses
	// exist. Handlers are supplied per attachment.
	Metadata, WireServer, HostPlugin bool
	// Egress enables policy-controlled egress; nil denies it.
	Egress *EgressConfig
	// LeasePrefix is the prefix length of each DHCP lease: the subnet's own
	// prefix length (24 for the default 10.0.2.0/24) or 32 (a host lease
	// whose gateway is reached through RFC 3442 classless static routes, as
	// on Compute Engine). 0 selects the provider's VPC behavior: 32 for
	// "gce", the subnet's prefix length otherwise. The one-guest network of
	// New always leases a /24.
	LeasePrefix int
	// Subnet is the overlay's IPv4 subnet. The zero value keeps the default
	// addressing: 10.0.2.0/24, gateway 10.0.2.2, leases from 10.0.2.15 with
	// MAC 52:54:00:12:34:(0x56+i). A custom subnet (prefix length 16 to 28,
	// clear of the service, loopback, link-local and multicast ranges) has
	// its gateway at the first host address; its network, broadcast and
	// provider-reserved addresses are never leased, and lease MACs are
	// 02:00:a:b:c:d for address a.b.c.d. See "Addressing" in docs/networking/overlay-design.md.
	Subnet netip.Prefix
	// Reservations are applied in order by NewFabric, as if by Reserve.
	Reservations []LeaseReservation
}

// AttachConfig describes one guest port.
type AttachConfig struct {
	Name                             string       // DNS label, unique in the overlay: [a-z0-9-]{1,63}
	SocketPath                       string       // Unix listener; QEMU's -netdev stream connects here
	Metadata, WireServer, HostPlugin http.Handler // nil if not served
	SSH                              bool
	SSHPort                          int
	ObserveARP                       func(ARPEvent)
	ObserveICMPEcho                  func(ICMPEchoEvent)
	// Capture, if set, records every frame read from and written to this
	// port's guest stream. Reads are recorded before port security, so frames
	// it drops are visible. The caller owns the writer's underlying file.
	Capture *PcapWriter
}

// AttachmentSnapshot is one attachment's summary inside a FabricSnapshot.
type AttachmentSnapshot struct {
	Name     string `json:"name,omitempty"`
	Slot     int    `json:"slot"`
	Attached bool   `json:"attached"`
	Snapshot
}

// FabricSnapshot summarizes the fabric and every attachment ever made, in slot order.
type FabricSnapshot struct {
	Provider string `json:"provider,omitempty"`
	Subnet   string `json:"subnet"`
	Gateway  string `json:"gateway"`
	DNS      string `json:"dns"`
	MTU      uint16 `json:"mtu"`
	// LeasePrefix is the prefix length of the DHCP leases; Subnet stays the
	// VPC subnet range either way.
	LeasePrefix int `json:"lease_prefix"`
	// Egress is "denied" or the egress label (for example "public" or
	// "public+allow:10.1.0.0/16"); EgressTraceDropped counts trace records
	// that were not written.
	Egress             string               `json:"egress"`
	EgressTraceDropped uint64               `json:"egress_trace_dropped,omitempty"`
	Attachments        []AttachmentSnapshot `json:"attachments"`
}

// connSet tracks open connections so Close can interrupt blocked I/O.
type connSet struct {
	mu      sync.Mutex
	conns   map[net.Conn]struct{}
	closing bool
}

func (s *connSet) track(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		_ = c.Close()
		return false
	}
	if s.conns == nil {
		s.conns = make(map[net.Conn]struct{})
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *connSet) untrack(c net.Conn) {
	_ = c.Close()
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (s *connSet) closeAll() {
	s.mu.Lock()
	s.closing = true
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
}

// Fabric is one services stack plus an IPv4 router with proxy ARP, with up to
// MaxAttachments ports (see "Router" in docs/networking/overlay-design.md).
//
// Structure: the services stack is a single gVisor NIC (channel endpoint) with
// the gateway MAC. Each Attachment is a port. A port's reader goroutine applies
// port security and then calls forwardFromPort, which answers ARP itself,
// routes unicast IPv4 by destination address and rewrites the Ethernet header
// per the provider rule; one goroutine reads frames the services stack emits
// and calls forwardFromServices. Frames toward a port are queued on a bounded
// channel drained by that port's writer, so a stalled port cannot block others.
//
// Locking: mu guards the attachment tables. Forwarding looks addresses up
// under mu.RLock and queues frames without blocking.
type Fabric struct {
	ctx    context.Context
	cancel context.CancelFunc
	cfg    FabricConfig
	legacy bool // single-guest compatibility, see New
	stack  *stack.Stack
	link   *channel.Endpoint
	dns    string       // resolver address advertised by DHCP
	egress *egressState // nil when egress is denied
	addr   addressing   // subnet, gateway and lease rules
	// gatewayIP is addr.gateway as a net.IP, for DHCP and DNS replies.
	gatewayIP net.IP

	http        *http.Server
	closers     []io.Closer
	dhcp        *gonet.UDPConn
	dnsUDP      *gonet.UDPConn
	dnsTCP      net.Listener
	providerUDP *gonet.UDPConn
	providerTCP net.Listener

	mu    sync.RWMutex
	atts  []*Attachment // by slot; never shrinks, slots are not reused
	names map[string]*Attachment
	byMAC map[[6]byte]*Attachment // live ports only
	byIP  map[[4]byte]*Attachment // live ports only
	// reservations maps a name that has not attached yet to its reserved
	// lease. claimed holds every address ever reserved or leased; it never
	// shrinks, so an address is not reused while the fabric lives.
	reservations map[string]netip.Addr
	claimed      map[netip.Addr]bool
	// services holds the addresses the services stack owns.
	services map[[4]byte]bool
	closed   bool

	conns       connSet
	wg          sync.WaitGroup
	closeOnce   sync.Once
	joinOnce    sync.Once
	stopContext func() bool
}

// NewFabric creates an empty fabric. Attach adds guests.
func NewFabric(ctx context.Context, cfg FabricConfig) (*Fabric, error) {
	return newFabric(ctx, cfg, false)
}

// Config returns the fabric's normalized configuration.
func (f *Fabric) Config() FabricConfig { return f.cfg }

// Subnet is the overlay subnet: 10.0.2.0/24 unless FabricConfig.Subnet set one.
func (f *Fabric) Subnet() netip.Prefix { return f.addr.subnet }

// Gateway is the gateway, DHCP server and DNS address inside the subnet.
func (f *Fabric) Gateway() netip.Addr { return f.addr.gateway }

// attachmentInfo is the static part of an attachment's Snapshot. The legacy
// one-guest network keeps its "isolated" mode and omits overlay fields.
func attachmentInfo(f *Fabric, name, ip, mac string) Snapshot {
	s := Snapshot{MTU: f.cfg.MTU, Mode: "isolated", Subnet: f.addr.subnet.String(), GuestIP: ip, GuestMAC: mac, Gateway: f.addr.gateway.String(), DNS: f.dns, Egress: "denied"}
	if !f.legacy {
		s.Mode, s.Overlay, s.InstanceName, s.LeasePrefix = "overlay", f.cfg.Name, name, f.cfg.LeasePrefix
	}
	return s
}

func newFabric(ctx context.Context, cfg FabricConfig, legacy bool) (_ *Fabric, err error) {
	if cfg.MTU == 0 {
		cfg.MTU = MTU
	}
	if cfg.MTU < 68 || cfg.MTU > MaxMTU {
		return nil, fmt.Errorf("network MTU must be between 68 and %d", MaxMTU)
	}
	if legacy {
		// The one-guest network keeps its validated /24 lease for every
		// provider, GCE included, and the default subnet.
		cfg.LeasePrefix = 24
		cfg.Subnet, cfg.Reservations = netip.Prefix{}, nil
	} else {
		switch cfg.Provider {
		case "", "ec2", "gce", "azure":
		default:
			return nil, fmt.Errorf("unknown fabric provider %q", cfg.Provider)
		}
	}
	addr, err := newAddressing(cfg.Subnet, cfg.Provider)
	if err != nil {
		return nil, err
	}
	if !legacy {
		switch cfg.LeasePrefix {
		case 0:
			cfg.LeasePrefix = addr.subnet.Bits()
			if cfg.Provider == "gce" {
				cfg.LeasePrefix = 32
			}
		case addr.subnet.Bits(), 32:
		default:
			return nil, fmt.Errorf("fabric lease prefix must be %d (the subnet) or 32, not %d", addr.subnet.Bits(), cfg.LeasePrefix)
		}
		if cfg.WireServer && (cfg.Provider != "azure" || !cfg.Metadata) {
			return nil, fmt.Errorf("WireServer requires Azure metadata")
		}
		if cfg.HostPlugin && !cfg.WireServer {
			return nil, fmt.Errorf("host plugin requires Azure WireServer")
		}
	}
	if cfg.Egress != nil {
		if cfg.Egress, err = cfg.Egress.validateIn(addr.subnet); err != nil {
			return nil, err
		}
	}
	cfg.Reservations = slices.Clone(cfg.Reservations)
	ctx, cancel := context.WithCancel(ctx)
	mac, _ := net.ParseMAC(GatewayMAC)
	link := channel.New(256, uint32(cfg.MTU)+header.EthernetMinimumSize, tcpip.LinkAddress(mac))
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, arp.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
	})
	f := &Fabric{
		ctx: ctx, cancel: cancel, cfg: cfg, legacy: legacy, stack: s, link: link, dns: addr.gateway.String(),
		addr: addr, gatewayIP: net.IP(addr.gateway.AsSlice()),
		names: make(map[string]*Attachment), byMAC: make(map[[6]byte]*Attachment), byIP: make(map[[4]byte]*Attachment),
		reservations: make(map[string]netip.Addr), claimed: make(map[netip.Addr]bool),
	}
	f.services = map[[4]byte]bool{addr.gateway.As4(): true}
	defer func() {
		if err != nil {
			f.Close()
		}
	}()
	if tcpErr := s.CreateNIC(1, ethernet.New(link)); tcpErr != nil {
		return nil, fmt.Errorf("create virtual NIC: %s", tcpErr)
	}
	gateway := addr.gateway.String()
	if err = addAddress(s, gateway, addr.subnet.Bits()); err != nil {
		return nil, err
	}
	if cfg.Metadata && cfg.Provider == "gce" {
		f.dns = MetadataIP
	} else if cfg.WireServer {
		f.dns = WireServerIP
	}
	if cfg.Provider == "ec2" {
		f.services[[4]byte(net.ParseIP(EC2DNSIP).To4())] = true
		if err = addAddress(s, EC2DNSIP, 32); err != nil {
			return nil, err
		}
	}
	if cfg.Metadata {
		f.services[[4]byte(net.ParseIP(MetadataIP).To4())] = true
		if err = addAddress(s, MetadataIP, 32); err != nil {
			return nil, err
		}
	}
	if cfg.WireServer {
		f.services[[4]byte(net.ParseIP(WireServerIP).To4())] = true
		if err = addAddress(s, WireServerIP, 32); err != nil {
			return nil, err
		}
	}
	subnet := tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4(addr.subnet.Addr().As4()), PrefixLen: addr.subnet.Bits()}.Subnet()
	s.SetRouteTable([]tcpip.Route{
		{Destination: subnet, NIC: 1},
		{Destination: tcpip.AddressWithPrefix{Address: address("255.255.255.255"), PrefixLen: 32}.Subnet(), NIC: 1},
	})
	// Unless egress is enabled there is no forwarding/NAT handler, promiscuous
	// mode, or default route. Packets to anything except the explicitly
	// assigned local addresses stop here.
	if cfg.Egress != nil {
		f.egress = newEgress(f, cfg.Egress)
		if err = f.egress.install(s); err != nil {
			return nil, err
		}
	}
	if f.dhcp, err = listenUDP(s, "", 67, true); err != nil {
		return nil, err
	}
	if f.dnsUDP, err = listenUDP(s, gateway, 53, false); err != nil {
		return nil, err
	}
	if f.dnsTCP, err = f.listen(gateway, 53); err != nil {
		return nil, err
	}
	providerDNS := f.dns
	if cfg.Provider == "ec2" {
		providerDNS = EC2DNSIP
	}
	if providerDNS != gateway {
		if f.providerUDP, err = listenUDP(s, providerDNS, 53, false); err != nil {
			return nil, err
		}
		if f.providerTCP, err = f.listen(providerDNS, 53); err != nil {
			return nil, err
		}
	}
	if cfg.Metadata {
		if err = f.startHTTP(); err != nil {
			return nil, err
		}
	}
	for i, r := range cfg.Reservations {
		if _, err = f.Reserve(r.Name, r.IP); err != nil {
			return nil, fmt.Errorf("fabric reservation %d: %w", i, err)
		}
	}
	f.goRun(f.serveSwitch)
	f.goRun(f.serveDHCP)
	f.goRun(func() { f.serveDNSUDP(f.dnsUDP) })
	f.goRun(func() { f.serveDNSTCP(f.dnsTCP) })
	if f.providerUDP != nil {
		f.goRun(func() { f.serveDNSUDP(f.providerUDP) })
		f.goRun(func() { f.serveDNSTCP(f.providerTCP) })
	}
	// Cancellation closes blocking I/O. Close additionally joins every worker.
	f.stopContext = context.AfterFunc(ctx, f.closeResources)
	return f, nil
}

// startHTTP serves the metadata, WireServer and host plugin addresses from one
// server. The handler picks the attachment by the request's remote IP.
func (f *Fabric) startHTTP() error {
	ln, err := f.listen(MetadataIP, 80)
	if err != nil {
		return err
	}
	f.closers = append(f.closers, ln)
	f.http = &http.Server{
		BaseContext: func(net.Listener) context.Context { return f.ctx },
		Handler:     http.HandlerFunc(f.serveHTTP),
		// New is reported in Serve's accept loop before its worker starts.
		// Counting connections keeps Close from returning before active handlers
		// finish writing their request traces, including on cancellation.
		ConnState: func(_ net.Conn, state http.ConnState) {
			switch state {
			case http.StateNew:
				f.wg.Add(1)
			case http.StateClosed, http.StateHijacked:
				f.wg.Done()
			}
		},
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 * 1024,
	}
	serve := func(l net.Listener) {
		f.goRun(func() {
			if err := f.http.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				f.fail(err)
			}
		})
	}
	if f.cfg.WireServer {
		wire, err := f.listen(WireServerIP, 80)
		if err != nil {
			return err
		}
		f.closers = append(f.closers, wire)
		serve(wire)
		if f.cfg.HostPlugin {
			plugin, err := f.listen(WireServerIP, HostPluginPort)
			if err != nil {
				return err
			}
			f.closers = append(f.closers, plugin)
			serve(plugin)
		}
	}
	serve(ln)
	return nil
}

func (f *Fabric) serveHTTP(w http.ResponseWriter, r *http.Request) {
	a := f.attachmentByAddr(r.RemoteAddr)
	if local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok && f.cfg.WireServer {
		host, port, _ := net.SplitHostPort(local.String())
		if host == WireServerIP {
			if port == "32526" && f.cfg.HostPlugin {
				if a == nil || a.cfg.HostPlugin == nil {
					http.NotFound(w, r)
					return
				}
				a.hostPluginRequests.Add(1)
				a.cfg.HostPlugin.ServeHTTP(w, r)
				return
			}
			if a == nil || a.cfg.WireServer == nil {
				http.NotFound(w, r)
				return
			}
			a.wireRequests.Add(1)
			a.cfg.WireServer.ServeHTTP(w, r)
			return
		}
	}
	if a == nil || a.cfg.Metadata == nil {
		http.NotFound(w, r)
		return
	}
	a.metadata.Add(1)
	a.cfg.Metadata.ServeHTTP(w, r)
}

func (f *Fabric) listen(ip string, port uint16) (net.Listener, error) {
	return gonet.ListenTCP(f.stack, tcpip.FullAddress{NIC: 1, Addr: address(ip), Port: port}, ipv4.ProtocolNumber)
}

func (f *Fabric) goRun(fn func()) { f.wg.Add(1); go func() { defer f.wg.Done(); fn() }() }

// fail reports a services-stack failure to every attachment.
func (f *Fabric) fail(err error) {
	if f.ctx.Err() != nil {
		return
	}
	f.mu.RLock()
	atts := slices.Clone(f.atts)
	f.mu.RUnlock()
	for _, a := range atts {
		a.fail(err)
	}
}

// attachmentByIP finds the live attachment leasing ip. On the legacy path an
// unknown address (for instance a guest-chosen off-subnet source) is
// attributed to the only guest.
func (f *Fabric) attachmentByIP(ip net.IP) *Attachment {
	f.mu.RLock()
	defer f.mu.RUnlock()
	var key [4]byte
	if ip4 := ip.To4(); ip4 != nil {
		copy(key[:], ip4)
		if a := f.byIP[key]; a != nil {
			return a
		}
	}
	if f.legacy && len(f.atts) > 0 {
		return f.atts[0]
	}
	return nil
}

func (f *Fabric) attachmentByAddr(addr string) *Attachment {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	return f.attachmentByIP(net.ParseIP(host))
}

func (f *Fabric) attachmentByMAC(mac net.HardwareAddr) *Attachment {
	if len(mac) != 6 {
		return nil
	}
	var key [6]byte
	copy(key[:], mac)
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.byMAC[key]
}

// lookupName resolves an instance name for DNS. A name resolves for the
// fabric's lifetime once it is reserved or attached, including after its
// instance has detached: addresses are never reused, so the answer cannot
// become ambiguous, and cloud internal DNS likewise keeps the names of
// stopped instances. Peers that finish at different times can therefore
// still resolve each other; connecting to a detached peer simply fails.
func (f *Fabric) lookupName(label string) net.IP {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if a := f.names[label]; a != nil {
		return a.ip
	}
	if ip, ok := f.reservations[label]; ok {
		return net.IP(ip.AsSlice())
	}
	return nil
}

// Snapshot reports every attachment, detached ones included.
func (f *Fabric) Snapshot() FabricSnapshot {
	f.mu.RLock()
	atts := slices.Clone(f.atts)
	f.mu.RUnlock()
	s := FabricSnapshot{Provider: f.cfg.Provider, Subnet: f.addr.subnet.String(), Gateway: f.addr.gateway.String(), DNS: f.dns, MTU: f.cfg.MTU, LeasePrefix: f.cfg.LeasePrefix, Egress: "denied", EgressTraceDropped: f.EgressTraceDropped(), Attachments: make([]AttachmentSnapshot, 0, len(atts))}
	if f.egress != nil {
		s.Egress = f.egress.label
	}
	for _, a := range atts {
		s.Attachments = append(s.Attachments, AttachmentSnapshot{Name: a.name, Slot: a.slot, Attached: a.live.Load(), Snapshot: a.Snapshot()})
	}
	return s
}

func (f *Fabric) closeResources() {
	f.closeOnce.Do(func() {
		f.cancel()
		f.conns.closeAll()
		f.mu.Lock()
		f.closed = true
		atts := slices.Clone(f.atts)
		f.mu.Unlock()
		for _, a := range atts {
			a.closeResources()
		}
		if f.http != nil {
			_ = f.http.Close()
		}
		for _, c := range f.closers {
			_ = c.Close()
		}
		if f.dhcp != nil {
			_ = f.dhcp.Close()
		}
		if f.dnsUDP != nil {
			_ = f.dnsUDP.Close()
		}
		if f.dnsTCP != nil {
			_ = f.dnsTCP.Close()
		}
		if f.providerUDP != nil {
			_ = f.providerUDP.Close()
		}
		if f.providerTCP != nil {
			_ = f.providerTCP.Close()
		}
		f.egress.shutdown()
		f.stack.Close()
		f.link.Close()
	})
}

// Close stops the fabric and every attachment, and joins all workers.
func (f *Fabric) Close() {
	f.closeResources()
	f.joinOnce.Do(func() {
		if f.stopContext != nil {
			f.stopContext()
		}
		f.wg.Wait()
		f.egress.wait()
		f.mu.RLock()
		atts := slices.Clone(f.atts)
		f.mu.RUnlock()
		for _, a := range atts {
			a.wg.Wait()
		}
		f.stack.Wait()
	})
}

// Attachment is one guest port: a lease, a switch port and its services.
type Attachment struct {
	f      *Fabric
	slot   int
	name   string
	ip     net.IP
	mac    net.HardwareAddr
	ipKey  [4]byte
	macKey [6]byte
	cfg    AttachConfig
	// legacy skips the IPv4/ARP source checks of port security and cancels the
	// whole fabric when the stream ends; see New.
	legacy bool
	info   Snapshot

	ctx       context.Context
	cancel    context.CancelFunc
	listener  net.Listener
	ssh       net.Listener
	conns     connSet
	out       chan []byte
	live      atomic.Bool
	wg        sync.WaitGroup
	closeOnce sync.Once

	errors       chan error
	errorMu      sync.Mutex
	firstErrorAt time.Time

	// Counters are plain atomics; Snapshot reads them without any lock.
	received, sent, jumboReceived, jumboSent   atomic.Uint64
	offers, acks, queries, unroutable          atomic.Uint64
	metadata, wireRequests, hostPluginRequests atomic.Uint64
	spoofed, unroutableFrames                  atomic.Uint64
	eg                                         egressCounters
}

// reservedNames are DNS fixtures that an attachment name must not shadow.
var reservedNames = map[string]bool{"gateway": true, "guest": true, "metadata": true}

func validAttachName(name string) error {
	if len(name) < 1 || len(name) > 63 {
		return fmt.Errorf("attachment name %q must be 1 to 63 characters", name)
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return fmt.Errorf("attachment name %q must match [a-z0-9-]", name)
		}
	}
	if reservedNames[name] {
		return fmt.Errorf("attachment name %q is reserved", name)
	}
	return nil
}

// Attach adds a guest port in the next slot. A name reserved by Reserve (or
// FabricConfig.Reservations) gets its reserved lease; any other name gets the
// next free address. At most Fabric.MaxLeases leases are made over the
// fabric's lifetime, and an address is never reused.
func (f *Fabric) Attach(cfg AttachConfig) (*Attachment, error) { return f.attach(cfg, false) }

// MaxLeases is the number of leases the fabric can make over its lifetime:
// MaxAttachments, or fewer on a small custom subnet.
func (f *Fabric) MaxLeases() int { return f.addr.max }

// Reserve claims a lease for the attachment name before it attaches. A zero ip
// takes the next free address, so reservations made in a fixed order give
// deterministic leases whatever order the guests attach in. It returns the
// reserved address.
//
// It fails if the name is invalid, already reserved or already attached
// (names are never reused), if ip is outside the subnet, is the network,
// gateway, broadcast or a provider-reserved address, or is already reserved
// or leased, and if the fabric has no lease left. On the default subnet an
// explicit ip must lie in 10.0.2.15-10.0.2.78.
func (f *Fabric) Reserve(name string, ip netip.Addr) (netip.Addr, error) {
	if err := validAttachName(name); err != nil {
		return netip.Addr{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return netip.Addr{}, errors.New("fabric is closed")
	}
	if f.names[name] != nil {
		return netip.Addr{}, fmt.Errorf("attachment name %q is already attached", name)
	}
	if prev, ok := f.reservations[name]; ok {
		return netip.Addr{}, fmt.Errorf("attachment name %q already reserved %s", name, prev)
	}
	if ip.IsValid() {
		ip = ip.Unmap()
		if err := f.addr.checkLease(ip); err != nil {
			return netip.Addr{}, err
		}
		if f.claimed[ip] {
			return netip.Addr{}, fmt.Errorf("lease address %s is already reserved or leased", ip)
		}
	}
	if len(f.claimed) >= f.addr.max {
		return netip.Addr{}, fmt.Errorf("fabric already made %d leases", f.addr.max)
	}
	if !ip.IsValid() {
		var err error
		if ip, err = f.addr.nextFree(f.claimed); err != nil {
			return netip.Addr{}, err
		}
	}
	f.claimed[ip] = true
	f.reservations[name] = ip
	return ip, nil
}

func (f *Fabric) attach(cfg AttachConfig, legacy bool) (*Attachment, error) {
	if !(legacy && cfg.Name == "") {
		if err := validAttachName(cfg.Name); err != nil {
			return nil, err
		}
	}
	if cfg.SSHPort < 0 || cfg.SSHPort > 65535 {
		return nil, fmt.Errorf("SSH port must be between 0 and 65535")
	}
	if cfg.Metadata != nil && !f.cfg.Metadata {
		return nil, fmt.Errorf("attachment %q: fabric has no metadata service", cfg.Name)
	}
	if cfg.WireServer != nil && !f.cfg.WireServer {
		return nil, fmt.Errorf("attachment %q: fabric has no WireServer", cfg.Name)
	}
	if cfg.HostPlugin != nil && !f.cfg.HostPlugin {
		return nil, fmt.Errorf("attachment %q: fabric has no host plugin", cfg.Name)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil, errors.New("fabric is closed")
	}
	if cfg.Name != "" && f.names[cfg.Name] != nil {
		return nil, fmt.Errorf("attachment name %q already in use", cfg.Name)
	}
	lease, reserved := f.reservations[cfg.Name]
	if !reserved || cfg.Name == "" {
		if len(f.claimed) >= f.addr.max {
			return nil, fmt.Errorf("fabric already made %d attachments", f.addr.max)
		}
		var err error
		if lease, err = f.addr.nextFree(f.claimed); err != nil {
			return nil, err
		}
	}
	slot := len(f.atts)
	ip := net.IP(lease.AsSlice())
	mac := f.addr.mac(lease)
	ctx, cancel := context.WithCancel(f.ctx)
	a := &Attachment{
		f: f, slot: slot, name: cfg.Name, ip: ip, mac: mac, cfg: cfg, legacy: legacy,
		ctx: ctx, cancel: cancel, out: make(chan []byte, portQueueFrames), errors: make(chan error, 1),
		info: attachmentInfo(f, cfg.Name, ip.String(), mac.String()),
	}
	copy(a.ipKey[:], ip)
	copy(a.macKey[:], mac)
	if f.cfg.Metadata && cfg.Metadata != nil {
		a.info.MetadataURL = "http://" + MetadataIP
	}
	if f.cfg.WireServer && cfg.WireServer != nil {
		a.info.WireServerURL = "http://" + WireServerIP
	}
	var err error
	if cfg.SSH {
		a.ssh, err = net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", cfg.SSHPort))
		if err != nil {
			cancel()
			return nil, fmt.Errorf("SSH forwarding: %w", err)
		}
		a.info.SSHAddress = a.ssh.Addr().String()
	}
	if cfg.SocketPath != "" {
		a.listener, err = net.Listen("unix", cfg.SocketPath)
		if err != nil {
			if a.ssh != nil {
				_ = a.ssh.Close()
			}
			cancel()
			return nil, fmt.Errorf("network socket: %w", err)
		}
	}
	f.atts = append(f.atts, a)
	f.claimed[lease] = true
	delete(f.reservations, cfg.Name)
	if cfg.Name != "" {
		f.names[cfg.Name] = a
	}
	f.byMAC[a.macKey] = a
	f.byIP[a.ipKey] = a
	a.live.Store(true)
	if a.ssh != nil {
		a.goRun(a.serveSSH)
	}
	if a.listener != nil {
		a.goRun(func() {
			conn, acceptErr := a.listener.Accept()
			if acceptErr != nil {
				if a.ctx.Err() == nil {
					a.fail(acceptErr)
				}
				return
			}
			_ = a.listener.Close() // Exactly one QEMU connection per attachment.
			a.serveConn(conn)
		})
	}
	return a, nil
}

func (a *Attachment) IP() string  { return a.ip.String() }
func (a *Attachment) MAC() string { return a.mac.String() }

// Subnet is the overlay subnet in CIDR notation, and Gateway its gateway
// address: the network facts provider metadata reports for this lease.
func (a *Attachment) Subnet() string  { return a.f.addr.subnet.String() }
func (a *Attachment) Gateway() string { return a.f.addr.gateway.String() }

// Name returns the attachment's DNS label.
func (a *Attachment) Name() string { return a.name }

func (a *Attachment) Snapshot() Snapshot {
	s := a.info
	s.FramesReceived = a.received.Load()
	s.FramesSent = a.sent.Load()
	s.JumboFramesReceived = a.jumboReceived.Load()
	s.JumboFramesSent = a.jumboSent.Load()
	s.DHCPOffers = a.offers.Load()
	s.DHCPACKs = a.acks.Load()
	s.DNSQueries = a.queries.Load()
	s.MetadataRequests = a.metadata.Load()
	s.WireServerRequests = a.wireRequests.Load()
	s.HostPluginRequests = a.hostPluginRequests.Load()
	s.UnroutableGuestReplies = a.unroutable.Load()
	s.SpoofedFramesDropped = a.spoofed.Load()
	s.UnroutableFramesDropped = a.unroutableFrames.Load()
	if a.f.egress != nil {
		s.Egress = a.f.egress.label
		a.eg.fill(&s)
	}
	if a.cfg.Capture != nil {
		c := a.cfg.Capture.Stats()
		s.CaptureFrames, s.CaptureBytes, s.CaptureDropped, s.CaptureError = c.Frames, c.Bytes, c.Dropped, c.Error
	}
	return s
}

// Errors delivers the first unread failure of this attachment: its stream, its
// listeners, or the shared services stack.
func (a *Attachment) Errors() <-chan error { return a.errors }

// FirstErrorTime records when the first error was reported, with its monotonic
// clock component. It is zero if no error was reported.
func (a *Attachment) FirstErrorTime() time.Time {
	a.errorMu.Lock()
	defer a.errorMu.Unlock()
	return a.firstErrorAt
}

func (a *Attachment) fail(err error) {
	if a.ctx.Err() != nil {
		return
	}
	a.errorMu.Lock()
	defer a.errorMu.Unlock()
	observed := time.Now()
	select {
	case a.errors <- err:
		if a.firstErrorAt.IsZero() {
			a.firstErrorAt = observed
		}
	default:
	}
}

func (a *Attachment) goRun(fn func()) { a.wg.Add(1); go func() { defer a.wg.Done(); fn() }() }

// closeResources detaches the port and stops its listeners and connections
// without joining goroutines, so a port's own goroutines may call it.
func (a *Attachment) closeResources() {
	a.closeOnce.Do(func() {
		a.cancel()
		a.live.Store(false)
		a.f.mu.Lock()
		if a.f.byMAC[a.macKey] == a {
			delete(a.f.byMAC, a.macKey)
		}
		if a.f.byIP[a.ipKey] == a {
			delete(a.f.byIP, a.ipKey)
		}
		a.f.mu.Unlock()
		a.conns.closeAll()
		if a.listener != nil {
			_ = a.listener.Close()
		}
		if a.ssh != nil {
			_ = a.ssh.Close()
		}
	})
}

// Close detaches this attachment and joins its goroutines; the others keep
// running. The slot and name stay reserved.
func (a *Attachment) Close() {
	a.closeResources()
	a.wg.Wait()
}

// DialGuestSSH opens SSH directly on the services stack without a host listener.
func (a *Attachment) DialGuestSSH(ctx context.Context) (net.Conn, error) {
	return gonet.DialContextTCP(ctx, a.f.stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4Slice(a.ip), Port: 22}, ipv4.ProtocolNumber)
}

func (a *Attachment) serveSSH() {
	for {
		conn, err := a.ssh.Accept()
		if err != nil {
			if a.ctx.Err() == nil {
				a.fail(err)
			}
			return
		}
		if !a.conns.track(conn) {
			continue
		}
		a.goRun(func() {
			defer a.conns.untrack(conn)
			ctx, cancel := context.WithTimeout(a.ctx, 5*time.Second)
			guest, err := a.DialGuestSSH(ctx)
			cancel()
			if err != nil {
				return
			}
			if !a.conns.track(guest) {
				return
			}
			defer a.conns.untrack(guest)
			copied := make(chan struct{})
			go func() { _, _ = io.Copy(guest, conn); _ = guest.Close(); close(copied) }()
			_, _ = io.Copy(conn, guest)
			_ = conn.Close()
			<-copied
		})
	}
}

// deliver queues a frame toward the port. The frame is shared and read-only.
func (a *Attachment) deliver(frame []byte) {
	if !a.live.Load() {
		return
	}
	select {
	case a.out <- frame:
	default: // Full port queue: drop, like a congested switch port.
	}
}

// serveConn uses QEMU's stream netdev framing: a 32-bit big-endian length
// followed by one Ethernet frame. The port's reader applies port security and
// hands frames to the switch; its writer drains the port queue.
func (a *Attachment) serveConn(conn net.Conn) {
	if !a.conns.track(conn) {
		return
	}
	defer a.conns.untrack(conn)
	done, outputDone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(outputDone)
		for {
			var data []byte
			select {
			case <-done:
				return
			case <-a.ctx.Done():
				return
			case data = <-a.out:
			}
			jumbo := len(data) > 1522
			err := writeFrame(conn, data)
			if err == nil {
				a.cfg.Capture.WriteFrame(data)
			}
			if err == nil && a.cfg.ObserveARP != nil {
				if event, ok := parseARP(data, true); ok {
					a.cfg.ObserveARP(event)
				}
			}
			if err == nil && a.cfg.ObserveICMPEcho != nil {
				if event, ok := parseICMPEcho(data, true); ok {
					a.cfg.ObserveICMPEcho(event)
				}
			}
			if err != nil {
				a.fail(fmt.Errorf("write guest network stream: %w", err))
				_ = conn.Close()
				return
			}
			a.sent.Add(1)
			if jumbo {
				a.jumboSent.Add(1)
			}
		}
	}()
	// Closing the socket unblocks the writer even if QEMU stops reading.
	defer func() {
		_ = conn.Close()
		close(done)
		<-outputDone
		if a.legacy {
			a.f.cancel() // The single guest's stream ending ends the network.
		} else {
			a.closeResources() // Detach only this port.
		}
	}()
	for {
		frame, err := readFrame(conn)
		if err != nil {
			if a.ctx.Err() == nil {
				a.fail(fmt.Errorf("guest network stream: %w", err))
			}
			return
		}
		if len(frame) < header.EthernetMinimumSize {
			continue
		}
		if a.cfg.ObserveARP != nil {
			if event, ok := parseARP(frame, false); ok {
				a.cfg.ObserveARP(event)
			}
		}
		if a.cfg.ObserveICMPEcho != nil {
			if event, ok := parseICMPEcho(frame, false); ok {
				a.cfg.ObserveICMPEcho(event)
			}
		}
		a.cfg.Capture.WriteFrame(frame)
		a.received.Add(1)
		if len(frame) > 1522 {
			a.jumboReceived.Add(1)
		}
		if !a.legacy && !a.permit(frame) {
			a.spoofed.Add(1)
			continue
		}
		a.f.forwardFromPort(a, frame)
	}
}

// serveSwitch moves frames from the services stack to the ports.
func (f *Fabric) serveSwitch() {
	for {
		pkt := f.link.ReadContext(f.ctx)
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		pkt.DecRef()
		frame := bytes.Clone(view.AsSlice())
		view.Release()
		f.forwardFromServices(frame)
	}
}

func isGroupMAC(frame []byte) bool { return frame[0]&1 != 0 }

var gatewayMACKey = func() (k [6]byte) {
	mac, _ := net.ParseMAC(GatewayMAC)
	copy(k[:], mac)
	return
}()

// azureProxyMAC is the MAC Azure's virtual network answers ARP with.
var azureProxyMAC = net.HardwareAddr{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc}

// peerMAC is the source MAC a receiver sees for traffic from attachment a, and
// the MAC the fabric answers ARP with for a's address: the provider rule of
// docs/networking/overlay-design.md. ec2 and no provider expose the lease MAC, gce the gateway
// MAC and azure a fixed virtual MAC.
func (f *Fabric) peerMAC(a *Attachment) net.HardwareAddr {
	switch f.cfg.Provider {
	case "gce":
		return gatewayMACAddr
	case "azure":
		return azureProxyMAC
	}
	return a.mac
}

var gatewayMACAddr = func() net.HardwareAddr { m, _ := net.ParseMAC(GatewayMAC); return m }()

// isServiceIP reports whether ip is an address the services stack owns.
func (f *Fabric) isServiceIP(ip []byte) bool {
	var k [4]byte
	copy(k[:], ip)
	return f.services[k]
}

// forwardFromPort routes a frame that passed port security; see "Router" in
// docs/networking/overlay-design.md. The one-guest legacy network has no peers and hands every
// frame to the services stack, as it always did.
func (f *Fabric) forwardFromPort(src *Attachment, frame []byte) {
	if f.legacy {
		if f.egress == nil || f.legacyAdmit(frame) {
			f.inject(frame)
		}
		return
	}
	var dst [6]byte
	copy(dst[:], frame[:6])
	group := isGroupMAC(frame)
	switch uint16(frame[12])<<8 | uint16(frame[13]) {
	case 0x0806:
		f.routeARP(src, frame, dst)
	case 0x0800:
		ip, ihl, ok := ipv4Datagram(frame)
		if !ok {
			return
		}
		if group {
			// Broadcast and multicast reach the services stack for DHCP only.
			if sp, dp, ok := udpPorts(ip, ihl); ok && sp == 68 && dp == 67 {
				f.inject(frame)
			}
			return
		}
		f.routeIPv4(src, frame, ip, dst)
	}
	// Everything else, including other ethertypes, is dropped.
}

// routeARP never delivers ARP to another port. Requests for service addresses
// and replies to the gateway go to the services stack; a request for another
// attachment's address is answered here; the rest is consumed.
func (f *Fabric) routeARP(src *Attachment, frame []byte, dst [6]byte) {
	op := uint16(frame[20])<<8 | uint16(frame[21])
	tpa := frame[38:42]
	if op == 2 {
		if dst == gatewayMACKey {
			f.inject(frame)
		}
		return
	}
	if op != 1 {
		return
	}
	if f.isServiceIP(tpa) {
		f.inject(frame)
		return
	}
	spa := frame[28:32]
	if bytes.Equal(spa, []byte{0, 0, 0, 0}) || bytes.Equal(spa, tpa) {
		return // Probe or gratuitous ARP.
	}
	var key [4]byte
	copy(key[:], tpa)
	f.mu.RLock()
	peer := f.byIP[key]
	f.mu.RUnlock()
	if peer == nil || peer == src {
		return
	}
	mac := f.peerMAC(peer)
	reply := make([]byte, 42)
	copy(reply[0:], frame[6:12])
	copy(reply[6:], mac)
	copy(reply[12:], []byte{0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 2})
	copy(reply[22:], mac)
	copy(reply[28:], tpa)
	copy(reply[32:], frame[22:28])
	copy(reply[38:], spa)
	src.deliver(reply)
}

// routeIPv4 routes unicast IPv4 by destination address. The destination MAC
// must be one the sender could have learned.
func (f *Fabric) routeIPv4(src *Attachment, frame, ip []byte, dst [6]byte) {
	dstIP := ip[16:20]
	if f.isServiceIP(dstIP) {
		if dst != gatewayMACKey && !bytes.Equal(dst[:], f.proxyMAC()) {
			src.unroutableFrames.Add(1)
			return
		}
		out := bytes.Clone(frame)
		copy(out[0:], gatewayMACAddr)
		f.inject(out)
		return
	}
	if f.egressRoute(frame, ip, dst) {
		return
	}
	var key [4]byte
	copy(key[:], dstIP)
	f.mu.RLock()
	peer := f.byIP[key]
	f.mu.RUnlock()
	if peer == nil || peer == src || !(dst == gatewayMACKey || bytes.Equal(dst[:], f.proxyMAC()) || (f.cfg.Provider != "gce" && f.cfg.Provider != "azure" && bytes.Equal(dst[:], peer.mac))) {
		src.unroutableFrames.Add(1)
		return
	}
	out := bytes.Clone(frame)
	copy(out[0:], peer.mac)
	copy(out[6:], f.peerMAC(src))
	peer.deliver(out)
}

// proxyMAC is the provider's shared proxy MAC, or nil when the provider
// exposes lease MACs instead.
func (f *Fabric) proxyMAC() []byte {
	switch f.cfg.Provider {
	case "gce":
		return gatewayMACAddr
	case "azure":
		return azureProxyMAC
	}
	return nil
}

// forwardFromServices delivers a frame the services stack emitted. Unicast
// goes by destination MAC. A broadcast ARP request goes only to the port
// leasing the target, and a DHCP reply only to the port whose MAC is chaddr.
// No other broadcast is delivered. The legacy guest receives everything.
func (f *Fabric) forwardFromServices(frame []byte) {
	if len(frame) < header.EthernetMinimumSize {
		return
	}
	var dst [6]byte
	copy(dst[:], frame[:6])
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.legacy {
		a := f.byMAC[dst]
		if a == nil && len(f.atts) > 0 {
			// The legacy guest may use any MAC (replies follow the MAC it
			// ARPed from), and it is the only port.
			a = f.atts[0]
		}
		if a != nil {
			a.deliver(frame)
		}
		return
	}
	if chaddr, isDHCP := dhcpClientReply(frame); isDHCP {
		if a := f.byMAC[chaddr]; a != nil {
			a.deliver(frame)
		}
		return
	}
	if isGroupMAC(frame) {
		if len(frame) >= 42 && frame[12] == 0x08 && frame[13] == 0x06 && frame[21] == 1 {
			var key [4]byte
			copy(key[:], frame[38:42])
			if a := f.byIP[key]; a != nil {
				a.deliver(frame)
			}
		}
		return
	}
	if a := f.byMAC[dst]; a != nil {
		a.deliver(frame)
	}
}

func (f *Fabric) inject(frame []byte) {
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(frame)})
	f.link.InjectInbound(0, pkt)
	pkt.DecRef()
}

// ipv4Datagram returns the IPv4 header length and datagram bytes of an
// unfragmented IPv4 frame, or ok=false.
func ipv4Datagram(frame []byte) (ip []byte, ihl int, ok bool) {
	if len(frame) < 14+20 || frame[12] != 0x08 || frame[13] != 0x00 {
		return nil, 0, false
	}
	ip = frame[14:]
	ihl = int(ip[0]&15) * 4
	if ip[0]>>4 != 4 || ihl < 20 || ihl > len(ip) {
		return nil, 0, false
	}
	return ip, ihl, true
}

// udpPorts returns the ports of an unfragmented IPv4 UDP datagram.
func udpPorts(ip []byte, ihl int) (src, dst uint16, ok bool) {
	if ip[9] != 17 || (uint16(ip[6])<<8|uint16(ip[7]))&0x1fff != 0 || len(ip) < ihl+8 {
		return 0, 0, false
	}
	return uint16(ip[ihl])<<8 | uint16(ip[ihl+1]), uint16(ip[ihl+2])<<8 | uint16(ip[ihl+3]), true
}

// dhcpClientReply reports whether the frame is IPv4 UDP to port 68 and, if it
// carries a complete BOOTP header, the chaddr it answers. chaddr is the zero
// MAC for a truncated datagram, which no port owns.
func dhcpClientReply(frame []byte) (chaddr [6]byte, isDHCP bool) {
	ip, ihl, ok := ipv4Datagram(frame)
	if !ok {
		return chaddr, false
	}
	_, dport, ok := udpPorts(ip, ihl)
	if !ok || dport != 68 {
		return chaddr, false
	}
	bootp := ip[ihl+8:]
	if len(bootp) >= 34 {
		copy(chaddr[:], bootp[28:34])
	}
	return chaddr, true
}

// permit implements port security: the Ethernet source must be the port's
// lease MAC; an IPv4 source must be the lease IP (0.0.0.0 only for DHCP
// client traffic, UDP 68 to 67); an ARP sender must be the lease MAC and the
// lease IP (0.0.0.0 for a probe). Only IPv4, ARP and IPv6 are switched.
// Malformed IPv4 and ARP frames fail the check as well.
func (a *Attachment) permit(frame []byte) bool {
	if !bytes.Equal(frame[6:12], a.mac) {
		return false
	}
	switch uint16(frame[12])<<8 | uint16(frame[13]) {
	case 0x0800:
		ip, ihl, ok := ipv4Datagram(frame)
		if !ok {
			return false
		}
		var src [4]byte
		copy(src[:], ip[12:16])
		sport, dport, isUDP := udpPorts(ip, ihl)
		if isUDP && sport == 68 && dport == 67 {
			// DHCP client traffic may come from 0.0.0.0, but it may only ask
			// for the port's own lease: chaddr is bound to the port MAC.
			bootp := ip[ihl+8:]
			return (src == a.ipKey || src == [4]byte{}) && len(bootp) >= 34 && bytes.Equal(bootp[28:34], a.mac)
		}
		if src == [4]byte{} && ip[9] == 2 && ip[16] == 224 && ip[17] == 0 && ip[18] == 0 {
			// RFC 3376 §4.2.13: a host that has no address yet may send
			// IGMP reports from 0.0.0.0 (Linux does while reconfiguring an
			// interface). Link-local multicast never leaves the fabric:
			// the router passes multicast to the services stack for DHCP
			// only, so such a report impersonates no one.
			return true
		}
		return src == a.ipKey
	case 0x0806:
		if len(frame) < 42 || frame[14] != 0 || frame[15] != 1 || frame[16] != 0x08 || frame[17] != 0 || frame[18] != 6 || frame[19] != 4 {
			return false
		}
		if !bytes.Equal(frame[22:28], a.mac) {
			return false
		}
		var spa [4]byte
		copy(spa[:], frame[28:32])
		return spa == a.ipKey || spa == [4]byte{}
	case 0x86dd:
		return true
	}
	return false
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
