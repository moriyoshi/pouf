// SPDX-License-Identifier: MIT OR Apache-2.0

// Package network provides a private, IPv4-only network for one or more VMs.
// It never installs host routes, opens TAP devices, or forwards guest-initiated
// connections to host sockets. Only an explicitly requested loopback SSH listener is exposed.
//
// A Fabric (fabric.go) is the general form: up to MaxAttachments guests behind
// an L2 switch. Network, created by New, is the original single-guest private
// network and is implemented as a Fabric with exactly one attachment.
package network

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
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
	// Capture records the guest's Ethernet frames; see AttachConfig.Capture.
	Capture *PcapWriter
	// Egress enables policy-controlled egress; nil denies it.
	Egress *EgressConfig
}

type Snapshot struct {
	WireServerURL      string `json:"wire_server_url,omitempty"`
	WireServerRequests uint64 `json:"wire_server_requests,omitempty"`
	HostPluginRequests uint64 `json:"host_plugin_requests,omitempty"`
	Mode               string `json:"mode"`
	MTU                uint16 `json:"mtu,omitempty"`
	Subnet             string `json:"subnet,omitempty"`
	GuestIP            string `json:"guest_ip,omitempty"`
	GuestMAC           string `json:"guest_mac,omitempty"`
	Gateway            string `json:"gateway,omitempty"`
	DNS                string `json:"dns,omitempty"`
	MetadataURL        string `json:"metadata_url,omitempty"`
	SSHAddress         string `json:"ssh_address,omitempty"`
	Egress             string `json:"egress"`
	// Overlay and InstanceName identify an overlay attachment, and
	// LeasePrefix is its DHCP lease prefix length (24, or 32 on a GCE
	// overlay). They are empty for the one-guest private network, which
	// always leases a /24 of Subnet.
	Overlay             string `json:"overlay,omitempty"`
	InstanceName        string `json:"instance_name,omitempty"`
	LeasePrefix         int    `json:"lease_prefix,omitempty"`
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
	// SpoofedFramesDropped counts frames from this attachment's port that
	// failed port security (foreign source MAC or IPv4/ARP sender address).
	SpoofedFramesDropped uint64 `json:"spoofed_frames_dropped,omitempty"`
	// UnroutableFramesDropped counts IPv4 frames from this port that the
	// fabric could not route (unleased destination or unexpected MAC).
	UnroutableFramesDropped uint64 `json:"unroutable_frames_dropped,omitempty"`
	// Capture* describe the opt-in packet capture of this port: frames and
	// file bytes written, frames dropped after the byte cap, and the first
	// write error (which disables capture).
	CaptureFrames  uint64 `json:"capture_frames,omitempty"`
	CaptureBytes   uint64 `json:"capture_bytes,omitempty"`
	CaptureDropped uint64 `json:"capture_dropped,omitempty"`
	CaptureError   string `json:"capture_error,omitempty"`
	// Egress* count relayed flows, denials and bytes; DNSForwarded counts
	// queries answered by an upstream resolver. See "Egress" in docs/OVERLAY.md.
	EgressTCPConnections uint64 `json:"egress_tcp_connections,omitempty"`
	EgressUDPFlows       uint64 `json:"egress_udp_flows,omitempty"`
	EgressDenied         uint64 `json:"egress_denied,omitempty"`
	EgressBytesToHost    uint64 `json:"egress_bytes_to_host,omitempty"`
	EgressBytesToGuest   uint64 `json:"egress_bytes_to_guest,omitempty"`
	DNSForwarded         uint64 `json:"dns_forwarded,omitempty"`
}

// Network is the single-guest private network: a Fabric with one attachment at
// slot 0 (GuestIP/GuestMAC). The embedded-looking fields below exist so that
// the original package-internal surface keeps working; all behavior lives in
// the fabric and its attachment.
type Network struct {
	ctx    context.Context
	config Config
	stack  *stack.Stack
	fabric *Fabric
	att    *Attachment

	// errors and firstErrorAt serve only a Network without an attachment.
	errors       chan error
	errorMu      sync.Mutex
	firstErrorAt time.Time
}

// New creates the legacy single-guest network. Unlike an overlay attachment,
// the guest on this path is not subject to IPv4/ARP source checks, the
// guest's stream ending cancels the whole network, and any HTTP or DNS client
// address is attributed to the one guest.
func New(ctx context.Context, cfg Config) (*Network, error) {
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
	f, err := newFabric(ctx, FabricConfig{
		Provider: cfg.MetadataProvider, MTU: cfg.MTU,
		Metadata: cfg.Metadata != nil, WireServer: cfg.WireServer != nil, HostPlugin: cfg.HostPlugin != nil,
		Egress: cfg.Egress,
	}, true)
	if err != nil {
		return nil, err
	}
	att, err := f.attach(AttachConfig{
		SocketPath: cfg.SocketPath, Metadata: cfg.Metadata, WireServer: cfg.WireServer, HostPlugin: cfg.HostPlugin,
		SSH: cfg.SSH, SSHPort: cfg.SSHPort, ObserveARP: cfg.ObserveARP, ObserveICMPEcho: cfg.ObserveICMPEcho, Capture: cfg.Capture,
	}, true)
	if err != nil {
		f.Close()
		return nil, err
	}
	return &Network{ctx: f.ctx, config: cfg, stack: f.stack, fabric: f, att: att}, nil
}

func (n *Network) Snapshot() Snapshot { return n.att.Snapshot() }

// IP and MAC return the guest's lease, the fixed GuestIP and GuestMAC.
func (n *Network) IP() string  { return n.att.IP() }
func (n *Network) MAC() string { return n.att.MAC() }

func (n *Network) Errors() <-chan error {
	if n.att != nil {
		return n.att.errors
	}
	return n.errors
}

// FirstErrorTime records when the first error was reported, with its monotonic
// clock component, so an owner can distinguish a guest failure from an EOF
// observed after an intentional VM stop. It is zero if no error was reported.
func (n *Network) FirstErrorTime() time.Time {
	if n.att != nil {
		return n.att.FirstErrorTime()
	}
	n.errorMu.Lock()
	defer n.errorMu.Unlock()
	return n.firstErrorAt
}

func (n *Network) fail(err error) {
	if n.att != nil {
		n.att.fail(err)
		return
	}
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

func (n *Network) goRun(fn func()) { n.fabric.goRun(fn) }

func (n *Network) Close() {
	if n.fabric != nil {
		n.fabric.Close()
	}
}

// serveConn serves one guest stream on the network's only attachment.
func (n *Network) serveConn(conn net.Conn) { n.att.serveConn(conn) }

// DialGuestSSH opens SSH directly on the private stack without a host listener.
func (n *Network) DialGuestSSH(ctx context.Context) (net.Conn, error) {
	return n.att.DialGuestSSH(ctx)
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

// EgressTraceDropped counts egress trace records that were not written; see
// Fabric.EgressTraceDropped.
func (n *Network) EgressTraceDropped() uint64 {
	if n.fabric == nil {
		return 0
	}
	return n.fabric.EgressTraceDropped()
}
