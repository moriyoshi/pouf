// SPDX-License-Identifier: MIT OR Apache-2.0

package network

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// egressCounters are one attachment's egress evidence and relay slots.
type egressCounters struct {
	tcp, udp, denied, toHost, toGuest, dnsForwarded atomic.Uint64
	activeTCP, activeUDP                            atomic.Int64
}

func (c *egressCounters) fill(s *Snapshot) {
	s.EgressTCPConnections, s.EgressUDPFlows, s.EgressDenied = c.tcp.Load(), c.udp.Load(), c.denied.Load()
	s.EgressBytesToHost, s.EgressBytesToGuest, s.DNSForwarded = c.toHost.Load(), c.toGuest.Load(), c.dnsForwarded.Load()
}

// egressState is a fabric's egress relay. Its goroutines are joined by wait.
type egressState struct {
	f        *Fabric
	cfg      *EgressConfig
	label    string
	never    []deniedRange // the never-allow set, with the fabric's subnet
	dns      []netip.AddrPort
	trace    *traceWriter
	dnsSlots chan struct{}

	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

func newEgress(f *Fabric, cfg *EgressConfig) *egressState {
	c := *cfg
	if c.dialer == nil {
		d := &net.Dialer{}
		c.dialer = d.DialContext
	}
	if c.hostAddrs == nil {
		c.hostAddrs = defaultHostAddrs
	}
	if c.udpIdle <= 0 {
		c.udpIdle = egressUDPIdle
	}
	if c.dialTimeout <= 0 {
		c.dialTimeout = egressDialTimeout
	}
	if c.dnsTimeout <= 0 {
		c.dnsTimeout = egressDNSTimeout
	}
	if c.maxTCP <= 0 {
		c.maxTCP = egressMaxTCP
	}
	if c.maxUDP <= 0 {
		c.maxUDP = egressMaxUDP
	}
	e := &egressState{f: f, cfg: &c, label: c.label(), never: neverAllowIn(f.addr.subnet), dns: c.DNS, dnsSlots: make(chan struct{}, 64)}
	if len(e.dns) == 0 {
		path := c.resolvConf
		if path == "" {
			path = "/etc/resolv.conf"
		}
		e.dns = resolvConfNameservers(path)
	}
	if c.Trace != nil {
		e.trace = &traceWriter{w: c.Trace, limit: egressTraceLimit}
	}
	return e
}

// install makes the services stack terminate flows to any address: promiscuous
// mode, spoofing and a default route, plus the TCP and UDP forwarders. Bound
// listeners are matched by the stack first; the forwarders only see packets no
// endpoint claims.
func (e *egressState) install(s *stack.Stack) error {
	if err := s.SetPromiscuousMode(1, true); err != nil {
		return errors.New("egress promiscuous mode: " + err.String())
	}
	if err := s.SetSpoofing(1, true); err != nil {
		return errors.New("egress spoofing: " + err.String())
	}
	s.SetRouteTable(append(s.GetRouteTable(), tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1}))
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(s, 0, 1024, e.handleTCP).HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(s, e.handleUDP).HandlePacket)
	return nil
}

// spawn runs fn in a goroutine joined by wait, unless egress is shutting down.
func (e *egressState) spawn(fn func()) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return false
	}
	e.wg.Add(1)
	go func() { defer e.wg.Done(); fn() }()
	return true
}

// shutdown stops new relays; open ones end when their connections are closed.
func (e *egressState) shutdown() {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.closed = true
	e.mu.Unlock()
}

func (e *egressState) wait() {
	if e != nil {
		e.wg.Wait()
	}
}

func acquire(c *atomic.Int64, max int) bool {
	if c.Add(1) > int64(max) {
		c.Add(-1)
		return false
	}
	return true
}

// verdict applies the policy at dial time. A failure to list host addresses
// denies the flow.
func (e *egressState) verdict(dst netip.Addr) (bool, string) {
	host, err := e.cfg.hostAddrs()
	if err != nil {
		return false, "host interface listing failed"
	}
	return egressVerdictIn(e.never, dst, e.cfg.Allow, host)
}

// egressRoute hands an off-subnet unicast IPv4 frame to the services stack.
// It reports whether it consumed the frame; ICMP is never relayed.
func (f *Fabric) egressRoute(frame, ip []byte, dst [6]byte) bool {
	if f.egress == nil || !f.offSubnetUnicast(ip[16:20]) || ip[9] == 1 {
		return false
	}
	if dst != gatewayMACKey && !bytes.Equal(dst[:], f.proxyMAC()) {
		return false
	}
	out := bytes.Clone(frame)
	copy(out[0:], gatewayMACAddr)
	f.inject(out)
	return true
}

// offSubnetUnicast reports whether a destination is outside the overlay
// subnet and could be unicast (not multicast, reserved or this-network).
func (f *Fabric) offSubnetUnicast(ip []byte) bool {
	if ip[0] == 0 || ip[0] >= 224 {
		return false
	}
	return !f.addr.subnet.Contains(netip.AddrFrom4([4]byte(ip)))
}

// legacyAdmit filters frames of the one-guest network when egress is on. The
// promiscuous stack would otherwise answer ICMP echo and ARP for any address.
func (f *Fabric) legacyAdmit(frame []byte) bool {
	switch uint16(frame[12])<<8 | uint16(frame[13]) {
	case 0x0800:
		if ip, _, ok := ipv4Datagram(frame); ok && ip[9] == 1 && !f.isServiceIP(ip[16:20]) {
			return false
		}
	case 0x0806:
		if len(frame) >= 42 && frame[21] == 1 && !f.isServiceIP(frame[38:42]) {
			return false
		}
	}
	return true
}

func addrOf(a tcpip.Address) netip.Addr {
	addr, _ := netip.AddrFromSlice(a.AsSlice())
	return addr.Unmap()
}

func (e *egressState) attachmentFor(id stack.TransportEndpointID) (*Attachment, netip.AddrPort) {
	dst := netip.AddrPortFrom(addrOf(id.LocalAddress), id.LocalPort)
	// Egress is only for a guest's own unicast traffic. Broadcast and
	// multicast are not flows, and a packet from a service address is the
	// services stack's own traffic looping back in promiscuous mode (for
	// example its broadcast DHCP replies). Neither is relayed, counted or
	// traced.
	if !e.f.egressFlowDestination(dst.Addr()) || e.f.isServiceIP(id.RemoteAddress.AsSlice()) {
		return nil, dst
	}
	return e.f.attachmentByIP(net.IP(id.RemoteAddress.AsSlice())), dst
}

// egressFlowDestination reports whether dst can be the destination of a
// guest flow: not the limited broadcast, the overlay subnet's broadcast or a
// multicast group.
func (f *Fabric) egressFlowDestination(dst netip.Addr) bool {
	return dst != netip.AddrFrom4([4]byte{255, 255, 255, 255}) && dst != f.addr.broadcast() && !dst.IsMulticast()
}

// flowTrace is one egress.jsonl record.
type flowTrace struct {
	Time         string `json:"time"`
	Instance     string `json:"instance"`
	Proto        string `json:"proto"`
	Dst          string `json:"dst"`
	Verdict      string `json:"verdict"` // allowed, denied or error
	Reason       string `json:"reason,omitempty"`
	BytesToHost  uint64 `json:"bytes_to_host"`
	BytesToGuest uint64 `json:"bytes_to_guest"`
	DurationMS   int64  `json:"duration_ms"`
}

func (e *egressState) record(att *Attachment, proto string, dst netip.AddrPort, verdict, reason string, start time.Time, toHost, toGuest uint64) {
	if e.trace == nil {
		return
	}
	e.trace.write(flowTrace{
		Time: start.UTC().Format(time.RFC3339Nano), Instance: att.name, Proto: proto, Dst: dst.String(),
		Verdict: verdict, Reason: reason, BytesToHost: toHost, BytesToGuest: toGuest,
		DurationMS: time.Since(start).Milliseconds(),
	})
}

func (e *egressState) deny(att *Attachment, proto string, dst netip.AddrPort, reason string) {
	att.eg.denied.Add(1)
	e.record(att, proto, dst, "denied", reason, time.Now(), 0, 0)
}

func (e *egressState) handleTCP(r *tcp.ForwarderRequest) {
	att, dst := e.attachmentFor(r.ID())
	if att == nil {
		r.Complete(true)
		return
	}
	if ok, reason := e.verdict(dst.Addr()); !ok {
		e.deny(att, "tcp", dst, reason)
		r.Complete(true)
		return
	}
	if !acquire(&att.eg.activeTCP, e.cfg.maxTCP) {
		e.deny(att, "tcp", dst, "relay limit")
		r.Complete(true)
		return
	}
	if !e.spawn(func() { defer att.eg.activeTCP.Add(-1); e.relayTCP(att, r, dst) }) {
		att.eg.activeTCP.Add(-1)
		r.Complete(true)
	}
}

// countWriter counts bytes written, both per flow and on the attachment.
type countWriter struct {
	w       io.Writer
	flow    *atomic.Uint64
	counter *atomic.Uint64
}

func (c countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.flow.Add(uint64(n))
	c.counter.Add(uint64(n))
	return n, err
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

// relayTCP completes the guest handshake only after the host dial succeeded,
// so a refused or failed dial reaches the guest as a reset.
func (e *egressState) relayTCP(att *Attachment, r *tcp.ForwarderRequest, dst netip.AddrPort) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(att.ctx, e.cfg.dialTimeout)
	host, err := e.cfg.dialer(ctx, "tcp", dst.String())
	cancel()
	if err != nil {
		r.Complete(true)
		e.record(att, "tcp", dst, "error", "dial failed: "+err.Error(), start, 0, 0)
		return
	}
	if !att.conns.track(host) {
		r.Complete(true)
		return
	}
	defer att.conns.untrack(host)
	var queue waiter.Queue
	ep, terr := r.CreateEndpoint(&queue)
	if terr != nil {
		r.Complete(true)
		e.record(att, "tcp", dst, "error", "guest endpoint: "+terr.String(), start, 0, 0)
		return
	}
	r.Complete(false)
	guest := gonet.NewTCPConn(&queue, ep)
	if !att.conns.track(guest) {
		return
	}
	defer att.conns.untrack(guest)
	att.eg.tcp.Add(1)
	var toHost, toGuest atomic.Uint64
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, err := io.Copy(countWriter{guest, &toGuest, &att.eg.toGuest}, host)
		if err != nil {
			_ = guest.Close()
			return
		}
		closeWrite(guest)
	}()
	if _, err := io.Copy(countWriter{host, &toHost, &att.eg.toHost}, guest); err != nil {
		_ = host.Close()
	} else {
		closeWrite(host)
	}
	<-done
	e.record(att, "tcp", dst, "allowed", "", start, toHost.Load(), toGuest.Load())
}

func (e *egressState) handleUDP(r *udp.ForwarderRequest) bool {
	att, dst := e.attachmentFor(r.ID())
	if att == nil {
		return true
	}
	if ok, reason := e.verdict(dst.Addr()); !ok {
		e.deny(att, "udp", dst, reason)
		return true
	}
	if !acquire(&att.eg.activeUDP, e.cfg.maxUDP) {
		e.deny(att, "udp", dst, "flow limit")
		return true
	}
	start := time.Now()
	release := func() { att.eg.activeUDP.Add(-1) }
	ctx, cancel := context.WithTimeout(att.ctx, e.cfg.dialTimeout)
	host, err := e.cfg.dialer(ctx, "udp", dst.String())
	cancel()
	if err != nil {
		release()
		e.record(att, "udp", dst, "error", "dial failed: "+err.Error(), start, 0, 0)
		return true
	}
	var queue waiter.Queue
	ep, terr := r.CreateEndpoint(&queue)
	if terr != nil {
		release()
		_ = host.Close()
		e.record(att, "udp", dst, "error", "guest endpoint: "+terr.String(), start, 0, 0)
		return true
	}
	guest := gonet.NewUDPConn(&queue, ep)
	att.eg.udp.Add(1)
	if !e.spawn(func() { defer release(); e.relayUDP(att, guest, host, dst, start) }) {
		release()
		_ = guest.Close()
		_ = host.Close()
	}
	return true
}

// relayUDP forwards datagrams between the guest flow and its host socket until
// the flow has been idle for the configured time.
func (e *egressState) relayUDP(att *Attachment, guest *gonet.UDPConn, host net.Conn, dst netip.AddrPort, start time.Time) {
	if !att.conns.track(host) {
		_ = guest.Close()
		return
	}
	defer att.conns.untrack(host)
	if !att.conns.track(guest) {
		return
	}
	defer att.conns.untrack(guest)
	idle := e.cfg.udpIdle
	timer := time.AfterFunc(idle, func() { _ = guest.Close(); _ = host.Close() })
	defer timer.Stop()
	var toHost, toGuest atomic.Uint64
	pump := func(dstConn, srcConn net.Conn, flow, total *atomic.Uint64) {
		buf := make([]byte, 65535)
		for {
			n, err := srcConn.Read(buf)
			if err != nil {
				break
			}
			timer.Reset(idle)
			if n, err = dstConn.Write(buf[:n]); err != nil {
				break
			}
			flow.Add(uint64(n))
			total.Add(uint64(n))
		}
		_ = guest.Close()
		_ = host.Close()
	}
	done := make(chan struct{})
	go func() { defer close(done); pump(guest, host, &toGuest, &att.eg.toGuest) }()
	pump(host, guest, &toHost, &att.eg.toHost)
	<-done
	e.record(att, "udp", dst, "allowed", "", start, toHost.Load(), toGuest.Load())
}

// traceWriter serializes JSON lines and caps the total size.
type traceWriter struct {
	mu      sync.Mutex
	w       io.Writer
	limit   int64
	written int64
	dropped uint64
}

func (t *traceWriter) write(v any) {
	line, err := json.Marshal(v)
	t.mu.Lock()
	defer t.mu.Unlock()
	if err != nil || t.written+int64(len(line))+1 > t.limit {
		t.dropped++
		return
	}
	if _, err := t.w.Write(append(line, '\n')); err != nil {
		t.dropped++
		return
	}
	t.written += int64(len(line)) + 1
}

func (t *traceWriter) droppedCount() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.dropped
}

// EgressTraceDropped counts trace records dropped after the 8 MiB cap or a
// write error. It is zero when egress or tracing is off.
func (f *Fabric) EgressTraceDropped() uint64 {
	if f.egress == nil || f.egress.trace == nil {
		return 0
	}
	return f.egress.trace.droppedCount()
}
