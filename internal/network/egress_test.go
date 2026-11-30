// SPDX-License-Identifier: MIT OR Apache-2.0

package network

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// Documentation addresses stand for "public" hosts; the injected dialer maps
// them to servers on 127.0.0.1, so no test touches a real network.
const (
	pubTCP = "203.0.113.10"
	pubUDP = "203.0.113.20"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) records(t *testing.T) []flowTrace {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []flowTrace
	for _, line := range strings.Split(strings.TrimSpace(b.buf.String()), "\n") {
		if line == "" {
			continue
		}
		var r flowTrace
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("trace line %q: %v", line, err)
		}
		out = append(out, r)
	}
	return out
}

// waitRecords polls until the trace holds n records.
func (b *lockedBuffer) waitRecords(t *testing.T, n int) []flowTrace {
	t.Helper()
	until := time.Now().Add(liveness)
	for time.Now().Before(until) {
		if r := b.records(t); len(r) >= n {
			return r
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("trace has %d records, want %d", len(b.records(t)), n)
	return nil
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	until := time.Now().Add(liveness)
	for time.Now().Before(until) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// egressFixture is a fabric with egress on and a synthetic guest.
type egressFixture struct {
	f     *Fabric
	p     *testPort
	trace *lockedBuffer

	mu     sync.Mutex
	dialed []string
}

func (x *egressFixture) dials() []string {
	x.mu.Lock()
	defer x.mu.Unlock()
	return append([]string(nil), x.dialed...)
}

// newEgressFixture maps each key of hosts ("203.0.113.10:7") to a real
// address. mutate may adjust the egress config before the fabric starts.
func newEgressFixture(t *testing.T, fcfg FabricConfig, hosts map[string]string, mutate func(*EgressConfig)) *egressFixture {
	t.Helper()
	x := &egressFixture{trace: &lockedBuffer{}}
	empty := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &EgressConfig{
		Trace:      x.trace,
		resolvConf: empty,
		hostAddrs:  func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("192.0.2.77")}, nil },
		dialer: func(ctx context.Context, network, address string) (net.Conn, error) {
			x.mu.Lock()
			x.dialed = append(x.dialed, network+" "+address)
			x.mu.Unlock()
			real, ok := hosts[address]
			if !ok {
				real = "127.0.0.1:1" // refused
			}
			var d net.Dialer
			return d.DialContext(ctx, network, real)
		},
	}
	if mutate != nil {
		mutate(cfg)
	}
	fcfg.Egress = cfg
	x.f = newTestFabric(t, fcfg)
	x.p = attachTestPort(t, x.f, AttachConfig{Name: "a"}, true)
	return x
}

func startEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() { _ = ln.Close(); wg.Wait() })
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() { defer wg.Done(); defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String()
}

func startUDPEcho(t *testing.T) string {
	t.Helper()
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() { _ = c.Close(); wg.Wait() })
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 65535)
		for {
			n, peer, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = c.WriteTo(buf[:n], peer)
		}
	}()
	return c.LocalAddr().String()
}

func (p *testPort) dialUDP(t *testing.T, laddr uint16, dst string, port uint16) *gonet.UDPConn {
	t.Helper()
	conn, err := gonet.DialUDP(p.stack, &tcpip.FullAddress{NIC: 1, Addr: address(p.att.IP()), Port: laddr}, &tcpip.FullAddress{NIC: 1, Addr: address(dst), Port: port}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestEgressVerdictTable(t *testing.T) {
	host := []netip.Addr{netip.MustParseAddr("192.0.2.77"), netip.MustParseAddr("203.0.113.99"), netip.MustParseAddr("::1")}
	allow := []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16"), netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("0.0.0.0/0")}
	narrow := []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16"), netip.MustParsePrefix("100.64.0.0/10")}
	cases := []struct {
		dst   string
		allow []netip.Prefix
		want  bool
		why   string
	}{
		// Public unicast.
		{"8.8.8.8", nil, true, "public"},
		{"1.1.1.1", nil, true, "public"},
		{"172.15.255.255", nil, true, "public"}, // just below 172.16/12
		{"172.32.0.0", nil, true, "public"},     // just above
		{"100.63.255.255", nil, true, "public"},
		{"100.128.0.0", nil, true, "public"},
		{"198.17.255.255", nil, true, "public"},
		{"198.20.0.0", nil, true, "public"},
		{"192.0.1.1", nil, true, "public"},
		{"223.255.255.255", nil, true, "public"},
		// Private ranges are denied by default.
		{"10.0.0.1", nil, false, "private"},
		{"10.255.255.255", nil, false, "private"},
		{"172.16.0.1", nil, false, "private"},
		{"172.31.255.255", nil, false, "private"},
		{"192.168.1.1", nil, false, "private"},
		{"100.64.0.1", nil, false, "private"},
		{"100.127.255.255", nil, false, "private"},
		{"198.18.0.1", nil, false, "private"},
		{"198.19.255.255", nil, false, "private"},
		{"192.0.0.1", nil, false, "private"},
		{"::ffff:10.1.2.3", nil, false, "private"},
		// ... and allowed only inside an allow CIDR.
		{"10.1.2.3", narrow, true, "allow 10.1.0.0/16"},
		{"10.2.0.1", narrow, false, "private"},
		{"100.100.1.1", narrow, true, "allow 100.64.0.0/10"},
		{"192.168.1.1", narrow, false, "private"},
		{"::ffff:10.1.2.3", narrow, true, "allow"},
		// Never allowed, even with 0.0.0.0/0 and covering CIDRs.
		{"127.0.0.1", allow, false, "loopback"},
		{"127.255.255.255", allow, false, "loopback"},
		{"0.0.0.0", allow, false, "0/8"},
		{"0.1.2.3", allow, false, "0/8"},
		{"169.254.169.254", allow, false, "link-local"},
		{"169.254.169.253", allow, false, "link-local"},
		{"169.254.0.1", allow, false, "link-local"},
		{"168.63.129.16", allow, false, "WireServer"},
		{"168.63.129.17", allow, true, "public"}, // only the one address is special
		{"224.0.0.1", allow, false, "multicast"},
		{"239.255.255.255", allow, false, "multicast"},
		{"240.0.0.1", allow, false, "reserved"},
		{"255.255.255.255", allow, false, "broadcast"},
		{"10.0.2.2", allow, false, "overlay subnet"},
		{"10.0.2.15", allow, false, "overlay subnet"},
		{"10.0.2.255", allow, false, "overlay subnet"},
		{"10.0.3.1", allow, true, "allow"}, // adjacent to the overlay subnet
		{"::ffff:127.0.0.1", allow, false, "loopback"},
		{"::ffff:169.254.169.254", nil, false, "link-local"},
		// Host interface addresses.
		{"192.0.2.77", nil, false, "host interface"},
		{"203.0.113.99", allow, false, "host interface"},
		{"::ffff:192.0.2.77", nil, false, "host interface"},
		{"192.0.2.78", nil, true, "public"},
		// Not IPv4.
		{"2001:db8::1", allow, false, "not IPv4"},
		{"::1", allow, false, "not IPv4"},
		{"::", nil, false, "not IPv4"},
		{"fe80::1", nil, false, "not IPv4"},
	}
	for _, c := range cases {
		got, why := egressVerdict(netip.MustParseAddr(c.dst), c.allow, host)
		if got != c.want || !strings.Contains(why, c.why) {
			t.Errorf("egressVerdict(%s, %v) = %v, %q; want %v containing %q", c.dst, c.allow, got, why, c.want, c.why)
		}
	}
	if got, why := egressVerdict(netip.Addr{}, nil, nil); got || why == "" {
		t.Errorf("invalid address: %v %q", got, why)
	}
}

func TestEgressConfigValidation(t *testing.T) {
	bad := []string{"127.0.0.0/8", "127.1.0.0/16", "169.254.0.0/16", "169.254.169.254/32", "168.63.129.16/32", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32", "10.0.2.0/24", "10.0.2.15/32", "0.0.0.0/8", "2001:db8::/32"}
	for _, s := range bad {
		if _, err := (&EgressConfig{Allow: []netip.Prefix{netip.MustParsePrefix(s)}}).validate(); err == nil {
			t.Errorf("allow %s was accepted", s)
		}
		if _, err := NewFabric(context.Background(), FabricConfig{Egress: &EgressConfig{Allow: []netip.Prefix{netip.MustParsePrefix(s)}}}); err == nil {
			t.Errorf("fabric accepted allow %s", s)
		}
	}
	for _, s := range []string{"10.0.0.0/8", "10.1.0.0/16", "0.0.0.0/0", "192.168.0.0/16", "8.8.8.0/24"} {
		if _, err := (&EgressConfig{Allow: []netip.Prefix{netip.MustParsePrefix(s)}}).validate(); err != nil {
			t.Errorf("allow %s rejected: %v", s, err)
		}
	}
	if _, err := (&EgressConfig{DNS: []netip.AddrPort{{}}}).validate(); err == nil {
		t.Error("invalid DNS upstream accepted")
	}
	c, err := (&EgressConfig{Allow: []netip.Prefix{netip.MustParsePrefix("10.1.2.3/16"), netip.MustParsePrefix("192.168.0.0/16")}}).validate()
	if err != nil || c.label() != "public+allow:10.1.0.0/16,192.168.0.0/16" {
		t.Errorf("label: %v %v", c, err)
	}
	if (&EgressConfig{}).label() != "public" {
		t.Error("default label")
	}
}

func TestEgressTCPRelay(t *testing.T) {
	echo := startEcho(t)
	x := newEgressFixture(t, FabricConfig{Provider: "ec2"}, map[string]string{pubTCP + ":7": echo}, nil)
	if got := x.p.att.Snapshot().Egress; got != "public" {
		t.Fatalf("egress label %q", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), liveness)
	defer cancel()
	conn, err := x.p.dialTCP(ctx, pubTCP+":7")
	if err != nil {
		t.Fatal(err)
	}
	// Source address as the guest sees it: the destination it dialed.
	if conn.RemoteAddr().String() != pubTCP+":7" {
		t.Fatalf("remote %s", conn.RemoteAddr())
	}
	_ = conn.SetDeadline(time.Now().Add(liveness))
	payload := bytes.Repeat([]byte("pouf"), 40000) // 160 kB: larger than the windows
	go func() { _, _ = conn.Write(payload); closeWrite(conn) }()
	got, err := io.ReadAll(conn)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("echo mismatch: %d bytes, %v", len(got), err)
	}
	conn.Close()
	recs := x.trace.waitRecords(t, 1)
	r := recs[0]
	if r.Proto != "tcp" || r.Dst != pubTCP+":7" || r.Verdict != "allowed" || r.Instance != "a" || r.BytesToHost != uint64(len(payload)) || r.BytesToGuest != uint64(len(payload)) {
		t.Fatalf("trace record: %+v", r)
	}
	if _, err := time.Parse(time.RFC3339Nano, r.Time); err != nil {
		t.Fatal(err)
	}
	s := x.p.att.Snapshot()
	if s.EgressTCPConnections != 1 || s.EgressBytesToHost != uint64(len(payload)) || s.EgressBytesToGuest != uint64(len(payload)) || s.EgressDenied != 0 {
		t.Fatalf("snapshot: %+v", s)
	}
	if d := x.dials(); len(d) != 1 || d[0] != "tcp "+pubTCP+":7" {
		t.Fatalf("dialed %v", d)
	}
	if bytes.Contains(x.trace.buf.Bytes(), []byte("pouf")) {
		t.Fatal("trace contains payload")
	}
}

func TestEgressTCPDeniedAndDialFailure(t *testing.T) {
	x := newEgressFixture(t, FabricConfig{Provider: "ec2"}, nil, nil)
	cases := []struct{ dst, reason string }{
		{"169.254.169.254:80", "link-local"}, // metadata is not enabled in this fabric
		{"10.1.2.3:80", "private range"},
		{"192.0.2.77:22", "host interface"},
	}
	for _, c := range cases {
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), liveness)
		conn, err := x.p.dialTCP(ctx, c.dst)
		cancel()
		if err == nil {
			conn.Close()
			t.Fatalf("%s: connected", c.dst)
		}
		if !strings.Contains(err.Error(), "refused") {
			t.Errorf("%s: %v, want a refusal (RST)", c.dst, err)
		}
		if time.Since(start) > 3*time.Second {
			t.Errorf("%s: refusal took %v", c.dst, time.Since(start))
		}
	}
	recs := x.trace.waitRecords(t, len(cases))
	// A guest may retransmit a SYN before the reset arrives, so a destination
	// can be traced more than once; each case must appear with its verdict.
	for _, c := range cases {
		found := false
		for _, r := range recs {
			if r.Dst == c.dst && r.Proto == "tcp" && r.Verdict == "denied" && strings.Contains(r.Reason, c.reason) {
				found = true
			}
		}
		if !found {
			t.Errorf("no denied record for %s (%s): %+v", c.dst, c.reason, recs)
		}
	}
	if denied := x.p.att.Snapshot().EgressDenied; denied < uint64(len(cases)) {
		t.Fatalf("egress_denied %d", denied)
	}
	if d := x.dials(); len(d) != 0 {
		t.Fatalf("denied flows dialed %v", d)
	}
	// An allowed destination whose host dial fails is refused too, and is an
	// error, not a denial.
	ctx, cancel := context.WithTimeout(context.Background(), liveness)
	defer cancel()
	if conn, err := x.p.dialTCP(ctx, "198.51.100.5:9"); err == nil {
		conn.Close()
		t.Fatal("dial to unmapped host succeeded")
	} else if !strings.Contains(err.Error(), "refused") {
		t.Fatalf("failed dial: %v", err)
	}
	var failure *flowTrace
	waitFor(t, "dial failure record", func() bool {
		for _, r := range x.trace.records(t) {
			if r.Verdict == "error" {
				r := r
				failure = &r
			}
		}
		return failure != nil
	})
	if !strings.HasPrefix(failure.Reason, "dial failed") || failure.Dst != "198.51.100.5:9" {
		t.Fatalf("dial failure record: %+v", failure)
	}
	s := x.p.att.Snapshot()
	if s.EgressTCPConnections != 0 {
		t.Fatalf("snapshot after dial failure: %+v", s)
	}
}

func TestEgressAllowCIDRRelaysPrivate(t *testing.T) {
	echo := startEcho(t)
	x := newEgressFixture(t, FabricConfig{}, map[string]string{"10.1.2.3:7": echo}, func(c *EgressConfig) {
		c.Allow = []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}
	})
	if got := x.p.att.Snapshot().Egress; got != "public+allow:10.1.0.0/16" {
		t.Fatalf("label %q", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), liveness)
	defer cancel()
	conn, err := x.p.dialTCP(ctx, "10.1.2.3:7")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("hi"))
	buf := make([]byte, 2)
	_ = conn.SetDeadline(time.Now().Add(liveness))
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "hi" {
		t.Fatalf("%q %v", buf, err)
	}
	if conn2, err := x.p.dialTCP(ctx, "10.2.2.3:7"); err == nil {
		conn2.Close()
		t.Fatal("private address outside the allow list connected")
	}
}

func TestEgressTCPRelayLimit(t *testing.T) {
	echo := startEcho(t)
	x := newEgressFixture(t, FabricConfig{}, map[string]string{pubTCP + ":7": echo}, func(c *EgressConfig) { c.maxTCP = 2 })
	ctx, cancel := context.WithTimeout(context.Background(), liveness)
	defer cancel()
	var conns []net.Conn
	for i := 0; i < 2; i++ {
		c, err := x.p.dialTCP(ctx, pubTCP+":7")
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	if c, err := x.p.dialTCP(ctx, pubTCP+":7"); err == nil {
		c.Close()
		t.Fatal("third connection exceeded the bound")
	}
	if got := x.p.att.Snapshot().EgressDenied; got < 1 { // SYN retransmits may add more
		t.Fatalf("egress_denied %d", got)
	}
	for _, c := range conns {
		c.Close()
	}
	// Slots are released when the relays end.
	waitFor(t, "relay slots", func() bool { return x.p.att.eg.activeTCP.Load() == 0 })
	c, err := x.p.dialTCP(ctx, pubTCP+":7")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

func TestEgressUDPRelayAndIdleExpiry(t *testing.T) {
	echo := startUDPEcho(t)
	x := newEgressFixture(t, FabricConfig{}, map[string]string{pubUDP + ":9000": echo}, func(c *EgressConfig) { c.udpIdle = 1500 * time.Millisecond })
	conn := x.p.dialUDP(t, 4000, pubUDP, 9000)
	_ = conn.SetDeadline(time.Now().Add(liveness))
	for _, msg := range []string{"one", "two"} {
		if _, err := conn.Write([]byte(msg)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 64)
		n, err := conn.Read(buf)
		if err != nil || string(buf[:n]) != msg {
			t.Fatalf("echo %q: %q %v", msg, buf[:n], err)
		}
	}
	s := x.p.att.Snapshot()
	if s.EgressUDPFlows != 1 || s.EgressBytesToHost != 6 || s.EgressBytesToGuest != 6 {
		t.Fatalf("snapshot: %+v", s)
	}
	// Idle: the flow ends, its slot frees, and exactly one record is traced.
	recs := x.trace.waitRecords(t, 1)
	waitFor(t, "idle expiry", func() bool { return x.p.att.eg.activeUDP.Load() == 0 })
	if r := recs[0]; r.Proto != "udp" || r.Dst != pubUDP+":9000" || r.Verdict != "allowed" || r.BytesToHost != 6 || r.BytesToGuest != 6 {
		t.Fatalf("record: %+v", r)
	}
	// A new datagram after expiry starts a second flow.
	if _, err := conn.Write([]byte("three")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	if n, err := conn.Read(buf); err != nil || string(buf[:n]) != "three" {
		t.Fatalf("after expiry: %q %v", buf[:n], err)
	}
	if got := x.p.att.Snapshot().EgressUDPFlows; got != 2 {
		t.Fatalf("flows %d", got)
	}
	if n := len(x.dials()); n != 2 {
		t.Fatalf("host sockets dialed: %d", n)
	}
}

func TestEgressUDPFlowCapAndDenied(t *testing.T) {
	echo := startUDPEcho(t)
	x := newEgressFixture(t, FabricConfig{}, map[string]string{pubUDP + ":9000": echo}, func(c *EgressConfig) { c.maxUDP = 2 })
	// roundTrip resends for up to wait: the first datagram may wait on ARP.
	roundTrip := func(sport uint16, wait time.Duration) bool {
		conn := x.p.dialUDP(t, sport, pubUDP, 9000)
		for until := time.Now().Add(wait); time.Now().Before(until); {
			if _, err := conn.Write([]byte("x")); err != nil {
				t.Fatal(err)
			}
			_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			if _, err := conn.Read(make([]byte, 8)); err == nil {
				return true
			}
		}
		return false
	}
	if !roundTrip(4001, liveness) || !roundTrip(4002, liveness) {
		t.Fatal("flows under the cap failed")
	}
	if roundTrip(4003, time.Second) {
		t.Fatal("flow over the cap was relayed")
	}
	s := x.p.att.Snapshot()
	if s.EgressUDPFlows != 2 || s.EgressDenied < 1 {
		t.Fatalf("snapshot: %+v", s)
	}
	recs := x.trace.records(t)
	if r := recs[len(recs)-1]; r.Verdict != "denied" || r.Reason != "flow limit" {
		t.Fatalf("cap record: %+v", r)
	}
	// A denied destination is dropped silently and never dialed.
	before := len(x.dials())
	conn := x.p.dialUDP(t, 4004, "169.254.169.254", 9)
	_, _ = conn.Write([]byte("x"))
	_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := conn.Read(make([]byte, 8)); err == nil {
		t.Fatal("reply from a denied destination")
	}
	if len(x.dials()) != before {
		t.Fatal("denied UDP flow dialed")
	}
	waitFor(t, "denial", func() bool {
		r := x.trace.records(t)
		return len(r) > 0 && strings.Contains(r[len(r)-1].Reason, "link-local")
	})
}

// fakeDNSUpstream serves UDP and TCP on one 127.0.0.1 port. udp and tcp
// produce the reply for a query; nil drops it.
type fakeDNSUpstream struct {
	addr       netip.AddrPort
	mu         sync.Mutex
	udpQueries [][]byte
	tcpQueries [][]byte
	wg         sync.WaitGroup
	udp        net.PacketConn
	tcp        net.Listener
	udpReply   func(query []byte) []byte
	tcpReply   func(query []byte) []byte
}

func startFakeDNS(t *testing.T, udpReply, tcpReply func([]byte) []byte) *fakeDNSUpstream {
	t.Helper()
	u := &fakeDNSUpstream{udpReply: udpReply, tcpReply: tcpReply}
	var err error
	u.tcp, err = net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u.udp, err = net.ListenPacket("udp4", u.tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	u.addr = netip.MustParseAddrPort(u.tcp.Addr().String())
	u.wg.Add(2)
	go func() {
		defer u.wg.Done()
		buf := make([]byte, 4096)
		for {
			n, peer, err := u.udp.ReadFrom(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			u.mu.Lock()
			u.udpQueries = append(u.udpQueries, q)
			u.mu.Unlock()
			if u.udpReply != nil {
				if r := u.udpReply(q); r != nil {
					_, _ = u.udp.WriteTo(r, peer)
				}
			}
		}
	}()
	go func() {
		defer u.wg.Done()
		for {
			c, err := u.tcp.Accept()
			if err != nil {
				return
			}
			var size [2]byte
			if _, err := io.ReadFull(c, size[:]); err == nil {
				q := make([]byte, binary.BigEndian.Uint16(size[:]))
				if _, err := io.ReadFull(c, q); err == nil {
					u.mu.Lock()
					u.tcpQueries = append(u.tcpQueries, q)
					u.mu.Unlock()
					if r := u.tcpReply(q); r != nil {
						_, _ = c.Write(binary.BigEndian.AppendUint16(nil, uint16(len(r))))
						_, _ = c.Write(r)
					}
				}
			}
			c.Close()
		}
	}()
	t.Cleanup(func() { _ = u.udp.Close(); _ = u.tcp.Close(); u.wg.Wait() })
	return u
}

func (u *fakeDNSUpstream) counts() (int, int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.udpQueries), len(u.tcpQueries)
}

// answerA builds a reply to query with one A record; the TC bit is optional.
func answerA(t *testing.T, query []byte, ip [4]byte, truncated bool) []byte {
	t.Helper()
	var q dnsmessage.Message
	if err := q.Unpack(query); err != nil {
		t.Fatal(err)
	}
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: q.Header.ID, Response: true, RecursionDesired: true, RecursionAvailable: true, Truncated: truncated},
		Questions: q.Questions,
	}
	if !truncated {
		m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 300}, Body: &dnsmessage.AResource{A: ip}}}
	}
	out, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// guestDNS sends raw query bytes to the gateway over UDP or TCP and returns
// the reply bytes.
func guestDNS(t *testing.T, p *testPort, query []byte, viaTCP bool) []byte {
	t.Helper()
	if viaTCP {
		ctx, cancel := context.WithTimeout(context.Background(), liveness)
		defer cancel()
		c, err := p.dialTCP(ctx, GatewayIP+":53")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(liveness))
		if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(query))), query...)); err != nil {
			t.Fatal(err)
		}
		var size [2]byte
		if _, err := io.ReadFull(c, size[:]); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(c, reply); err != nil {
			t.Fatal(err)
		}
		return reply
	}
	conn, err := gonet.DialUDP(p.stack, nil, &tcpip.FullAddress{NIC: 1, Addr: address(GatewayIP), Port: 53}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(liveness))
	if _, err := conn.Write(query); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

func rcodeOf(t *testing.T, reply []byte) dnsmessage.RCode {
	t.Helper()
	var m dnsmessage.Message
	if err := m.Unpack(reply); err != nil {
		t.Fatal(err)
	}
	return m.Header.RCode
}

func TestDNSForwardUnchangedAndFixtures(t *testing.T) {
	up := startFakeDNS(t, func(q []byte) []byte { return answerA(t, q, [4]byte{93, 184, 216, 34}, false) }, nil)
	x := newEgressFixture(t, FabricConfig{Provider: "ec2", Metadata: true}, nil, func(c *EgressConfig) { c.DNS = []netip.AddrPort{up.addr} })
	query := dnsQuery(t, "example.test.")
	want := answerA(t, query, [4]byte{93, 184, 216, 34}, false)
	if got := guestDNS(t, x.p, query, false); !bytes.Equal(got, want) {
		t.Fatalf("forwarded reply changed:\n got %x\nwant %x", got, want)
	}
	if u, tc := up.counts(); u != 1 || tc != 0 {
		t.Fatalf("upstream saw %d UDP, %d TCP", u, tc)
	}
	up.mu.Lock()
	if !bytes.Equal(up.udpQueries[0], query) {
		t.Errorf("query bytes changed")
	}
	up.mu.Unlock()
	if got := x.p.att.Snapshot().DNSForwarded; got != 1 {
		t.Fatalf("dns_forwarded %d", got)
	}
	// A guest query over TCP is forwarded over TCP.
	up.tcpReply = func(q []byte) []byte { return answerA(t, q, [4]byte{93, 184, 216, 35}, false) }
	if got := guestDNS(t, x.p, query, true); !bytes.Equal(got, answerA(t, query, [4]byte{93, 184, 216, 35}, false)) {
		t.Fatalf("TCP reply %x", got)
	}
	if got := x.p.att.Snapshot().DNSForwarded; got != 2 {
		t.Fatalf("dns_forwarded %d", got)
	}
	// Fixtures keep their exact answers and are never forwarded.
	if ip, rc := x.p.dns("gateway.pouf.internal."); rc != dnsmessage.RCodeSuccess || ip.String() != GatewayIP {
		t.Fatalf("gateway fixture: %v %v", ip, rc)
	}
	if ip, _ := x.p.dns("guest.pouf.internal."); ip.String() != x.p.att.IP() {
		t.Fatalf("guest fixture: %v", ip)
	}
	if ip, _ := x.p.dns("metadata.pouf.internal."); ip.String() != MetadataIP {
		t.Fatalf("metadata fixture: %v", ip)
	}
	if _, rc := x.p.dns("nothere.pouf.internal."); rc != dnsmessage.RCodeNameError {
		t.Fatalf("absent local name: %v", rc)
	}
	if u, tc := up.counts(); u != 1 || tc != 1 {
		t.Fatalf("fixtures reached the upstream: %d %d", u, tc)
	}
	if got := x.p.att.Snapshot().DNSForwarded; got != 2 {
		t.Fatalf("dns_forwarded after fixtures %d", got)
	}
}

func TestDNSForwardTruncatedFallsBackToTCP(t *testing.T) {
	var up *fakeDNSUpstream
	up = startFakeDNS(t,
		func(q []byte) []byte { return answerA(t, q, [4]byte{}, true) },
		func(q []byte) []byte { return answerA(t, q, [4]byte{198, 51, 100, 7}, false) })
	x := newEgressFixture(t, FabricConfig{}, nil, func(c *EgressConfig) { c.DNS = []netip.AddrPort{up.addr} })
	query := dnsQuery(t, "big.test.")
	if got := guestDNS(t, x.p, query, false); !bytes.Equal(got, answerA(t, query, [4]byte{198, 51, 100, 7}, false)) {
		t.Fatalf("reply %x", got)
	}
	if u, tc := up.counts(); u != 1 || tc != 1 {
		t.Fatalf("upstream saw %d UDP, %d TCP", u, tc)
	}
}

func TestDNSForwardFailoverServfailAndDisabled(t *testing.T) {
	good := startFakeDNS(t, func(q []byte) []byte { return answerA(t, q, [4]byte{192, 0, 2, 1}, false) }, nil)
	silent := startFakeDNS(t, func([]byte) []byte { return nil }, func([]byte) []byte { return nil })
	dead := startFakeDNS(t, nil, nil)
	deadAddr := dead.addr
	_ = dead.udp.Close()
	_ = dead.tcp.Close()

	// The first upstream is dead and the second silent: the third answers.
	x := newEgressFixture(t, FabricConfig{}, nil, func(c *EgressConfig) {
		c.DNS = []netip.AddrPort{deadAddr, silent.addr, good.addr}
		c.dnsTimeout = time.Second
	})
	query := dnsQuery(t, "failover.test.")
	if got := guestDNS(t, x.p, query, false); !bytes.Equal(got, answerA(t, query, [4]byte{192, 0, 2, 1}, false)) {
		t.Fatalf("failover reply %x", got)
	}

	// All upstreams failing gives SERVFAIL.
	y := newEgressFixture(t, FabricConfig{}, nil, func(c *EgressConfig) {
		c.DNS = []netip.AddrPort{deadAddr}
		c.dnsTimeout = time.Second
	})
	if rc := rcodeOf(t, guestDNS(t, y.p, query, false)); rc != dnsmessage.RCodeServerFailure {
		t.Fatalf("rcode %v", rc)
	}
	if got := y.p.att.Snapshot().DNSForwarded; got != 0 {
		t.Fatalf("dns_forwarded %d after failure", got)
	}

	// No upstreams (empty resolv.conf): the old REFUSED behavior.
	z := newEgressFixture(t, FabricConfig{}, nil, nil)
	if rc := rcodeOf(t, guestDNS(t, z.p, query, false)); rc != dnsmessage.RCodeRefused {
		t.Fatalf("no upstream: rcode %v", rc)
	}
	if rc := rcodeOf(t, guestDNS(t, z.p, query, true)); rc != dnsmessage.RCodeRefused {
		t.Fatalf("no upstream over TCP: rcode %v", rc)
	}

	// Egress off: REFUSED, and the upstream is not consulted.
	f := newTestFabric(t, FabricConfig{})
	w := attachTestPort(t, f, AttachConfig{Name: "w"}, true)
	if rc := rcodeOf(t, guestDNS(t, w, query, false)); rc != dnsmessage.RCodeRefused {
		t.Fatalf("egress off: rcode %v", rc)
	}
}

func TestDNSForwardParsesResolvConf(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resolv.conf")
	text := "# comment\nsearch example.test\nnameserver 192.0.2.53\nnameserver 2001:db8::53\nnameserver bogus\noptions edns0\nnameserver 192.0.2.54\nnameserver 192.0.2.55\n"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	got := resolvConfNameservers(path)
	want := []string{"192.0.2.53:53", "[2001:db8::53]:53", "192.0.2.54:53"}
	if len(got) != len(want) {
		t.Fatalf("nameservers %v", got)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("nameserver %d: %v, want %s", i, got[i], want[i])
		}
	}
	if resolvConfNameservers(filepath.Join(t.TempDir(), "missing")) != nil {
		t.Error("missing file gave nameservers")
	}
}

func TestEgressDisabledDropsOffSubnet(t *testing.T) {
	f := newTestFabric(t, FabricConfig{})
	a := attachTestPort(t, f, AttachConfig{Name: "a"}, true)
	if s := a.att.Snapshot(); s.Egress != "denied" || s.EgressDenied != 0 {
		t.Fatalf("snapshot %+v", s)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	if c, err := a.dialTCP(ctx, pubTCP+":7"); err == nil {
		c.Close()
		t.Fatal("connected without egress")
	}
	// A raw frame barrier: the reader judged the SYNs before it.
	gw := gatewayMACAddr
	if err := a.send(udpFrame(a.mac(), gw, a.att.IP(), "8.8.8.8", 1000, 53, []byte("x"))); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "unroutable count", func() bool { return a.att.Snapshot().UnroutableFramesDropped >= 2 })
	s := a.att.Snapshot()
	if s.Egress != "denied" || s.EgressTCPConnections+s.EgressUDPFlows+s.EgressDenied+s.EgressBytesToHost+s.DNSForwarded != 0 {
		t.Fatalf("egress evidence without egress: %+v", s)
	}
	if f.egress != nil || f.EgressTraceDropped() != 0 {
		t.Fatal("egress state exists")
	}
}

func TestEgressRoutingRules(t *testing.T) {
	x := newEgressFixture(t, FabricConfig{}, nil, nil)
	raw := attachTestPort(t, x.f, AttachConfig{Name: "raw"}, false)
	other, _ := net.ParseMAC("52:54:00:aa:bb:cc")
	// Wrong destination MAC, in-subnet unleased, multicast and ICMP never reach
	// the services stack: all are unroutable and none is a denial.
	icmp := ethernet2(gatewayMACAddr, raw.mac(), 0x0800, func() []byte {
		fr := udpFrame(raw.mac(), gatewayMACAddr, raw.att.IP(), "8.8.8.8", 1, 2, []byte("12345678"))[14:]
		fr[9] = 1
		return fr
	}())
	frames := [][]byte{
		udpFrame(raw.mac(), other, raw.att.IP(), "8.8.8.8", 1000, 53, []byte("x")),
		udpFrame(raw.mac(), gatewayMACAddr, raw.att.IP(), "10.0.2.200", 1000, 53, []byte("x")),
		udpFrame(raw.mac(), gatewayMACAddr, raw.att.IP(), "239.1.1.1", 1000, 53, []byte("x")),
		icmp,
	}
	for _, fr := range frames {
		if err := raw.send(fr); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, "unroutable", func() bool { return raw.att.Snapshot().UnroutableFramesDropped >= uint64(len(frames)) })
	if s := raw.att.Snapshot(); s.EgressDenied != 0 || s.UnroutableFramesDropped != uint64(len(frames)) {
		t.Fatalf("snapshot %+v", s)
	}
	if len(x.dials()) != 0 {
		t.Fatal("dialed")
	}
	// A guest stack cannot ping a public or unleased address: the promiscuous
	// services stack must not answer for it.
	if pingWithin(x.p.stack, "8.8.8.8", 600*time.Millisecond) || pingWithin(x.p.stack, "10.0.2.200", 600*time.Millisecond) {
		t.Fatal("the services stack answered an echo for a foreign address")
	}
	if !pingWithin(x.p.stack, GatewayIP, liveness) {
		t.Fatal("the gateway no longer answers echo")
	}
}

// pingWithin sends ICMP echo requests from a guest stack and reports whether a
// reply arrived in time.
func pingWithin(s *stack.Stack, dst string, d time.Duration) bool {
	var q waiter.Queue
	ep, tcpErr := s.NewEndpoint(icmp.ProtocolNumber4, ipv4.ProtocolNumber, &q)
	if tcpErr != nil {
		return false
	}
	conn := gonet.NewUDPConn(&q, ep)
	defer conn.Close()
	if ep.Connect(tcpip.FullAddress{NIC: 1, Addr: address(dst)}) != nil {
		return false
	}
	packet := make([]byte, header.ICMPv4MinimumSize+4)
	h := header.ICMPv4(packet)
	h.SetType(header.ICMPv4Echo)
	until := time.Now().Add(d)
	buf := make([]byte, 256)
	for time.Now().Before(until) {
		if _, err := conn.Write(packet); err != nil {
			return false
		}
		_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if n, err := conn.Read(buf); err == nil && header.ICMPv4(buf[:n]).Type() == header.ICMPv4EchoReply {
			return true
		}
	}
	return false
}

func TestEgressServicesKeepPriority(t *testing.T) {
	up := startFakeDNS(t, func(q []byte) []byte { return answerA(t, q, [4]byte{192, 0, 2, 9}, false) }, nil)
	f := newTestFabric(t, FabricConfig{Provider: "ec2", Metadata: true, Egress: &EgressConfig{
		DNS: []netip.AddrPort{up.addr}, hostAddrs: func() ([]netip.Addr, error) { return nil, nil },
		dialer: func(context.Context, string, string) (net.Conn, error) {
			t.Error("service traffic was relayed")
			return nil, io.EOF
		},
	}})
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "meta-a") })
	p := attachTestPort(t, f, AttachConfig{Name: "a", Metadata: h, SSH: true}, true)
	if code, body, err := p.get("http://" + MetadataIP + "/x"); err != nil || code != 200 || body != "meta-a" {
		t.Fatalf("metadata: %d %q %v", code, body, err)
	}
	if ip, _ := p.dns("gateway.pouf.internal."); ip.String() != GatewayIP {
		t.Fatalf("DNS fixture: %v", ip)
	}
	ln, err := gonet.ListenTCP(p.stack, tcpip.FullAddress{NIC: 1, Port: 22}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, "SSH-ok")
			_ = c.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), liveness)
	defer cancel()
	if err := p.att.WaitGuest(ctx); err != nil {
		t.Fatal(err)
	}
	c, err := p.att.DialGuestSSH(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(c)
	c.Close()
	if string(got) != "SSH-ok" {
		t.Fatalf("ssh banner %q", got)
	}
	if rc := rcodeOf(t, guestDNS(t, p, dnsQuery(t, "ext.test."), false)); rc != dnsmessage.RCodeSuccess {
		t.Fatalf("forwarded rcode %v", rc)
	}
	// A service address without a listener is refused, never relayed.
	if c, err := p.dialTCP(ctx, MetadataIP+":81"); err == nil {
		c.Close()
		t.Fatal("unbound metadata port connected")
	}
	if s := p.att.Snapshot(); s.EgressTCPConnections != 0 || s.EgressDenied < 1 || s.MetadataRequests != 1 {
		t.Fatalf("snapshot %+v", s)
	}
}

func TestEgressCloseJoinsRelays(t *testing.T) {
	echo := startEcho(t)
	uecho := startUDPEcho(t)
	time.Sleep(50 * time.Millisecond) // let earlier tests' goroutines settle
	before := runtime.NumGoroutine()
	t.Run("relays", func(t *testing.T) {
		f, err := NewFabric(context.Background(), FabricConfig{Egress: &EgressConfig{
			hostAddrs: func() ([]netip.Addr, error) { return nil, nil },
			dialer: func(ctx context.Context, network, address string) (net.Conn, error) {
				real := echo
				if network == "udp" {
					real = uecho
				}
				var d net.Dialer
				return d.DialContext(ctx, network, real)
			},
		}})
		if err != nil {
			t.Fatal(err)
		}
		p := attachTestPort(t, f, AttachConfig{Name: "a"}, true)
		ctx, cancel := context.WithTimeout(context.Background(), liveness)
		defer cancel()
		for i := 0; i < 4; i++ {
			c, err := p.dialTCP(ctx, pubTCP+":7")
			if err != nil {
				t.Fatal(err)
			}
			_, _ = c.Write([]byte("mid-splice"))
		}
		u := p.dialUDP(t, 5000, pubUDP, 9)
		_, _ = u.Write([]byte("x"))
		_ = u.SetReadDeadline(time.Now().Add(liveness))
		if _, err := u.Read(make([]byte, 8)); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "relays", func() bool { return p.att.eg.activeTCP.Load() == 4 && p.att.eg.activeUDP.Load() == 1 })
		done := make(chan struct{})
		go func() { f.Close(); close(done) }()
		select {
		case <-done:
		case <-time.After(liveness):
			buf := make([]byte, 1<<20)
			t.Fatalf("Close did not join the relays:\n%s", buf[:runtime.Stack(buf, true)])
		}
		if p.att.eg.activeTCP.Load() != 0 || p.att.eg.activeUDP.Load() != 0 {
			t.Fatalf("relay slots leaked: %d %d", p.att.eg.activeTCP.Load(), p.att.eg.activeUDP.Load())
		}
		// Relays refuse to start once the fabric is closed.
		if f.egress.spawn(func() {}) {
			t.Fatal("spawn after Close")
		}
	})
	// The subtest's cleanups tore down the synthetic guest; nothing may remain.
	waitFor(t, "goroutines to drain", func() bool { return runtime.NumGoroutine() <= before })
}

func TestEgressTraceCapAndSerialization(t *testing.T) {
	var buf lockedBuffer
	tw := &traceWriter{w: &buf, limit: 200}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); tw.write(flowTrace{Proto: "tcp", Dst: "1.2.3.4:5", Verdict: "allowed"}) }()
	}
	wg.Wait()
	recs := buf.records(t) // every line parses: writes were not interleaved
	if int64(buf.buf.Len()) > 200 || len(recs) == 0 || len(recs) == 20 {
		t.Fatalf("trace kept %d records in %d bytes", len(recs), buf.buf.Len())
	}
	if tw.droppedCount() != uint64(20-len(recs)) {
		t.Fatalf("dropped %d, kept %d", tw.droppedCount(), len(recs))
	}
}

func TestEgressLegacyNetwork(t *testing.T) {
	echo := startEcho(t)
	trace := &lockedBuffer{}
	n, err := New(context.Background(), Config{Egress: &EgressConfig{
		Trace:     trace,
		hostAddrs: func() ([]netip.Addr, error) { return nil, nil },
		dialer: func(ctx context.Context, network, address string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, echo)
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	guest := testGuest(t, n)
	ctx, cancel := context.WithTimeout(context.Background(), liveness)
	defer cancel()
	c, err := gonet.DialContextTCP(ctx, guest, tcpip.FullAddress{NIC: 1, Addr: address(pubTCP), Port: 7}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("legacy"))
	buf := make([]byte, 6)
	_ = c.SetDeadline(time.Now().Add(liveness))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "legacy" {
		t.Fatalf("%q %v", buf, err)
	}
	c.Close()
	if s := n.Snapshot(); s.Egress != "public" || s.EgressTCPConnections != 1 || s.Mode != "isolated" {
		t.Fatalf("snapshot %+v", s)
	}
	if pingWithin(guest, "8.8.8.8", 600*time.Millisecond) || pingWithin(guest, "10.0.2.99", 600*time.Millisecond) {
		t.Fatal("the services stack answered an echo for a foreign address")
	}
	// Denied destinations are refused here as well.
	if c, err := gonet.DialContextTCP(ctx, guest, tcpip.FullAddress{NIC: 1, Addr: address("10.9.9.9"), Port: 7}, ipv4.ProtocolNumber); err == nil {
		c.Close()
		t.Fatal("private address connected")
	}
	if n.Snapshot().EgressDenied < 1 {
		t.Fatalf("snapshot %+v", n.Snapshot())
	}
	// Legacy network without Egress keeps the old label and no evidence.
	m, err := New(context.Background(), Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if s := m.Snapshot(); s.Egress != "denied" || m.fabric.egress != nil {
		t.Fatalf("snapshot %+v", s)
	}
	if _, err := New(context.Background(), Config{Egress: &EgressConfig{Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}}); err == nil {
		t.Fatal("legacy New accepted a never-allow CIDR")
	}
}

// The services stack's own broadcast DHCP replies loop back into the
// promiscuous egress stack. They are not guest flows and must not be relayed,
// counted as denials or traced. A guest run showed four such false denials to
// 255.255.255.255:68 before this was fixed.
func TestEgressIgnoresServicesBroadcasts(t *testing.T) {
	trace := &lockedBuffer{}
	n, err := New(context.Background(), Config{Egress: &EgressConfig{
		Trace:     trace,
		hostAddrs: func() ([]netip.Addr, error) { return nil, nil },
		dialer: func(context.Context, string, string) (net.Conn, error) {
			t.Error("relay dialed for a non-guest flow")
			return nil, errors.New("unexpected dial")
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	guest := testGuest(t, n)
	conn, err := listenUDP(guest, "", 68, true)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(liveness))
	mac, _ := net.ParseMAC(GuestMAC)
	discover, _ := dhcpv4.NewDiscovery(mac)
	offer := exchangeDHCP(t, conn, discover)
	request, _ := dhcpv4.NewRequestFromOffer(offer)
	if ack := exchangeDHCP(t, conn, request); ack.MessageType() != dhcpv4.MessageTypeAck {
		t.Fatalf("ack: %s", ack.Summary())
	}
	// A guest datagram to the limited broadcast is not a flow either.
	if _, err := conn.WriteTo([]byte("x"), &net.UDPAddr{IP: net.IPv4bcast, Port: 9}); err != nil {
		t.Fatal(err)
	}
	// Barrier: a denied unicast flow is traced after anything sent earlier.
	if _, err := conn.WriteTo([]byte("y"), &net.UDPAddr{IP: net.ParseIP("10.9.9.9"), Port: 9}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(liveness)
	for n.Snapshot().EgressDenied == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if s := n.Snapshot(); s.EgressDenied != 1 || s.EgressUDPFlows != 0 {
		t.Fatalf("broadcasts were treated as flows: %+v", s)
	}
	if recs := trace.records(t); len(recs) != 1 || recs[0].Dst != "10.9.9.9:9" || recs[0].Verdict != "denied" {
		t.Fatalf("trace: %+v", recs)
	}
}
