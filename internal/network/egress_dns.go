// SPDX-License-Identifier: MIT OR Apache-2.0

package network

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

// resolvConfNameservers parses the nameserver lines of a resolv.conf file.
func resolvConfNameservers(path string) []netip.AddrPort {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()
	var out []netip.AddrPort
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		if addr, err := netip.ParseAddr(fields[1]); err == nil {
			out = append(out, netip.AddrPortFrom(addr, 53))
			if len(out) == egressMaxDNSUpstrm {
				break
			}
		}
	}
	return out
}

// wantsForward reports whether a local DNS answer is the REFUSED for a name
// outside the fixtures and an upstream exists to forward it to.
func (e *egressState) wantsForward(answer []byte) bool {
	return e != nil && len(e.dns) > 0 && len(answer) >= 4 && answer[3]&0x0f == byte(dnsmessage.RCodeRefused)
}

// resolve forwards the query bytes to the first working upstream and returns
// its reply unchanged, or SERVFAIL if all fail. viaTCP is set when the guest
// asked over TCP.
func (e *egressState) resolve(att *Attachment, query []byte, viaTCP bool) []byte {
	for _, upstream := range e.dns {
		if reply := e.exchange(att.ctx, upstream, query, viaTCP); reply != nil {
			att.eg.dnsForwarded.Add(1)
			return reply
		}
	}
	return servfail(query)
}

func (e *egressState) exchange(ctx context.Context, upstream netip.AddrPort, query []byte, viaTCP bool) []byte {
	if !viaTCP {
		reply := e.exchangeUDP(ctx, upstream, query)
		if reply == nil || len(reply) < 4 || reply[2]&0x02 == 0 {
			return reply
		}
		// Truncated: retry over TCP, keeping the truncated reply if that fails.
		if full := e.exchangeTCP(ctx, upstream, query); full != nil {
			return full
		}
		return reply
	}
	return e.exchangeTCP(ctx, upstream, query)
}

func validReply(query, reply []byte) bool {
	return len(reply) >= 12 && len(query) >= 2 && reply[0] == query[0] && reply[1] == query[1] && reply[2]&0x80 != 0
}

func (e *egressState) exchangeUDP(ctx context.Context, upstream netip.AddrPort, query []byte) []byte {
	ctx, cancel := context.WithTimeout(ctx, e.cfg.dnsTimeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", upstream.String())
	if err != nil {
		return nil
	}
	if !e.f.conns.track(conn) {
		return nil
	}
	defer e.f.conns.untrack(conn)
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(query); err != nil {
		return nil
	}
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil
		}
		if validReply(query, buf[:n]) {
			return append([]byte(nil), buf[:n]...)
		}
	}
}

func (e *egressState) exchangeTCP(ctx context.Context, upstream netip.AddrPort, query []byte) []byte {
	ctx, cancel := context.WithTimeout(ctx, e.cfg.dnsTimeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", upstream.String())
	if err != nil {
		return nil
	}
	if !e.f.conns.track(conn) {
		return nil
	}
	defer e.f.conns.untrack(conn)
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	framed := binary.BigEndian.AppendUint16(nil, uint16(len(query)))
	if err := writeAll(conn, append(framed, query...)); err != nil {
		return nil
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil
	}
	reply := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(conn, reply); err != nil || !validReply(query, reply) {
		return nil
	}
	return reply
}

func servfail(query []byte) []byte {
	var request dnsmessage.Message
	if err := request.Unpack(query); err != nil {
		return nil
	}
	response := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: request.Header.ID, Response: true, RecursionDesired: request.Header.RecursionDesired, RCode: dnsmessage.RCodeServerFailure},
		Questions: request.Questions,
	}
	data, err := response.Pack()
	if err != nil {
		return nil
	}
	return data
}

// forwardUDP resolves a guest's UDP query in the background so the single DNS
// reader keeps serving fixtures. Excess concurrent forwards are dropped.
func (e *egressState) forwardUDP(att *Attachment, conn *gonet.UDPConn, peer net.Addr, query []byte) {
	select {
	case e.dnsSlots <- struct{}{}:
	default:
		return
	}
	if !e.spawn(func() {
		defer func() { <-e.dnsSlots }()
		if reply := e.resolve(att, query, false); reply != nil {
			_, _ = conn.WriteTo(reply, peer)
		}
	}) {
		<-e.dnsSlots
	}
}
