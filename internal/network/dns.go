// SPDX-License-Identifier: MIT OR Apache-2.0

package network

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

// DNS answers only local fixture records. It never calls the host resolver.
func dnsReply(query []byte, metadata bool, provider string) []byte {
	return dnsReplyFor(query, metadata, provider, net.ParseIP(GuestIP), nil)
}

// dnsReplyFor answers one query. requester is the asking attachment's address,
// which guest.pouf.internal and pouf.local resolve to; lookup resolves
// <label>.pouf.internal for attachment names and may be nil.
func dnsReplyFor(query []byte, metadata bool, provider string, requester net.IP, lookup func(label string) net.IP) []byte {
	return dnsReplyIn(query, metadata, provider, net.ParseIP(GatewayIP), requester, lookup)
}

// dnsReplyIn is dnsReplyFor on a subnet whose gateway (gateway.pouf.internal)
// is gateway.
func dnsReplyIn(query []byte, metadata bool, provider string, gateway, requester net.IP, lookup func(label string) net.IP) []byte {
	var request dnsmessage.Message
	if err := request.Unpack(query); err != nil || request.Header.Response {
		return nil
	}
	response := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: request.Header.ID, Response: true, Authoritative: true, RecursionDesired: request.Header.RecursionDesired},
		Questions: request.Questions,
	}
	switch {
	case request.Header.OpCode != 0:
		response.Header.RCode = dnsmessage.RCodeNotImplemented
	case len(request.Questions) != 1:
		response.Header.RCode = dnsmessage.RCodeFormatError
	default:
		q := request.Questions[0]
		var ip net.IP
		switch strings.ToLower(q.Name.String()) {
		case "gateway.pouf.internal.":
			ip = gateway
		case "guest.pouf.internal.", "pouf.local.":
			ip = requester
		case "metadata.google.internal.", "metadata.":
			if metadata && provider == "gce" {
				ip = net.ParseIP(MetadataIP)
			}
		case "metadata.pouf.internal.":
			if metadata {
				ip = net.ParseIP(MetadataIP)
			}
		default:
			if label, ok := strings.CutSuffix(strings.ToLower(q.Name.String()), ".pouf.internal."); ok && lookup != nil && label != "" && !strings.Contains(label, ".") {
				ip = lookup(label)
			}
		}
		if q.Class != dnsmessage.ClassINET {
			response.Header.Authoritative = false
			response.Header.RCode = dnsmessage.RCodeRefused
		} else if ip == nil {
			name := strings.ToLower(q.Name.String())
			if strings.HasSuffix(name, ".pouf.internal.") || (metadata && provider == "gce" && strings.HasSuffix(name, ".google.internal.")) {
				// An absent local name is negative, not a server failure: this
				// lets resolvers continue through the DHCP search list.
				response.Header.RCode = dnsmessage.RCodeNameError
			} else {
				response.Header.Authoritative = false
				response.Header.RCode = dnsmessage.RCodeRefused
			}
		} else if q.Type == dnsmessage.TypeA || q.Type == dnsmessage.TypeALL {
			var address [4]byte
			copy(address[:], ip.To4())
			response.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: address},
			}}
		}
	}
	data, err := response.Pack()
	if err != nil {
		return nil
	}
	return data
}

func (f *Fabric) serveDNSUDP(conn *gonet.UDPConn) {
	buf := make([]byte, 4096)
	for {
		size, peer, err := conn.ReadFrom(buf)
		if err != nil {
			if f.ctx.Err() == nil {
				f.fail(err)
			}
			return
		}
		udpPeer, ok := peer.(*net.UDPAddr)
		if !ok {
			continue
		}
		// Queries are attributed to the attachment owning the source address;
		// port security guarantees it on overlay ports.
		att := f.attachmentByIP(udpPeer.IP)
		if att == nil {
			continue
		}
		att.queries.Add(1)
		answer := dnsReplyIn(buf[:size], f.cfg.Metadata, f.cfg.Provider, f.gatewayIP, att.ip, f.lookupName)
		if answer == nil {
			continue
		}
		// The guest chooses the source address. A reply that the private
		// network cannot route is a guest packet to drop, not a host failure.
		if !f.guestReplyRoutable(udpPeer.IP) {
			att.unroutable.Add(1)
			continue
		}
		if f.egress.wantsForward(answer) {
			f.egress.forwardUDP(att, conn, peer, append([]byte(nil), buf[:size]...))
			continue
		}
		if _, err := conn.WriteTo(answer, peer); err != nil && f.ctx.Err() == nil {
			f.fail(err)
		}
	}
}

func (f *Fabric) serveDNSTCP(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			if f.ctx.Err() == nil {
				f.fail(err)
			}
			return
		}
		if !f.conns.track(conn) {
			continue
		}
		f.goRun(func() { defer f.conns.untrack(conn); f.dnsTCPConn(conn) })
	}
}

func (f *Fabric) dnsTCPConn(conn net.Conn) {
	att := f.attachmentByAddr(conn.RemoteAddr().String())
	if att == nil {
		return
	}
	for {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return
		}
		length := binary.BigEndian.Uint16(size[:])
		if length == 0 || length > 4096 {
			return
		}
		query := make([]byte, int(length))
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		att.queries.Add(1)
		answer := dnsReplyIn(query, f.cfg.Metadata, f.cfg.Provider, f.gatewayIP, att.ip, f.lookupName)
		if answer == nil {
			return
		}
		if f.egress.wantsForward(answer) {
			if answer = f.egress.resolve(att, query, true); answer == nil {
				return
			}
		}
		binary.BigEndian.PutUint16(size[:], uint16(len(answer)))
		if err := writeAll(conn, size[:]); err != nil {
			return
		}
		if err := writeAll(conn, answer); err != nil {
			return
		}
	}
}
