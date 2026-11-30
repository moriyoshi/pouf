// SPDX-License-Identifier: MIT OR Apache-2.0

package network

import (
	"bytes"
	"net"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
)

func (f *Fabric) serveDHCP() {
	buf := make([]byte, 4096)
	for {
		size, peer, err := f.dhcp.ReadFrom(buf)
		if err != nil {
			if f.ctx.Err() == nil {
				f.fail(err)
			}
			return
		}
		client, ok := peer.(*net.UDPAddr)
		if !ok || client.Port != 68 {
			continue
		}
		request, err := dhcpv4.FromBytes(buf[:size])
		if err != nil {
			continue
		}
		// The lease is the fixed address of the attachment owning the client
		// MAC; any other MAC gets no reply.
		att := f.attachmentByMAC(request.ClientHWAddr)
		if att == nil {
			continue
		}
		reply := dhcpReplyVia(request, att.mac, att.ip, f.cfg.LeasePrefix, f.gatewayIP, f.cfg.Metadata, f.cfg.Provider, f.cfg.MTU, f.dns)
		if reply == nil {
			continue
		}
		// Unicast only to the fixed lease. Any other guest-supplied ciaddr may
		// be unroutable on the private network, so the reply is broadcast.
		target := &net.UDPAddr{IP: net.IPv4bcast, Port: 68}
		if request.ClientIPAddr.Equal(att.ip) && reply.MessageType() != dhcpv4.MessageTypeNak {
			target.IP = request.ClientIPAddr
		} else if !request.ClientIPAddr.IsUnspecified() && reply.MessageType() != dhcpv4.MessageTypeNak {
			att.unroutable.Add(1)
		}
		if _, err := f.dhcp.WriteTo(reply.ToBytes(), target); err != nil {
			if f.ctx.Err() == nil {
				f.fail(err)
			}
			continue
		}
		switch reply.MessageType() {
		case dhcpv4.MessageTypeOffer:
			att.offers.Add(1)
		case dhcpv4.MessageTypeAck:
			att.acks.Add(1)
		}
	}
}

// One fixed lease per private network keeps the VM, metadata, and SSH target
// consistent. Relays, other NICs, and requests for another server are ignored.
func dhcpReply(request *dhcpv4.DHCPv4, metadata bool) *dhcpv4.DHCPv4 {
	return dhcpReplyProfile(request, metadata, "")
}
func dhcpReplyProfile(request *dhcpv4.DHCPv4, metadata bool, provider string) *dhcpv4.DHCPv4 {
	return dhcpReplyProfileMTU(request, metadata, provider, MTU)
}
func dhcpReplyProfileMTU(request *dhcpv4.DHCPv4, metadata bool, provider string, mtu uint16) *dhcpv4.DHCPv4 {
	dns := GatewayIP
	if metadata && provider == "gce" {
		dns = MetadataIP
	}
	return dhcpReplyProfileMTUWithDNS(request, metadata, provider, mtu, dns)
}

func dhcpReplyProfileMTUWithDNS(request *dhcpv4.DHCPv4, metadata bool, provider string, mtu uint16, dns string) *dhcpv4.DHCPv4 {
	mac, _ := net.ParseMAC(GuestMAC)
	return dhcpReplyFor(request, mac, net.ParseIP(GuestIP), 24, metadata, provider, mtu, dns)
}

// dhcpReplyFor answers a request from the client with the given MAC on the
// default subnet, whose gateway is GatewayIP; see dhcpReplyVia.
func dhcpReplyFor(request *dhcpv4.DHCPv4, mac net.HardwareAddr, leaseIP net.IP, prefix int, metadata bool, provider string, mtu uint16, dns string) *dhcpv4.DHCPv4 {
	return dhcpReplyVia(request, mac, leaseIP, prefix, net.ParseIP(GatewayIP), metadata, provider, mtu, dns)
}

// dhcpReplyVia answers a request from the client with the given MAC, leasing
// it the fixed address leaseIP with a subnet mask of prefix bits (the subnet's
// prefix length, or 32). gateway is the router, the DHCP server identifier
// and the next hop of every option 121 route.
func dhcpReplyVia(request *dhcpv4.DHCPv4, mac net.HardwareAddr, leaseIP net.IP, prefix int, gateway net.IP, metadata bool, provider string, mtu uint16, dns string) *dhcpv4.DHCPv4 {
	gateway = gateway.To4()
	if request.OpCode != dhcpv4.OpcodeBootRequest || !bytes.Equal(request.ClientHWAddr, mac) || !request.GatewayIPAddr.IsUnspecified() {
		return nil
	}
	if server := request.ServerIdentifier(); server != nil && !server.Equal(gateway) {
		return nil
	}
	reply, err := dhcpv4.NewReplyFromRequest(request)
	if err != nil {
		return nil
	}
	reply.ServerIPAddr = gateway
	reply.UpdateOption(dhcpv4.OptServerIdentifier(gateway))
	switch request.MessageType() {
	case dhcpv4.MessageTypeDiscover:
		reply.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeOffer))
	case dhcpv4.MessageTypeRequest:
		reply.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeAck))
		wanted := request.RequestedIPAddress()
		if wanted == nil && !request.ClientIPAddr.IsUnspecified() {
			wanted = request.ClientIPAddr
		}
		if wanted != nil && !wanted.Equal(leaseIP) {
			reply.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeNak))
			return reply
		}
	case dhcpv4.MessageTypeInform:
		reply.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeAck))
	default:
		return nil
	}
	if request.MessageType() != dhcpv4.MessageTypeInform {
		reply.YourIPAddr = leaseIP
		reply.UpdateOption(dhcpv4.OptIPAddressLeaseTime(time.Hour))
	}
	reply.UpdateOption(dhcpv4.OptSubnetMask(net.CIDRMask(prefix, 32)))
	reply.UpdateOption(dhcpv4.OptRouter(gateway))
	if metadata && provider == "gce" {
		// RFC 3397 search domains: preserve local fixtures and make the
		// conventional short name "metadata" resolve as on Compute Engine.
		reply.UpdateOption(dhcpv4.OptGeneric(dhcpv4.GenericOptionCode(119), []byte{
			6, 'g', 'o', 'o', 'g', 'l', 'e', 8, 'i', 'n', 't', 'e', 'r', 'n', 'a', 'l', 0,
			4, 'p', 'o', 'u', 'f', 8, 'i', 'n', 't', 'e', 'r', 'n', 'a', 'l', 0,
		}))
	}
	reply.UpdateOption(dhcpv4.OptDNS(net.ParseIP(dns)))
	reply.UpdateOption(dhcpv4.OptDomainName("pouf.internal"))
	reply.UpdateOption(dhcpv4.Option{Code: dhcpv4.OptionInterfaceMTU, Value: dhcpv4.Uint16(mtu)})
	// RFC 3442 clients ignore the router option when classless routes exist,
	// so include the default route alongside the metadata host route.
	var routes []*dhcpv4.Route
	if prefix == 32 {
		// A /32 lease, as on Compute Engine, leaves the gateway off-link. An
		// RFC 3442 route with router 0.0.0.0 makes it on-link; it comes first
		// so clients that install routes in order can reach the gateway
		// before adding the default route through it.
		routes = append(routes, &dhcpv4.Route{Dest: &net.IPNet{IP: gateway, Mask: net.CIDRMask(32, 32)}, Router: net.IPv4zero})
	}
	routes = append(routes, &dhcpv4.Route{Dest: &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}, Router: gateway})
	if metadata {
		routes = append(routes, &dhcpv4.Route{Dest: &net.IPNet{IP: net.ParseIP(MetadataIP), Mask: net.CIDRMask(32, 32)}, Router: gateway})
	}
	if provider == "ec2" {
		routes = append(routes, &dhcpv4.Route{Dest: &net.IPNet{IP: net.ParseIP(EC2DNSIP), Mask: net.CIDRMask(32, 32)}, Router: gateway})
	}
	if provider == "azure" {
		routes = append(routes, &dhcpv4.Route{Dest: &net.IPNet{IP: net.ParseIP(WireServerIP), Mask: net.CIDRMask(32, 32)}, Router: gateway})
		reply.UpdateOption(dhcpv4.OptGeneric(dhcpv4.GenericOptionCode(245), net.ParseIP(WireServerIP).To4()))
	}
	reply.UpdateOption(dhcpv4.OptClasslessStaticRoute(routes...))
	return reply
}
