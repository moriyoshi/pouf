// SPDX-License-Identifier: MIT OR Apache-2.0

package network

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
)

// LeaseReservation reserves a lease for the attachment named Name before it
// attaches. A zero IP takes the next free address at reservation time.
type LeaseReservation struct {
	Name string
	IP   netip.Addr
}

var (
	legacySubnet  = netip.MustParsePrefix(Subnet)
	legacyGateway = netip.MustParseAddr(GatewayIP)
	// The default subnet leases 10.0.2.15 through 10.0.2.78, one address per
	// slot of the legacy MAC formula 52:54:00:12:34:(0x56+i).
	legacyFirstLease = netip.MustParseAddr(GuestIP)
	legacyLastLease  = netip.AddrFrom4([4]byte{10, 0, 2, 15 + MaxAttachments - 1})
)

// Subnet prefix lengths a custom overlay subnet may have. /16 to /28 is the
// EC2 subnet range, and lies inside the ranges GCE and Azure accept.
const (
	MinSubnetBits = 16
	MaxSubnetBits = 28
)

// subnetConflicts are ranges a custom subnet must not overlap: they hold the
// service addresses or are never unicast host addresses.
var subnetConflicts = []struct {
	prefix netip.Prefix
	reason string
}{
	{mustPrefix("0.0.0.0/8"), "this-network 0/8"},
	{mustPrefix("127.0.0.0/8"), "loopback"},
	{mustPrefix("169.254.0.0/16"), "link-local (metadata and EC2 DNS)"},
	{mustPrefix("168.63.129.16/32"), "Azure WireServer"},
	{mustPrefix("224.0.0.0/4"), "multicast"},
	{mustPrefix("240.0.0.0/4"), "reserved 240/4 or broadcast"},
}

// addressing is a fabric's subnet, gateway and lease rules; see "Addressing"
// in docs/networking/overlay-design.md.
//
//   - The zero subnet keeps the legacy addressing exactly: 10.0.2.0/24,
//     gateway 10.0.2.2, leases 10.0.2.15 to 10.0.2.78 with MAC
//     52:54:00:12:34:(0x56+i).
//   - A custom subnet's gateway is its first host address, as on EC2, GCE and
//     Azure. Its network address, broadcast address and the provider's
//     documented reserved addresses are never leased. Lease MACs are
//     02:00 followed by the four address bytes.
type addressing struct {
	subnet   netip.Prefix
	gateway  netip.Addr
	custom   bool
	provider string
	max      int // leases over the fabric's lifetime
}

// newAddressing validates a subnet for provider ("ec2", "gce", "azure" or "").
func newAddressing(subnet netip.Prefix, provider string) (addressing, error) {
	if subnet == (netip.Prefix{}) {
		return addressing{subnet: legacySubnet, gateway: legacyGateway, provider: provider, max: MaxAttachments}, nil
	}
	if !subnet.IsValid() || !subnet.Addr().Is4() {
		return addressing{}, fmt.Errorf("overlay subnet %v must be an IPv4 CIDR", subnet)
	}
	if subnet.Bits() < MinSubnetBits || subnet.Bits() > MaxSubnetBits {
		return addressing{}, fmt.Errorf("overlay subnet %s must have a prefix length between /%d and /%d", subnet, MinSubnetBits, MaxSubnetBits)
	}
	if subnet != subnet.Masked() {
		return addressing{}, fmt.Errorf("overlay subnet %s has host bits set; the network is %s", subnet, subnet.Masked())
	}
	for _, c := range subnetConflicts {
		if c.prefix.Overlaps(subnet) {
			return addressing{}, fmt.Errorf("overlay subnet %s overlaps %s (%s)", subnet, c.prefix, c.reason)
		}
	}
	a := addressing{subnet: subnet, gateway: subnet.Addr().Next(), custom: true, provider: provider}
	usable := 1<<(32-subnet.Bits()) - len(a.reservedOffsets())
	a.max = min(MaxAttachments, usable)
	return a, nil
}

// reservedOffsets lists the addresses of a custom subnet that are never
// leased, as offsets from the network address; negative offsets count back
// from the broadcast address (-1).
//
//   - ec2: the first four and the last (network, VPC router, DNS, future use,
//     broadcast), per the Amazon VPC User Guide, "Subnet sizing for IPv4".
//   - azure: the first four and the last (network, default gateway, two for
//     Azure DNS, broadcast), per the Azure Virtual Network FAQ.
//   - gce: network, default gateway, second-to-last and broadcast, per the
//     Google Cloud VPC "Subnets" page, "Unusable addresses in IPv4 subnet
//     ranges".
//   - no provider: network, gateway and broadcast.
func (a addressing) reservedOffsets() []int {
	switch a.provider {
	case "ec2", "azure":
		return []int{0, 1, 2, 3, -1}
	case "gce":
		return []int{0, 1, -2, -1}
	}
	return []int{0, 1, -1}
}

func (a addressing) broadcast() netip.Addr {
	v := addrUint(a.subnet.Addr()) | (uint32(1)<<(32-a.subnet.Bits()) - 1)
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// reserved reports whether ip is a reserved address of the subnet: never
// leased although it lies inside it.
func (a addressing) reserved(ip netip.Addr) bool {
	if !a.custom {
		return ip == a.subnet.Addr() || ip == a.gateway || ip == a.broadcast()
	}
	base, last := addrUint(a.subnet.Addr()), addrUint(a.broadcast())
	v := addrUint(ip)
	for _, off := range a.reservedOffsets() {
		if off >= 0 && v == base+uint32(off) || off < 0 && v == last+1-uint32(-off) {
			return true
		}
	}
	return false
}

// leasable reports whether ip may be leased.
func (a addressing) leasable(ip netip.Addr) bool {
	if !ip.Is4() || !a.subnet.Contains(ip) {
		return false
	}
	if !a.custom {
		return ip.Compare(legacyFirstLease) >= 0 && ip.Compare(legacyLastLease) <= 0
	}
	return !a.reserved(ip)
}

// first is where the search for a free lease starts.
func (a addressing) first() netip.Addr {
	if !a.custom {
		return legacyFirstLease
	}
	return a.subnet.Addr()
}

// mac is the lease MAC of ip. The legacy subnet keeps 52:54:00:12:34:(0x56+i)
// for 10.0.2.(15+i). A custom subnet uses the locally administered unicast
// 02:00:a:b:c:d, which is stable per address and never equals the gateway MAC
// or the Azure proxy MAC.
func (a addressing) mac(ip netip.Addr) net.HardwareAddr {
	b := ip.As4()
	if !a.custom {
		return net.HardwareAddr{0x52, 0x54, 0x00, 0x12, 0x34, byte(0x56 + int(b[3]) - 15)}
	}
	return net.HardwareAddr{0x02, 0x00, b[0], b[1], b[2], b[3]}
}

// checkLease explains why ip cannot be reserved explicitly, or returns nil.
func (a addressing) checkLease(ip netip.Addr) error {
	switch {
	case !ip.IsValid() || !ip.Is4():
		return fmt.Errorf("lease address %v must be IPv4", ip)
	case !a.subnet.Contains(ip):
		return fmt.Errorf("lease address %s is outside the overlay subnet %s", ip, a.subnet)
	case ip == a.gateway:
		return fmt.Errorf("lease address %s is the overlay gateway", ip)
	case !a.custom && !a.leasable(ip):
		return fmt.Errorf("lease address %s is outside %s-%s, the leases of the default subnet", ip, legacyFirstLease, legacyLastLease)
	case a.reserved(ip):
		return fmt.Errorf("lease address %s is reserved in %s (network, gateway, broadcast or provider-reserved)", ip, a.subnet)
	}
	return nil
}

// replyRoutable reports whether a reply to a guest-supplied source address can
// be routed: the private stack routes only unicast hosts of the subnet. The
// gateway's own address is excluded as a spoofed source.
func (a addressing) replyRoutable(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip.To4())
	if !ok || !a.subnet.Contains(addr) {
		return false
	}
	return addr != a.subnet.Addr() && addr != a.broadcast() && addr != a.gateway
}

func addrUint(ip netip.Addr) uint32 {
	b := ip.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

var errLeasesExhausted = errors.New("no free lease")

// nextFree returns the first leasable address not in claimed. The caller
// guarantees fewer than a.max claims, so the search ends within the subnet.
func (a addressing) nextFree(claimed map[netip.Addr]bool) (netip.Addr, error) {
	for ip := a.first(); a.subnet.Contains(ip); ip = ip.Next() {
		if a.leasable(ip) && !claimed[ip] {
			return ip, nil
		}
		if !a.custom && ip.Compare(legacyLastLease) >= 0 {
			break
		}
	}
	return netip.Addr{}, errLeasesExhausted
}
