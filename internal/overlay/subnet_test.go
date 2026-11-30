// SPDX-License-Identifier: MIT OR Apache-2.0

package overlay

import (
	"bytes"
	"context"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/insomniacslk/dhcp/dhcpv4"

	"pouf/internal/qemu"
)

// A daemon with a custom subnet leases from it, reports it in its status and
// hands each run the subnet and gateway its provider metadata needs.
func TestDaemonCustomSubnet(t *testing.T) {
	base := filepath.Join(t.TempDir(), "n")
	s, err := NewServer(context.Background(), Config{Name: "lab", Provider: "ec2", Base: base, Subnet: netip.MustParsePrefix("172.31.16.0/20")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	a := attacher(t, s)
	ia := join(t, a, "a", "ec2", qemu.NetworkHandlers{Metadata: text("meta a")})
	if ia.lease.IP() != "172.31.16.4" || ia.lease.MAC() != "02:00:ac:1f:10:04" || ia.lease.Subnet() != "172.31.16.0/20" || ia.lease.Gateway() != "172.31.16.1" {
		t.Fatalf("lease %s %s %s %s", ia.lease.IP(), ia.lease.MAC(), ia.lease.Subnet(), ia.lease.Gateway())
	}
	offer := ia.guest.dhcp(ia.net.MAC())
	if offer.YourIPAddr.String() != "172.31.16.4" || !bytes.Equal(offer.Options.Get(dhcpv4.OptionRouter), []byte{172, 31, 16, 1}) || !bytes.Equal(offer.Options.Get(dhcpv4.OptionSubnetMask), []byte{255, 255, 240, 0}) {
		t.Fatalf("offer %s", offer.Summary())
	}
	st, err := Ping(context.Background(), s.SocketPath())
	if err != nil {
		t.Fatal(err)
	}
	if st.Fabric.Subnet != "172.31.16.0/20" || st.Fabric.Gateway != "172.31.16.1" || st.Fabric.LeasePrefix != 20 {
		t.Fatalf("status fabric %+v", st.Fabric)
	}
	if snap := s.Snapshot(); snap.Subnet != "172.31.16.0/20" {
		t.Fatalf("server snapshot %+v", snap)
	}
	if _, err := NewServer(context.Background(), Config{Name: "bad", Provider: "ec2", Base: base, Subnet: netip.MustParsePrefix("169.254.0.0/16")}); err == nil {
		t.Fatal("a link-local subnet was accepted")
	}
}
