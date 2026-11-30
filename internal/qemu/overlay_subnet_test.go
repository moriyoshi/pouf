// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"context"
	"io"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"

	"pouf/internal/network"
	"pouf/internal/provider/azure"
	"pouf/internal/provider/ec2"
	"pouf/internal/provider/gce"
)

// Leases from a custom-subnet fabric follow its reservations, whatever order
// the runs reserve in, and carry the subnet and gateway.
func TestFabricAttacherCustomSubnetLeases(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f, err := network.NewFabric(ctx, network.FabricConfig{Name: "vpc", Provider: "ec2", Metadata: true,
		Subnet:       netip.MustParsePrefix("172.31.16.0/20"),
		Reservations: []network.LeaseReservation{{Name: "a", IP: netip.MustParseAddr("172.31.16.10")}, {Name: "b"}}})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	dir := t.TempDir()
	reserve := func(name string) NetworkLease {
		l, err := FabricAttacher(f).Reserve(ctx, NetworkReservation{Overlay: "vpc", InstanceName: name, Provider: "ec2", SocketPath: filepath.Join(dir, name+".sock")})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(l.Release)
		return l
	}
	b, a := reserve("b"), reserve("a")
	for _, tc := range []struct {
		l       NetworkLease
		ip, mac string
	}{{a, "172.31.16.10", "02:00:ac:1f:10:0a"}, {b, "172.31.16.4", "02:00:ac:1f:10:04"}} {
		if tc.l.IP() != tc.ip || tc.l.MAC() != tc.mac || tc.l.Subnet() != "172.31.16.0/20" || tc.l.Gateway() != "172.31.16.1" {
			t.Errorf("lease %s %s %s %s, want %s %s", tc.l.IP(), tc.l.MAC(), tc.l.Subnet(), tc.l.Gateway(), tc.ip, tc.mac)
		}
	}
	legacy, err := network.NewFabric(ctx, network.FabricConfig{Name: "lab", Provider: "ec2", Metadata: true})
	if err != nil {
		t.Fatal(err)
	}
	defer legacy.Close()
	l, err := FabricAttacher(legacy).Reserve(ctx, NetworkReservation{Overlay: "lab", InstanceName: "a", Provider: "ec2", SocketPath: filepath.Join(dir, "l.sock")})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Release()
	if l.Subnet() != network.Subnet || l.Gateway() != network.GatewayIP {
		t.Fatalf("default lease subnet %s gateway %s", l.Subnet(), l.Gateway())
	}
}

// setMetadataNetwork reports the lease's network facts to every provider and
// adds the EC2 VPC CIDR only for a custom subnet.
func TestSetMetadataNetwork(t *testing.T) {
	var e ec2.Config
	var g gce.Config
	var a azure.Config
	setMetadataNetwork("172.31.16.10", "02:00:ac:1f:10:0a", "172.31.16.0/20", "172.31.16.1", &e, &g, &a)
	if e.PrivateIP != "172.31.16.10" || e.MAC != "02:00:ac:1f:10:0a" || e.SubnetCIDR != "172.31.16.0/20" || e.VPCCIDR != "172.31.16.0/20" {
		t.Errorf("ec2 %+v", e)
	}
	if g.PrivateIP != "172.31.16.10" || g.MAC != "02:00:ac:1f:10:0a" || g.SubnetCIDR != "172.31.16.0/20" || g.Gateway != "172.31.16.1" {
		t.Errorf("gce %+v", g)
	}
	if a.PrivateIP != "172.31.16.10" || a.MAC != "02:00:ac:1f:10:0a" || a.SubnetCIDR != "172.31.16.0/20" {
		t.Errorf("azure %+v", a)
	}
	svc, err := ec2.New(e, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	svc.ServeHTTP(rec, httptest.NewRequest("GET", "/latest/meta-data/network/interfaces/macs/02:00:ac:1f:10:0a/subnet-ipv4-cidr-block", nil))
	if body, _ := io.ReadAll(rec.Body); rec.Code != 200 || string(body) != "172.31.16.0/20" {
		t.Errorf("IMDS subnet: %d %q", rec.Code, body)
	}

	var le ec2.Config
	var lg gce.Config
	var la azure.Config
	setMetadataNetwork(network.GuestIP, network.GuestMAC, network.Subnet, network.GatewayIP, &le, &lg, &la)
	if le.VPCCIDR != "" || le.SubnetCIDR != network.Subnet || lg.Gateway != network.GatewayIP || la.SubnetCIDR != network.Subnet {
		t.Errorf("default addressing: ec2 %+v gce %+v azure %+v", le, lg, la)
	}
	// A custom 10.0.2.0/24 has gateway .1, so it is not the default addressing.
	var ce ec2.Config
	setMetadataNetwork("10.0.2.4", "02:00:0a:00:02:04", "10.0.2.0/24", "10.0.2.1", &ce, &gce.Config{}, &azure.Config{})
	if ce.VPCCIDR != "10.0.2.0/24" {
		t.Errorf("custom 10.0.2.0/24 VPC CIDR %q", ce.VPCCIDR)
	}
}
