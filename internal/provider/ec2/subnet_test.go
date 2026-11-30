// SPDX-License-Identifier: MIT OR Apache-2.0

package ec2

import (
	"strings"
	"testing"
)

func TestCustomSubnetNetworkMetadata(t *testing.T) {
	s, err := New(Config{PrivateIP: "172.31.16.10", MAC: "02:00:ac:1f:10:0a", SubnetCIDR: "172.31.16.0/20", VPCCIDR: "172.31.16.0/20"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	nic := "/latest/meta-data/network/interfaces/macs/02:00:ac:1f:10:0a/"
	for path, want := range map[string]string{
		"/latest/meta-data/local-ipv4":               "172.31.16.10",
		"/latest/meta-data/mac":                      "02:00:ac:1f:10:0a",
		nic + "local-ipv4s":                          "172.31.16.10",
		nic + "subnet-ipv4-cidr-block":               "172.31.16.0/20",
		nic + "vpc-ipv4-cidr-block":                  "172.31.16.0/20",
		nic + "vpc-ipv4-cidr-blocks":                 "172.31.16.0/20",
		"/latest/meta-data/network/interfaces/macs/": "02:00:ac:1f:10:0a/",
	} {
		if res := request(s, "GET", path, ""); res.Code != 200 || res.Body.String() != want {
			t.Errorf("%s: %d %q, want %q", path, res.Code, res.Body, want)
		}
	}
	listing := request(s, "GET", nic, "").Body.String()
	for _, key := range []string{"subnet-ipv4-cidr-block", "vpc-ipv4-cidr-block", "vpc-ipv4-cidr-blocks"} {
		if !strings.Contains("\n"+listing+"\n", "\n"+key+"\n") {
			t.Errorf("NIC listing lacks %s: %q", key, listing)
		}
	}
	// Without a VPC CIDR the VPC keys stay absent.
	plain, err := New(Config{SubnetCIDR: "172.31.16.0/20"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res := request(plain, "GET", "/latest/meta-data/network/interfaces/macs/52:54:00:12:34:56/vpc-ipv4-cidr-block", ""); res.Code != 404 {
		t.Errorf("vpc-ipv4-cidr-block without VPCCIDR: %d %q", res.Code, res.Body)
	}
	for _, c := range []Config{{SubnetCIDR: "172.31.16.5/20"}, {SubnetCIDR: "2001:db8::/64"}, {VPCCIDR: "nope"}} {
		if _, err := New(c, nil); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
}
