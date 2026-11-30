// SPDX-License-Identifier: MIT OR Apache-2.0

package gce

import "testing"

func TestCustomSubnetNetworkMetadata(t *testing.T) {
	s, err := New(Config{PrivateIP: "172.31.16.10", MAC: "02:00:ac:1f:10:0a", SubnetCIDR: "172.31.16.0/20", Gateway: "172.31.16.1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for path, want := range map[string]string{
		"instance/network-interfaces/0/ip":         "172.31.16.10",
		"instance/network-interfaces/0/mac":        "02:00:ac:1f:10:0a",
		"instance/network-interfaces/0/gateway":    "172.31.16.1",
		"instance/network-interfaces/0/subnetmask": "255.255.240.0",
	} {
		if res := request(s, "GET", "/computeMetadata/v1/"+path, nil); res.Code != 200 || res.Body.String() != want {
			t.Errorf("%s: %d %q, want %q", path, res.Code, res.Body, want)
		}
	}
	for _, c := range []Config{{SubnetCIDR: "172.31.16.5/20"}, {SubnetCIDR: "x"}, {Gateway: "2001:db8::1"}, {Gateway: "x"}} {
		if s, err := New(c, nil); err == nil {
			s.Close()
			t.Errorf("accepted %+v", c)
		}
	}
}
