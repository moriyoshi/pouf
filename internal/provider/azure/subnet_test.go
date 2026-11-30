// SPDX-License-Identifier: MIT OR Apache-2.0

package azure

import (
	"encoding/json"
	"testing"
)

func TestCustomSubnetNetworkMetadata(t *testing.T) {
	s, err := New(Config{VMID: testID, PrivateIP: "172.31.16.10", MAC: "02:00:ac:1f:10:0a", SubnetCIDR: "172.31.16.0/20"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	res := request(s, "GET", "/metadata/instance/network?api-version=2021-02-01", "", map[string]string{"Metadata": "true"})
	if res.Code != 200 {
		t.Fatalf("status %d: %s", res.Code, res.Body)
	}
	var doc struct {
		Interface []struct {
			MacAddress string `json:"macAddress"`
			IPv4       struct {
				IPAddress []struct {
					PrivateIPAddress string `json:"privateIpAddress"`
				} `json:"ipAddress"`
				Subnet []struct {
					Address string `json:"address"`
					Prefix  string `json:"prefix"`
				} `json:"subnet"`
			} `json:"ipv4"`
		} `json:"interface"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	nic := doc.Interface[0]
	if nic.MacAddress != "0200AC1F100A" || nic.IPv4.IPAddress[0].PrivateIPAddress != "172.31.16.10" || nic.IPv4.Subnet[0].Address != "172.31.16.0" || nic.IPv4.Subnet[0].Prefix != "20" {
		t.Fatalf("network document %+v", doc)
	}
	for _, cidr := range []string{"172.31.16.5/20", "x", "2001:db8::/64"} {
		if _, err := New(Config{VMID: testID, SubnetCIDR: cidr}, nil, nil); err == nil {
			t.Errorf("accepted subnet %q", cidr)
		}
	}
}
