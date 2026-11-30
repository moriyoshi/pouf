// SPDX-License-Identifier: MIT OR Apache-2.0

package e2e

import (
	"strings"
	"testing"
)

// Overlay vms reserve their leases in definition order, so the leases do not
// depend on the order in which the vms start and attach.
func TestOverlayLeasesFollowDefinitionOrder(t *testing.T) {
	f := newFakeRunner(t)
	f.attach = true
	err, out, _ := runSource(t, `
ov = overlay("lab", "ec2")
a = vm("a", "g", args = `+vmList+`, overlay = ov)
b = vm("b", "g", args = `+vmList+`, overlay = ov)
assert_eq(ov.subnet, "10.0.2.0/24")
assert_eq(ov.gateway, "10.0.2.2")
start(b)
start(a)
assert_eq(a.ip, "10.0.2.15")
assert_eq(b.ip, "10.0.2.16")
stop(a, b)
`, f.options)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestOverlaySubnetAndFixedIP(t *testing.T) {
	f := newFakeRunner(t)
	f.attach = true
	err, out, _ := runSource(t, `
vpc = overlay("vpc", "ec2", subnet = "172.31.16.0/20")
assert_eq(vpc.subnet, "172.31.16.0/20")
assert_eq(vpc.gateway, "172.31.16.1")
a = vm("a", "g", args = `+vmList+`, overlay = vpc, ip = "172.31.16.10")
b = vm("b", "g", args = `+vmList+`, overlay = vpc)
start(b, a)
assert_eq(a.ip, "172.31.16.10")
assert_eq(b.ip, "172.31.16.4")
snap = vpc.snapshot()
assert_eq(snap["subnet"], "172.31.16.0/20")
assert_eq(snap["gateway"], "172.31.16.1")
assert_eq(snap["lease_prefix"], 20)
leases = {att["name"]: (att["guest_ip"], att["guest_mac"]) for att in snap["attachments"]}
assert_eq(leases["a"], ("172.31.16.10", "02:00:ac:1f:10:0a"))
assert_eq(leases["b"], ("172.31.16.4", "02:00:ac:1f:10:04"))
stop(a, b)
`, f.options)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestOverlaySubnetAndIPErrors(t *testing.T) {
	f := newFakeRunner(t)
	def := `vpc = overlay("vpc", "ec2", subnet = "172.31.16.0/20")
`
	for name, tc := range map[string]struct{ src, want string }{
		"bad subnet":         {`overlay("x", "ec2", subnet = "nope")`, "must be an IPv4 CIDR"},
		"link-local subnet":  {`overlay("x", "ec2", subnet = "169.254.0.0/16")`, "overlaps"},
		"wide subnet":        {`overlay("x", "ec2", subnet = "10.0.0.0/8")`, "prefix length"},
		"ip without overlay": {`vm("a", "g", args = ` + vmList + `, ip = "10.0.2.20")`, "ip requires an overlay"},
		"bad ip":             {def + `vm("a", "g", args = ` + vmList + `, overlay = vpc, ip = "x")`, "must be an IPv4 address"},
		"outside subnet":     {def + `vm("a", "g", args = ` + vmList + `, overlay = vpc, ip = "10.0.2.20")`, "outside the overlay subnet"},
		"reserved ip":        {def + `vm("a", "g", args = ` + vmList + `, overlay = vpc, ip = "172.31.16.2")`, "reserved"},
		"gateway ip":         {def + `vm("a", "g", args = ` + vmList + `, overlay = vpc, ip = "172.31.16.1")`, "gateway"},
		"duplicate ip": {def + `vm("a", "g", args = ` + vmList + `, overlay = vpc, ip = "172.31.16.9")
vm("b", "g", args = ` + vmList + `, overlay = vpc, ip = "172.31.16.9")`, "already reserved or leased"},
		"default subnet range": {`ov = overlay("lab", "ec2")
vm("a", "g", args = ` + vmList + `, overlay = ov, ip = "10.0.2.100")`, "leases of the default subnet"},
	} {
		t.Run(name, func(t *testing.T) {
			err, _, _ := runSource(t, tc.src, f.options)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want %q", err, tc.want)
			}
		})
	}
}
