// SPDX-License-Identifier: MIT OR Apache-2.0

package ec2

import (
	"strings"
	"testing"
)

func TestIdentityStableAndDistinct(t *testing.T) {
	first, err := NewIdentity("i-0123456789abcdef0")
	if err != nil {
		t.Fatal(err)
	}
	again, _ := NewIdentity("i-0123456789abcdef0")
	other, _ := NewIdentity("i-0123456789abcdef1")
	if *first != *again || first.UUID == other.UUID {
		t.Fatal("identity stability/uniqueness failed")
	}
	if !strings.HasPrefix(first.UUID, "ec2") || first.UUID[14] != '4' || first.Manufacturer != "Amazon EC2" {
		t.Fatalf("invalid identity: %+v", first)
	}
	args := strings.Join(first.Args(), " ")
	if !strings.Contains(args, "serial="+first.UUID+",uuid="+first.UUID) || !strings.Contains(args, ",version=1.0,") {
		t.Fatal("metadata/SMBIOS identity mismatch")
	}
	for _, id := range []string{"i-bad,manufacturer=other", "i-network-test", "", "i-ABCDEF12"} {
		if _, err := NewIdentity(id); err == nil {
			t.Errorf("accepted invalid/injectable identity %q", id)
		}
	}
}

func TestMultiplePublicKeysPreservedAndDeduplicated(t *testing.T) {
	s, err := New(Config{PublicKey: "ssh-ed25519 USER", PublicKeys: []string{"ssh-ed25519 MANAGED", "ssh-ed25519 USER"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"/latest/meta-data/public-keys":               "0=pouf\n1=pouf-1",
		"/latest/meta-data/public-keys/0/openssh-key": "ssh-ed25519 USER",
		"/latest/meta-data/public-keys/1/openssh-key": "ssh-ed25519 MANAGED",
	} {
		response := request(s, "GET", path, "")
		if response.Code != 200 || response.Body.String() != want {
			t.Fatalf("%s: %d %q", path, response.Code, response.Body.String())
		}
	}
}
