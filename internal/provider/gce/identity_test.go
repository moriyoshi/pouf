// SPDX-License-Identifier: MIT OR Apache-2.0

package gce

import (
	"strings"
	"testing"
)

func TestIdentitySignalsStableAndDistinct(t *testing.T) {
	first, err := NewIdentity("1234567890123456789")
	if err != nil {
		t.Fatal(err)
	}
	again, _ := NewIdentity(first.InstanceID)
	other, _ := NewIdentity("1234567890123456788")
	if *first != *again || first.UUID == other.UUID || first.Provider != "gce" ||
		first.Product != "Google Compute Engine" || first.Manufacturer != "Google" ||
		!strings.HasPrefix(first.Serial, "GoogleCloud-") || first.UUID[14] != '4' {
		t.Fatalf("bad identity: %+v", first)
	}
	if args := strings.Join(first.Args(), " "); !strings.Contains(args, "product=Google Compute Engine") || !strings.Contains(args, "serial="+first.Serial) || !strings.Contains(args, ",version=1.0,") {
		t.Fatal(args)
	}
	for _, id := range []string{"", "0", "01", "+1", "-1", "1,product=other", "18446744073709551616"} {
		if _, err := NewIdentity(id); err == nil {
			t.Errorf("accepted %q", id)
		}
	}
}
