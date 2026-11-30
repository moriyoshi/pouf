// SPDX-License-Identifier: MIT OR Apache-2.0

package verify

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type testKVPStatus uint32

func (s testKVPStatus) Error() string     { return "guest KVP status" }
func (s testKVPStatus) KVPStatus() uint32 { return uint32(s) }

func TestVerifyAzureKVPGet(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		missing     error
		want        string
	}{
		{"valid", "value", testKVPStatus(0x80070103), ""},
		{"empty value", "", testKVPStatus(0x80070103), "value differs"},
		{"missing succeeds", "value", nil, "success for a missing key"},
		{"transport error", "value", errors.New("transport"), "unexpected error"},
		{"wrong status", "value", testKVPStatus(0x80004005), "unexpected error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			get := func(_ context.Context, pool uint8, key string) (string, error) {
				if pool != 0 {
					t.Fatalf("pool %d", pool)
				}
				if key == "key" {
					return tc.value, nil
				}
				if key != "key.missing" {
					t.Fatalf("unexpected key %q", key)
				}
				return "", tc.missing
			}
			err := verifyAzureKVPGet(context.Background(), get, "key", "value")
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}
