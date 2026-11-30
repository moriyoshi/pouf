// SPDX-License-Identifier: MIT OR Apache-2.0

package ec2

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"
)

func goldenDigest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// goldenGet answers one GET with the given headers and returns the status and
// the SHA-256 of the body.
func goldenGet(t *testing.T, h http.Handler, path string, headers map[string]string) string {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, path, nil)
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("%s: status %d: %s", path, w.Code, w.Body)
	}
	return goldenDigest(w.Body.Bytes())
}

// The default network metadata is pinned to the bytes it had before custom
// overlay subnets existed: no VPC keys, and the 10.0.2.0/24 subnet.
func TestLegacyNetworkMetadataUnchanged(t *testing.T) {
	s, err := New(Config{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"/latest/meta-data/":           "db5e9ede1d792c243ce00a42fa04f1cda5af191b86de4c50526170174b07f18f",
		"/latest/meta-data/mac":        "6aa1a7a23e5008c9994241cd99b58f6a02657994c3cba5d3333a9f34619e2d63",
		"/latest/meta-data/local-ipv4": "4b7280351cfd0832818b9d509294cecf67f6c5bf57388bdd000f57fc33316388",
		"/latest/meta-data/network/interfaces/macs/52:54:00:12:34:56/":                       "8d6ed6524a906c1003cf004444234f04ddd17f7234e169714d86b0ad2386dc60",
		"/latest/meta-data/network/interfaces/macs/52:54:00:12:34:56/subnet-ipv4-cidr-block": "f2071d57e2adf997ba105ea5f133f5e69a50e518482a501d6f4fc517bd58253b",
		"/latest/dynamic/instance-identity/document":                                         "8b68be0993d1b978759fbe58e41c1a7d54cb8661d595bd66fe7e53350c6c3569",
	} {
		if got := goldenGet(t, s, path, nil); got != want {
			t.Errorf("%s: digest %s, want %s", path, got, want)
		}
	}
}
