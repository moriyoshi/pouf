// SPDX-License-Identifier: MIT OR Apache-2.0

package gce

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
// overlay subnets existed: gateway 10.0.2.2 and mask 255.255.255.0.
func TestLegacyNetworkMetadataUnchanged(t *testing.T) {
	s, err := New(Config{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	flavor := map[string]string{"Metadata-Flavor": "Google"}
	for path, want := range map[string]string{
		"/computeMetadata/v1/instance/network-interfaces/0/?recursive=true": "5457dd5d8a758c596b752543ae9e07b4048c2d9bd68237c13be777120fec063c",
		"/computeMetadata/v1/instance/network-interfaces/0/gateway":         "f9292b96ff7d66abe0820bbe9bd022cb0abd37bd673d7b462e1bba84245a9f66",
		"/computeMetadata/v1/instance/network-interfaces/0/subnetmask":      "f9e2c70401f315feebfc5b2a2b7493c10578e8e5cc3d7c7354fcf5f34fec0db5",
		"/computeMetadata/v1/instance/network-interfaces/0/":                "757c54b055c8a5fa24e33c8106e4ed1657f378e796b9a95d9138a42a1c39e339",
	} {
		if got := goldenGet(t, s, path, flavor); got != want {
			t.Errorf("%s: digest %s, want %s", path, got, want)
		}
	}
}
