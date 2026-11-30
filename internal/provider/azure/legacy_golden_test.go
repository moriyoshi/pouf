// SPDX-License-Identifier: MIT OR Apache-2.0

package azure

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
// overlay subnets existed: subnet 10.0.2.0 prefix 24.
func TestLegacyNetworkMetadataUnchanged(t *testing.T) {
	s, err := New(Config{VMID: testID}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	md := map[string]string{"Metadata": "true"}
	for path, want := range map[string]string{
		"/metadata/instance/network?api-version=2021-02-01": "1c972706d00cacf13a52dc45a9cf8756c2912f986cea679af52fc7a31532f6c2",
		"/metadata/instance?api-version=2021-02-01":         "28fc84006667135cb288f240cb8446f7084ac719383787395ea8070b4ca81e9c",
	} {
		if got := goldenGet(t, s, path, md); got != want {
			t.Errorf("%s: digest %s, want %s", path, got, want)
		}
	}
}
