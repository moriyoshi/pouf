// SPDX-License-Identifier: MIT OR Apache-2.0

package ec2

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func request(s *Service, method, path, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	if token != "" {
		r.Header.Set("X-aws-ec2-metadata-token", token)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}
func issue(s *Service, ttl string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPut, "/latest/api/token", nil)
	r.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", ttl)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func TestTokenLifecycle(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s, _ := New(Config{RequireToken: true}, nil)
	s.now = func() time.Time { return now }
	if got := request(s, "GET", "/latest/meta-data/instance-id", "").Code; got != 401 {
		t.Fatalf("no token: %d", got)
	}
	for _, ttl := range []string{"", "0", "21601", "abc", "-1"} {
		if got := issue(s, ttl).Code; got != 400 {
			t.Fatalf("TTL %q: %d", ttl, got)
		}
	}
	issued := issue(s, "1")
	if issued.Code != 200 {
		t.Fatal(issued.Body.String())
	}
	token := issued.Body.String()
	if got := request(s, "GET", "/latest/meta-data/instance-id", token); got.Code != 200 || got.Body.String() != "i-00000000000000001" {
		t.Fatalf("valid token: %v", got)
	}
	now = now.Add(time.Second)
	if got := request(s, "GET", "/latest/meta-data/instance-id", token).Code; got != 401 {
		t.Fatalf("expired token: %d", got)
	}
}

func TestMetadataTreeAndNoCredentials(t *testing.T) {
	s, _ := New(Config{PublicKey: "ssh-ed25519 AAAA pouf", UserData: []byte("#cloud-config\nhostname: test\n")}, nil)
	for _, version := range []string{"latest", "2009-04-04", "2016-09-02", "2021-03-23"} {
		r := request(s, "GET", "/"+version+"/meta-data/", "")
		if r.Code != 200 || !strings.Contains(r.Body.String(), "placement/") {
			t.Fatalf("directory: %v", r)
		}
	}
	cases := []struct {
		path, body string
		status     int
	}{
		{"/latest/meta-data/public-keys/", "0=pouf", 200},
		{"/latest/meta-data/public-keys", "0=pouf", 200},
		{"/latest/meta-data/block-device-mapping", "ami\nroot", 200},
		{"/latest/meta-data/public-keys/0/openssh-key", "ssh-ed25519 AAAA pouf", 200},
		{"/latest/user-data", "#cloud-config\nhostname: test\n", 200},
		{"/latest/meta-data/iam/security-credentials/", "", 404},
		{"/latest/dynamic/instance-identity/signature", "", 404},
		{"/2099-01-01/meta-data/instance-id", "", 404},
		{"/latest/meta-data/instance-id/", "", 404},
	}
	for _, tc := range cases {
		got := request(s, "GET", tc.path, "")
		if got.Code != tc.status || tc.status == 200 && got.Body.String() != tc.body {
			t.Errorf("%s: %d %q", tc.path, got.Code, got.Body.String())
		}
	}
}

func TestForwardedTokensAndMethods(t *testing.T) {
	s, _ := New(Config{}, nil)
	r := httptest.NewRequest("PUT", "/latest/api/token", nil)
	r.Header.Set("X-aws-ec2-metadata-token-ttl-seconds", "60")
	r.Header.Set("X-Forwarded-For", "")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("forwarded token: %d", w.Code)
	}
	if got := request(s, "GET", "/latest/api/token", "").Code; got != 405 {
		t.Fatalf("token method: %d", got)
	}
	if got := request(s, "POST", "/latest/meta-data/instance-id", "").Code; got != 405 {
		t.Fatalf("metadata method: %d", got)
	}
	if got := request(s, "GET", "/latest/meta-data/instance-id", "invalid").Code; got != 401 {
		t.Fatalf("bad supplied token in optional mode: %d", got)
	}
}

func TestTraceDoesNotContainSecrets(t *testing.T) {
	var trace bytes.Buffer
	s, _ := New(Config{RequireToken: true, UserData: []byte("SECRET-USER-DATA")}, &trace)
	token := issue(s, "60").Body.String()
	request(s, "GET", "/latest/user-data?secret=SECRET-QUERY", token)
	for _, secret := range []string{token, "SECRET-USER-DATA", "SECRET-QUERY"} {
		if strings.Contains(trace.String(), secret) {
			t.Fatalf("trace contains secret %q", secret)
		}
	}
}

func TestConcurrentRequests(t *testing.T) {
	s, _ := New(Config{RequireToken: true}, nil)
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			token := issue(s, "60").Body.String()
			if got := request(s, "GET", "/latest/meta-data/instance-id", token).Code; got != 200 {
				t.Errorf("request failed: %d", got)
			}
		}()
	}
	wg.Wait()
}

func TestTokenCapacityAndReclamation(t *testing.T) {
	s, _ := New(Config{}, nil)
	now := time.Now()
	s.now = func() time.Time { return now }
	for i := 0; i < 1024; i++ {
		s.tokens[fmt.Sprint(i)] = now.Add(time.Second)
	}
	if got := issue(s, "60").Code; got != 429 {
		t.Fatalf("capacity: %d", got)
	}
	now = now.Add(time.Second)
	if got := issue(s, "60").Code; got != 200 {
		t.Fatalf("reclaim: %d", got)
	}
}

func TestBlockDeviceMapping(t *testing.T) {
	for _, tc := range []struct{ configured, want string }{{"", "/dev/vda"}, {"/dev/sda1", "/dev/sda1"}} {
		s, err := New(Config{RootDeviceName: tc.configured}, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"ami", "root"} {
			got := request(s, "GET", "/latest/meta-data/block-device-mapping/"+name, "")
			if got.Code != 200 || got.Body.String() != tc.want {
				t.Fatalf("mapping %s: %d %q, want %q", name, got.Code, got.Body.String(), tc.want)
			}
		}
	}
}

// The per-MAC network metadata must follow the guest NIC: cloud-init matches
// network/interfaces/macs/<mac>/ against the interface it configures.
func TestMetadataNetworkInterfaceFollowsMAC(t *testing.T) {
	s, err := New(Config{PrivateIP: "10.0.2.16", MAC: "52:54:00:12:34:57"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"/latest/meta-data/mac": "52:54:00:12:34:57",
		"/latest/meta-data/network/interfaces/macs/52:54:00:12:34:57/mac":         "52:54:00:12:34:57",
		"/latest/meta-data/network/interfaces/macs/52:54:00:12:34:57/local-ipv4s": "10.0.2.16",
	} {
		if got := request(s, "GET", path, ""); got.Code != 200 || got.Body.String() != want {
			t.Errorf("%s: %d %q, want %q", path, got.Code, got.Body.String(), want)
		}
	}
	if got := request(s, "GET", "/latest/meta-data/network/interfaces/macs/", ""); got.Code != 200 || got.Body.String() != "52:54:00:12:34:57/" {
		t.Errorf("MAC listing: %d %q", got.Code, got.Body.String())
	}
	if got := request(s, "GET", "/latest/meta-data/network/interfaces/macs/52:54:00:12:34:56/mac", ""); got.Code != 404 {
		t.Errorf("one-guest MAC still served: %d", got.Code)
	}
	if _, err := New(Config{MAC: "not-a-mac"}, nil); err == nil {
		t.Error("accepted an invalid MAC")
	}
	if _, err := New(Config{MAC: "00:00:00:00:fe:80:00:00:00:00:00:00:00:00:00:00:00:00:00:00"}, nil); err == nil {
		t.Error("accepted a 20-byte MAC")
	}
}
