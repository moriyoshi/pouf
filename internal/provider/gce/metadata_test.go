// SPDX-License-Identifier: MIT OR Apache-2.0

package gce

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"pouf/internal/verify"
)

func request(s http.Handler, method, path string, headers http.Header) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	if headers == nil {
		headers = http.Header{"Metadata-Flavor": []string{"Google"}}
	}
	r.Header = headers
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func TestMetadataCloudInitAndRecursiveViews(t *testing.T) {
	_, key, err := verify.Key()
	if err != nil {
		t.Fatal(err)
	}
	var trace bytes.Buffer
	s, err := New(Config{InstanceID: "18446744073709551615", SSHUser: "debian", PublicKeys: []string{key, key}, UserData: []byte("#cloud-config\nruncmd: []\n")}, &trace)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"instance/id":                                   "18446744073709551615",
		"instance/zone":                                 "projects/100000000000/zones/us-central1-a",
		"instance/hostname":                             "pouf.c.pouf-local.internal",
		"instance/attributes/ssh-keys":                  "debian:" + key,
		"instance/attributes/user-data":                 "#cloud-config\nruncmd: []\n",
		"instance/network-interfaces/0/ip":              "10.0.2.15",
		"instance/network-interfaces/0/access-configs/": "",
		"project/project-id":                            "pouf-local",
		"project/numeric-project-id":                    "100000000000",
		"instance/attributes/":                          "ssh-keys\nuser-data\n",
	} {
		res := request(s, "GET", "/computeMetadata/v1/"+path, nil)
		if res.Code != 200 || res.Body.String() != want || res.Header().Get("Metadata-Flavor") != "Google" {
			t.Fatalf("%s: %d %q", path, res.Code, res.Body.String())
		}
	}
	for _, path := range []string{"instance/attributes", "instance/attributes/"} {
		res := request(s, "GET", "/computeMetadata/v1/"+path+"?recursive=True", nil)
		var attributes map[string]string
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &attributes) != nil || attributes["ssh-keys"] != "debian:"+key || attributes["user-data"] != "#cloud-config\nruncmd: []\n" {
			t.Fatalf("cloud-init attributes: %d %s", res.Code, res.Body)
		}
		again := request(s, "GET", "/computeMetadata/v1/"+path+"?recursive=True", nil)
		if res.Header().Get("ETag") == "" || res.Header().Get("ETag") != again.Header().Get("ETag") {
			t.Fatal("static ETag unstable")
		}
	}
	res := request(s, "GET", "/computeMetadata/v1/?recursive=true", nil)
	var tree struct {
		Instance struct {
			ID                json.Number
			MachineType       string
			Attributes        map[string]string
			NetworkInterfaces []struct {
				IP            string
				AccessConfigs []any
			}
			ServiceAccounts map[string]any
		}
		Project struct {
			NumericProjectID json.Number `json:"numericProjectId"`
		}
	}
	if err := json.Unmarshal(res.Body.Bytes(), &tree); err != nil {
		t.Fatal(err)
	}
	if tree.Instance.ID.String() != "18446744073709551615" || tree.Project.NumericProjectID.String() != "100000000000" ||
		tree.Instance.MachineType == "" || len(tree.Instance.NetworkInterfaces) != 1 || tree.Instance.NetworkInterfaces[0].IP != "10.0.2.15" ||
		tree.Instance.NetworkInterfaces[0].AccessConfigs == nil || tree.Instance.ServiceAccounts == nil {
		t.Fatalf("recursive metadata structure: %s", res.Body)
	}
	res = request(s, "GET", "/computeMetadata/v1/instance/network-interfaces/?recursive=true&alt=text", nil)
	if !strings.Contains(res.Body.String(), "0/ip 10.0.2.15") {
		t.Fatalf("recursive text: %s", res.Body)
	}
	res = request(s, "GET", "/computeMetadata/v1/instance/id?alt=json", nil)
	if res.Body.String() != "18446744073709551615" {
		t.Fatal("numeric precision lost")
	}
	if strings.Contains(trace.String(), key) || strings.Contains(trace.String(), "#cloud-config") || strings.Contains(trace.String(), "recursive") {
		t.Fatal("sensitive metadata or query leaked into trace")
	}
}

func TestMetadataRejectsUnsupportedAndForwardedRequests(t *testing.T) {
	s, _ := New(Config{}, nil)
	cases := []struct {
		method, path string
		headers      http.Header
		code         int
	}{
		{"GET", "instance/id", http.Header{}, 403},
		{"GET", "instance/id", http.Header{"Metadata-Flavor": []string{"google"}}, 403},
		{"GET", "instance/id", http.Header{"Metadata-Flavor": []string{"Google", "Google"}}, 403},
		{"GET", "instance/id", http.Header{"Metadata-Flavor": []string{"Google"}, "X-Forwarded-For": []string{""}}, 403},
		{"PUT", "instance/attributes/x", nil, 405},
		{"GET", "instance/service-accounts/default/token", nil, 404},
		{"GET", "instance/service-accounts/default/identity?audience=SECRET", nil, 404},
		{"GET", "instance/guest-attributes/hostkeys", nil, 404},
		{"GET", "instance/?wait_for_change=true", nil, 400},
		{"GET", "instance/id?recursive=invalid", nil, 400},
		{"GET", "instance/id?alt=yaml", nil, 400},
		{"GET", "instance//id", nil, 404},
		{"GET", "instance/network-interfaces/00/ip", nil, 404},
	}
	for _, tc := range cases {
		res := request(s, tc.method, "/computeMetadata/v1/"+tc.path, tc.headers)
		if res.Code != tc.code {
			t.Errorf("%s %s: %d want %d", tc.method, tc.path, res.Code, tc.code)
		}
	}
	for _, path := range []string{"/latest/meta-data/instance-id", "/computeMetadata/v1evil/instance/id"} {
		if res := request(s, "GET", path, nil); res.Code != 404 {
			t.Fatal("wrong provider or path served")
		}
	}
}

func TestMetadataBinaryDataAndImmutableInput(t *testing.T) {
	data := []byte{0x1f, 0x8b, 0xff, 0x00}
	_, key, _ := verify.Key()
	keys := []string{key}
	s, err := New(Config{SSHUser: "debian", PublicKeys: keys, UserData: data}, nil)
	if err != nil {
		t.Fatal(err)
	}
	expected := base64.StdEncoding.EncodeToString(data)
	data[0] = 0
	keys[0] = "changed"
	res := request(s, "GET", "/computeMetadata/v1/instance/attributes/?recursive=true", nil)
	var attr map[string]string
	json.Unmarshal(res.Body.Bytes(), &attr)
	if attr["user-data"] != expected || attr["user-data-encoding"] != "base64" || attr["ssh-keys"] != "debian:"+key {
		t.Fatal("payload changed or binary data was not encoded")
	}
}

func TestMetadataValidatesConfiguration(t *testing.T) {
	_, key, _ := verify.Key()
	for _, cfg := range []Config{
		{InstanceID: "-1"}, {InstanceID: "01"}, {InstanceID: "18446744073709551616"},
		{ProjectNumber: "not-a-number"}, {Zone: "x/../other"}, {Name: "injected,product=x"},
		{PrivateIP: "::1"}, {MAC: "invalid"}, {Hostname: "bad\nhost"},
		{PublicKeys: []string{key}}, {SSHUser: "debian:root", PublicKeys: []string{key}},
		{SSHUser: "debian", PublicKeys: []string{key + "\n" + key}},
		{SSHUser: "debian", PublicKeys: []string{"not a key"}},
	} {
		if _, err := New(cfg, nil); err == nil {
			t.Errorf("accepted %+v", cfg)
		}
	}
}

func TestMetadataConcurrentRequests(t *testing.T) {
	var trace bytes.Buffer
	s, _ := New(Config{}, &trace)
	var workers sync.WaitGroup
	for range 16 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for range 10 {
				if res := request(s, "GET", "/computeMetadata/v1/instance/attributes/?recursive=true", nil); res.Code != 200 {
					t.Error(res.Code)
				}
			}
		}()
	}
	workers.Wait()
	if len(strings.Split(strings.TrimSpace(trace.String()), "\n")) != 160 {
		t.Fatal("request trace lost")
	}
}

func TestBootDiskMetadataMatchesDevice(t *testing.T) {
	absent, err := New(Config{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r := request(absent, "GET", "/computeMetadata/v1/instance/disks/", nil); r.Code != 404 {
		t.Fatalf("unconfigured disks: %d", r.Code)
	}
	s, err := New(Config{BootDiskName: DefaultBootDiskName}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"instance/disks/":              "0/\n",
		"instance/disks/0/":            "device-name\nindex\nmode\ntype\n",
		"instance/disks/0/device-name": DefaultBootDiskName,
		"instance/disks/0/index":       "0",
		"instance/disks/0/mode":        "READ_WRITE",
		"instance/disks/0/type":        "PERSISTENT",
	} {
		r := request(s, "GET", "/computeMetadata/v1/"+path, nil)
		if r.Code != 200 || r.Body.String() != want {
			t.Fatalf("%s: %d %q", path, r.Code, r.Body.String())
		}
	}
	r := request(s, "GET", "/computeMetadata/v1/instance/disks/?recursive=true", nil)
	var disks []struct {
		DeviceName string
		Index      int
		Mode       string
		Type       string
	}
	if err := json.Unmarshal(r.Body.Bytes(), &disks); err != nil || len(disks) != 1 || disks[0].DeviceName != DefaultBootDiskName || disks[0].Index != 0 || disks[0].Mode != "READ_WRITE" || disks[0].Type != "PERSISTENT" {
		t.Fatalf("recursive disks: %s: %v", r.Body, err)
	}
	if _, err := New(Config{BootDiskName: "../bad"}, nil); err == nil {
		t.Fatal("invalid disk name accepted")
	}
	custom, err := New(Config{BootDiskName: "boot-disk"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if response := request(custom, "GET", "/computeMetadata/v1/instance/disks/0/device-name", nil); response.Code != 200 || response.Body.String() != "boot-disk" {
		t.Fatalf("custom disk name: %d %q", response.Code, response.Body.String())
	}
}

// The metadata MTU must agree with the MTU the runner's network advertises
// over DHCP, for example 9000 for gVNIC.
func TestMetadataReportsConfiguredMTU(t *testing.T) {
	for _, tc := range []struct {
		mtu  int
		want string
	}{{0, "1500"}, {1460, "1460"}, {9000, "9000"}} {
		s, err := New(Config{MTU: tc.mtu}, nil)
		if err != nil {
			t.Fatal(err)
		}
		res := request(s, "GET", "/computeMetadata/v1/instance/network-interfaces/0/mtu", nil)
		if res.Code != 200 || res.Body.String() != tc.want {
			t.Fatalf("MTU %d: %d %q", tc.mtu, res.Code, res.Body.String())
		}
		s.Close()
	}
	for _, mtu := range []int{-1, 67, 65536} {
		if _, err := New(Config{MTU: mtu}, nil); err == nil {
			t.Errorf("accepted MTU %d", mtu)
		}
	}
}
