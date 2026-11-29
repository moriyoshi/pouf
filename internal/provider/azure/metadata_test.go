package azure

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

const testID = "12345678-1234-4234-8234-123456789abc"

func testKey(t *testing.T) string {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}
func fixture(t *testing.T) *Service {
	t.Helper()
	s, err := New(Config{VMID: testID, AdminUser: "debian", PublicKeys: []string{testKey(t)}, UserData: []byte("#cloud-config\npassword: private-custom-data\n")}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func request(h http.Handler, method, target, body string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	out := httptest.NewRecorder()
	h.ServeHTTP(out, req)
	return out
}
func TestIMDSContractAndPrivacy(t *testing.T) {
	var trace bytes.Buffer
	key := testKey(t)
	c := Config{VMID: testID, AdminUser: "debian", PublicKeys: []string{key, key}, UserData: []byte("private-custom-data")}
	s, err := New(c, &trace, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The service owns the inputs even if the caller reuses the buffers.
	c.PublicKeys[0] = "changed"
	c.UserData[0] = 'X'
	headers := map[string]string{"Metadata": "true"}
	root := "/metadata/instance?api-version=2021-08-01"
	cases := []struct {
		name, method, path string
		headers            map[string]string
		code               int
		contains           string
	}{
		{"root", "GET", root + "&extended=true", headers, 200, `"ppsType":"None"`},
		{"older-api", "GET", "/metadata/instance?api-version=2019-06-01", headers, 200, testID},
		{"agent-compute-api", "GET", "/metadata/instance/compute?api-version=2018-02-01", headers, 200, testID},
		{"agent-header-capitalized", "GET", "/metadata/instance/compute?api-version=2018-02-01", map[string]string{"Metadata": "True"}, 200, testID},
		{"invalid-header-value", "GET", root, map[string]string{"Metadata": "false"}, 400, ""},
		{"2020-api", "GET", "/metadata/instance/compute?api-version=2020-09-01", headers, 200, testID},
		{"2021-02-api", "GET", "/metadata/instance/compute/vmId?api-version=2021-02-01&format=text", headers, 200, testID},
		{"leaf", "GET", "/metadata/instance/compute/vmId?api-version=2021-08-01&format=text", headers, 200, testID},
		{"2025-root", "GET", "/metadata/instance?api-version=2025-04-07", headers, 200, testID},
		{"2025-leaf", "GET", "/metadata/instance/compute/vmId?api-version=2025-04-07&format=text", headers, 200, testID},
		{"2025-network", "GET", "/metadata/instance/network?api-version=2025-04-07", headers, 200, "525400123456"},
		{"key", "GET", "/metadata/instance/compute/publicKeys/0/keyData?api-version=2021-08-01&format=text", headers, 200, key},
		{"key-path", "GET", "/metadata/instance/compute/publicKeys/0/path?api-version=2021-08-01&format=text", headers, 200, "/home/debian/.ssh/authorized_keys"},
		{"network", "GET", "/metadata/instance/network?api-version=2021-08-01", headers, 200, "525400123456"},
		{"missing-header", "GET", root, nil, 400, ""},
		{"forwarded", "GET", root, map[string]string{"Metadata": "true", "X-Forwarded-For": "10.0.2.15"}, 400, ""},
		{"method", "PUT", root, headers, 405, ""},
		{"missing-api", "GET", "/metadata/instance", headers, 400, ""},
		{"unknown-api", "GET", "/metadata/instance?api-version=2025-04-08", headers, 400, ""},
		{"duplicate-api", "GET", root + "&api-version=2019-06-01", headers, 400, ""},
		{"nonleaf-text", "GET", root + "&format=text", headers, 400, ""},
		{"bad-format", "GET", root + "&format=xml", headers, 400, ""},
		{"key-index", "GET", "/metadata/instance/compute/publicKeys/01?api-version=2021-08-01", headers, 404, ""},
		{"negative-index", "GET", "/metadata/instance/compute/publicKeys/-1?api-version=2021-08-01", headers, 404, ""},
		{"no-credentials", "GET", "/metadata/identity/oauth2/token?api-version=2021-08-01", headers, 404, ""},
		{"no-attestation", "GET", "/metadata/attested/document?api-version=2021-08-01", headers, 404, ""},
		{"no-imds-custom-data", "GET", "/metadata/instance/compute/userData?api-version=2021-08-01", headers, 404, ""},
		{"no-2025-imds-user-data", "GET", "/metadata/instance/compute/userData?api-version=2025-04-07", headers, 404, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := request(s, tc.method, tc.path, "", tc.headers)
			if out.Code != tc.code || !strings.Contains(out.Body.String(), tc.contains) {
				t.Fatalf("%d: %s", out.Code, out.Body.String())
			}
			if out.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("missing cache policy")
			}
		})
	}
	req := httptest.NewRequest("GET", root, nil)
	req.Header.Add("Metadata", "true")
	req.Header.Add("Metadata", "true")
	out := httptest.NewRecorder()
	s.ServeHTTP(out, req)
	if out.Code != 400 {
		t.Fatal("duplicate Metadata headers accepted")
	}
	raw := request(s, "GET", root, "", headers).Body.Bytes()
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	keys := decoded["compute"].(map[string]any)["publicKeys"].([]any)
	if len(keys) != 1 || bytes.Contains(raw, []byte("private-custom-data")) {
		t.Fatal("unexpected key deduplication or custom data disclosure")
	}
	for _, secret := range []string{key, "private-custom-data", "api-version", "Metadata"} {
		if strings.Contains(trace.String(), secret) {
			t.Fatalf("trace exposed %s", secret)
		}
	}
}

func TestIMDSVersionDiscovery(t *testing.T) {
	s := fixture(t)
	headers := map[string]string{"Metadata": "true"}
	out := request(s, "GET", "/metadata/versions", "", headers)
	if out.Code != 200 || out.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("version discovery: %d %s", out.Code, out.Body.String())
	}
	var discovered struct {
		APIVersions []string `json:"apiVersions"`
	}
	if err := json.Unmarshal(out.Body.Bytes(), &discovered); err != nil || len(discovered.APIVersions) < 3 {
		t.Fatalf("version discovery JSON: %+v %v", discovered, err)
	}
	for i, version := range discovered.APIVersions {
		if i > 0 && discovered.APIVersions[i-1] >= version {
			t.Fatalf("versions are not unique and ascending: %v", discovered.APIVersions)
		}
		leaf := request(s, "GET", "/metadata/instance/compute/vmId?api-version="+version+"&format=text", "", headers)
		if leaf.Code != 200 || leaf.Body.String() != testID {
			t.Fatalf("advertised version %s is unusable: %d %q", version, leaf.Code, leaf.Body.String())
		}
	}
	for _, target := range []string{"/metadata/instance", "/metadata/instance?api-version=2025-04-08", "/metadata/instance?api-version=2025-04-07&api-version=2025-04-07"} {
		bad := request(s, "GET", target, "", headers)
		var response struct {
			Error  string   `json:"error"`
			Newest []string `json:"newest-versions"`
		}
		if bad.Code != 400 || json.Unmarshal(bad.Body.Bytes(), &response) != nil || response.Error == "" || len(response.Newest) != 3 {
			t.Fatalf("invalid version response: %d %s", bad.Code, bad.Body.String())
		}
		for i, version := range response.Newest {
			if version != discovered.APIVersions[len(discovered.APIVersions)-1-i] {
				t.Fatalf("error advertised unsupported or incorrect version: %v", response.Newest)
			}
		}
	}
	for _, h := range []map[string]string{nil, {"Metadata": "true", "X-Forwarded-For": "10.0.2.15"}} {
		if out := request(s, "GET", "/metadata/versions", "", h); out.Code != 400 {
			t.Fatalf("version discovery bypassed header validation: %d", out.Code)
		}
	}
	if out := request(s, "POST", "/metadata/versions", "", headers); out.Code != 405 {
		t.Fatalf("version discovery allowed POST: %d", out.Code)
	}
}
func health(s *Service, state string) string {
	return fmt.Sprintf("<Health><GoalStateIncarnation>1</GoalStateIncarnation><Container><ContainerId>%s</ContainerId><RoleInstanceList><Role><InstanceId>%s</InstanceId><Health><State>%s</State></Health></Role></RoleInstanceList></Container></Health>", s.containerID, s.config.VMID, state)
}
func TestWireServerBindsReportsToGoalState(t *testing.T) {
	s := fixture(t)
	h := s.WireHandler()
	headers := map[string]string{"x-ms-version": "2012-11-30"}
	if out := request(h, "POST", "/machine?comp=health", health(s, "Ready"), headers); out.Code != 409 {
		t.Fatal("Ready before goal state accepted")
	}
	if out := request(h, "GET", "/?comp=versions", "", nil); out.Code != 200 || !strings.Contains(out.Body.String(), "2012-11-30") {
		t.Fatal(out)
	}
	if out := request(h, "GET", "/machine/?comp=goalstate", "", headers); out.Code != 200 || !strings.Contains(out.Body.String(), testID) || strings.Contains(out.Body.String(), "Certificates") {
		t.Fatal(out)
	}
	good := health(s, "Ready")
	cases := []struct {
		name, body string
		code       int
	}{
		{"ready", good, 202},
		{"not-ready", health(s, "NotReady"), 202},
		{"wrong-vm", strings.ReplaceAll(good, testID, "other-vm"), 409},
		{"wrong-container", strings.ReplaceAll(good, s.containerID, "other-container"), 409},
		{"wrong-incarnation", strings.ReplaceAll(good, "<GoalStateIncarnation>1", "<GoalStateIncarnation>2"), 400},
		{"unknown-state", health(s, "PretendReady"), 400},
		{"duplicate-state", strings.ReplaceAll(good, "<State>Ready</State>", "<State>NotReady</State><State>Ready</State>"), 409},
		{"duplicate-role", strings.ReplaceAll(good, "</RoleInstanceList>", "<Role><InstanceId>other</InstanceId></Role></RoleInstanceList>"), 409},
		{"malformed", "<Health>", 400},
		{"trailing-document", good + "<Health/>", 400},
		{"wrong-root", strings.ReplaceAll(good, "<Health><Goal", "<Other><Goal"), 400},
		{"too-large", strings.ReplaceAll(good, "</Health></Role>", strings.Repeat("x", 65536)+"</Health></Role>"), 400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := request(h, "POST", "/machine?comp=health", tc.body, headers)
			if out.Code != tc.code {
				t.Fatalf("%d: %s", out.Code, out.Body.String())
			}
		})
	}
	if got := s.Snapshot(); got.GoalStates != 1 || got.Ready != 1 || got.NotReady != 1 || got.LastState != "NotReady" {
		t.Fatalf("invalid reports affected fabric: %+v", got)
	}
	if out := request(h, "POST", "/machine?comp=health", health(s, "Ready"), headers); out.Code != 202 || s.Snapshot().LastState != "Ready" {
		t.Fatal("Ready transition was not recorded")
	}
	if out := request(h, "GET", "/machine?comp=goalstate", "", nil); out.Code != 400 {
		t.Fatal("missing version accepted")
	}
	for _, path := range []string{"/certificates", "/machine?comp=extensions"} {
		if out := request(h, "GET", path, "", headers); out.Code != 404 {
			t.Fatalf("unsupported path %s: %d", path, out.Code)
		}
	}
}

func TestLegacyAgentGoalStateAndHostPluginFallback(t *testing.T) {
	s := fixture(t)
	h := s.WireHandler()
	headers := map[string]string{"x-ms-version": "2012-11-30"}
	goal := request(h, "GET", "/machine?comp=goalstate", "", headers)
	var doc struct {
		ConfigName string `xml:"Container>RoleInstanceList>RoleInstance>Configuration>ConfigName"`
		Hosting    string `xml:"Container>RoleInstanceList>RoleInstance>Configuration>HostingEnvironmentConfig"`
		Shared     string `xml:"Container>RoleInstanceList>RoleInstance>Configuration>SharedConfig"`
	}
	if err := xml.Unmarshal(goal.Body.Bytes(), &doc); err != nil || doc.ConfigName != s.configName() || doc.Hosting != "http://168.63.129.16/machine?comp=hostingEnvironmentConfig" || doc.Shared != "http://168.63.129.16/machine?comp=sharedConfig" {
		t.Fatalf("goal state: %+v %v", doc, err)
	}
	for _, endpoint := range []string{"hostingEnvironmentConfig", "sharedConfig"} {
		out := request(h, "GET", "/machine?comp="+endpoint, "", headers)
		var root struct{ XMLName xml.Name }
		if out.Code != 200 || xml.Unmarshal(out.Body.Bytes(), &root) != nil || root.XMLName.Local == "" {
			t.Fatalf("%s: %d %s", endpoint, out.Code, out.Body.String())
		}
	}
	shared := request(h, "GET", "/machine?comp=sharedConfig", "", headers)
	var sharedDoc struct {
		Deployment struct {
			Name string `xml:"name,attr"`
		} `xml:"Deployment"`
	}
	if err := xml.Unmarshal(shared.Body.Bytes(), &sharedDoc); err != nil || sharedDoc.Deployment.Name != s.config.VMID {
		t.Fatalf("shared configuration identity: %+v %v", sharedDoc, err)
	}
	plugin := s.HostPluginHandler()
	valid := map[string]string{"x-ms-version": "2015-09-01", "x-ms-containerid": s.containerID, "x-ms-host-config-name": s.configName()}
	if out := request(plugin, "GET", "/vmSettings", "", valid); out.Code != 404 {
		t.Fatalf("fallback: %d", out.Code)
	}
	if out := request(plugin, "GET", "/vmSettings", "", nil); out.Code != 400 {
		t.Fatalf("missing identity: %d", out.Code)
	}
	if out := request(plugin, "POST", "/status", "", valid); out.Code != 404 {
		t.Fatalf("unsupported status upload: %d", out.Code)
	}
	if state := s.Snapshot(); state.HostPluginRequests != 3 || state.VMSettingsUnsupported != 1 {
		t.Fatalf("plugin counters: %+v", state)
	}
}
func TestConcurrentFabricReports(t *testing.T) {
	s := fixture(t)
	h := s.WireHandler()
	headers := map[string]string{"x-ms-version": "2012-11-30"}
	request(h, "GET", "/machine?comp=goalstate", "", headers)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			out := request(h, "POST", "/machine?comp=health", health(s, "Ready"), headers)
			if out.Code != 202 {
				t.Errorf("status %d", out.Code)
			}
			_ = s.Snapshot()
		})
	}
	wg.Wait()
	if s.Snapshot().Ready != 20 {
		t.Fatal("lost concurrent reports")
	}
}
func TestConfigAndOVF(t *testing.T) {
	s := fixture(t)
	var document struct {
		XMLName      xml.Name
		Provisioning struct {
			XMLName xml.Name
			Linux   struct {
				Hostname   string `xml:"HostName"`
				User       string `xml:"UserName"`
				Disabled   string `xml:"DisableSshPasswordAuthentication"`
				CustomData string `xml:"CustomData"`
			} `xml:"LinuxProvisioningConfigurationSet"`
		} `xml:"ProvisioningSection"`
		Platform struct {
			Settings struct {
				Preprovisioned string `xml:"PreprovisionedVm"`
				ProvisionAgent string `xml:"ProvisionGuestAgent"`
			} `xml:"PlatformSettings"`
		} `xml:"PlatformSettingsSection"`
	}
	if err := xml.Unmarshal(s.OVF(), &document); err != nil {
		t.Fatal(err)
	}
	data, err := base64.StdEncoding.DecodeString(document.Provisioning.Linux.CustomData)
	if err != nil || string(data) != string(s.config.UserData) {
		t.Fatal("OVF custom data mismatch")
	}
	if document.XMLName.Space != "http://schemas.dmtf.org/ovf/environment/1" || document.Provisioning.XMLName.Space != "http://schemas.microsoft.com/windowsazure" || document.Provisioning.Linux.User != "debian" || document.Provisioning.Linux.Disabled != "true" || document.Platform.Settings.Preprovisioned != "false" || document.Platform.Settings.ProvisionAgent != "true" {
		t.Fatalf("OVF contract: %+v", document)
	}
	if bytes.Contains(s.OVF(), []byte(s.config.PublicKeys[0])) {
		t.Fatal("keys should be delivered by IMDS")
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.VMID = "" }, func(c *Config) { c.VMID = "bad" },
		func(c *Config) { c.AdminUser = "root; sh" }, func(c *Config) { c.Hostname = "<tag>" },
		func(c *Config) { c.UserData = make([]byte, 65537) }, func(c *Config) { c.PublicKeys = []string{"invalid"} },
		func(c *Config) { c.PublicKeys = []string{s.config.PublicKeys[0] + "\n"} }, func(c *Config) { c.PrivateIP = "::1" },
		func(c *Config) { c.MAC = "bad" },
	} {
		c := Config{VMID: testID}
		change(&c)
		if _, err := New(c, nil, nil); err == nil {
			t.Fatalf("invalid config accepted: %+v", c)
		}
	}
}
