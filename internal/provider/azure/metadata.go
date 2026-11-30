// SPDX-License-Identifier: MIT OR Apache-2.0

package azure

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

type Config struct {
	VMID      string
	Hostname  string
	AdminUser string
	Location  string
	Zone      string
	PrivateIP string
	MAC       string
	// SubnetCIDR is the IMDS interface subnet (address and prefix); empty
	// means 10.0.2.0/24.
	SubnetCIDR string
	PublicKeys []string
	// UserData is the OVF custom data on the provisioning media. Azure
	// never serves custom data through IMDS.
	UserData []byte
	// IMDSUserData is the VM's user data, a VM property separate from the
	// custom data. IMDS serves it base64-encoded as compute/userData for
	// api-version 2021-01-01 and newer; when it is empty the property is
	// the empty string, as IMDS reports missing values.
	IMDSUserData []byte
}

// MaxIMDSUserDataBytes is Azure's documented user data limit ("can't exceed
// 64 KB"), applied to the decoded content as for custom data.
const MaxIMDSUserDataBytes = 64 * 1024

// userDataAPIVersion is the first api-version whose compute schema has
// userData.
const userDataAPIVersion = "2021-01-01"

type FabricSnapshot struct {
	GoalStates            uint64 `json:"goal_states"`
	Ready                 uint64 `json:"ready_reports"`
	NotReady              uint64 `json:"not_ready_reports"`
	LastState             string `json:"last_state,omitempty"`
	HostPluginRequests    uint64 `json:"host_plugin_requests"`
	VMSettingsUnsupported uint64 `json:"vm_settings_unsupported"`
	HostingConfigs        uint64 `json:"hosting_configs"`
	SharedConfigs         uint64 `json:"shared_configs"`
}

func (s *Service) configName() string { return s.config.VMID + ".1" }

type Service struct {
	config                   Config
	containerID              string
	mu                       sync.Mutex
	fabric                   FabricSnapshot
	metadataTrace, wireTrace *json.Encoder
	traceMu                  sync.Mutex
}

var username = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// ValidAdminUser reports whether a name is usable in the supported Linux OVF profile.
func ValidAdminUser(name string) bool { return username.MatchString(name) }

var hostname = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// The advertised versions apply to the implemented instance metadata subset,
// not to unimplemented IMDS categories or the full Azure schemas.
var instanceAPIVersions = [...]string{
	"2018-02-01", "2019-06-01", "2020-09-01", userDataAPIVersion, "2021-02-01", "2021-08-01", "2025-04-07",
}

func New(c Config, metadataTrace, wireTrace io.Writer) (*Service, error) {
	if c.VMID == "" {
		return nil, errors.New("Azure VM ID is required")
	}
	if _, err := NewIdentity(c.VMID); err != nil {
		return nil, err
	}
	if c.Hostname == "" {
		c.Hostname = "pouf"
	}
	if c.AdminUser == "" {
		c.AdminUser = "pouf"
	}
	if !ValidAdminUser(c.AdminUser) || !hostname.MatchString(c.Hostname) {
		return nil, errors.New("invalid Azure admin username or hostname")
	}
	if c.Location == "" {
		c.Location = "eastus"
	}
	if c.Zone == "" {
		c.Zone = "1"
	}
	if c.PrivateIP == "" {
		c.PrivateIP = "10.0.2.15"
	}
	if c.MAC == "" {
		c.MAC = "52:54:00:12:34:56"
	}
	if c.SubnetCIDR == "" {
		c.SubnetCIDR = "10.0.2.0/24"
	}
	if p, err := netip.ParsePrefix(c.SubnetCIDR); err != nil || !p.Addr().Is4() || p != p.Masked() {
		return nil, errors.New("Azure subnet CIDR must be an IPv4 network such as 10.0.2.0/24")
	}
	if ip := net.ParseIP(c.PrivateIP); ip == nil || ip.To4() == nil {
		return nil, errors.New("Azure private IP must be IPv4")
	}
	if mac, err := net.ParseMAC(c.MAC); err != nil || len(mac) != 6 {
		return nil, errors.New("Azure MAC must be Ethernet")
	}
	if len(c.UserData) > 65536 {
		return nil, errors.New("Azure custom data exceeds 64 KiB")
	}
	if len(c.IMDSUserData) > MaxIMDSUserDataBytes {
		return nil, errors.New("Azure IMDS user data exceeds 64 KiB")
	}
	keys := []string{}
	seen := map[string]bool{}
	size := 0
	for _, key := range c.PublicKeys {
		if strings.ContainsAny(key, "\r\n") {
			return nil, errors.New("SSH keys must be single lines")
		}
		if _, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(key)); err != nil || len(rest) > 0 {
			return nil, errors.New("invalid Azure SSH public key")
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		size += len(key)
		if size > 65536 {
			return nil, errors.New("Azure SSH keys exceed 64 KiB")
		}
		keys = append(keys, key)
	}
	c.PublicKeys = keys
	c.UserData = append([]byte(nil), c.UserData...)
	c.IMDSUserData = append([]byte(nil), c.IMDSUserData...)
	sum := sha256.Sum256([]byte("pouf/azure/container/" + c.VMID))
	raw := hex.EncodeToString(sum[:16])
	container := raw[:8] + "-" + raw[8:12] + "-" + raw[12:16] + "-" + raw[16:20] + "-" + raw[20:]
	if metadataTrace == nil {
		metadataTrace = io.Discard
	}
	if wireTrace == nil {
		wireTrace = io.Discard
	}
	return &Service{config: c, containerID: container, metadataTrace: json.NewEncoder(metadataTrace), wireTrace: json.NewEncoder(wireTrace)}, nil
}

type responseWriter struct {
	http.ResponseWriter
	status int
}

func (w *responseWriter) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}
func (w *responseWriter) Write(data []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(200)
	}
	return w.ResponseWriter.Write(data)
}
func (s *Service) trace(w *responseWriter, r *http.Request, encoder *json.Encoder) {
	status := w.status
	if status == 0 {
		status = 200
	}
	s.traceMu.Lock()
	defer s.traceMu.Unlock()
	_ = encoder.Encode(struct {
		Time   time.Time `json:"time"`
		Method string    `json:"method"`
		Path   string    `json:"path"`
		Status int       `json:"status"`
	}{time.Now().UTC(), r.Method, r.URL.Path, status})
}
func (s *Service) Snapshot() FabricSnapshot { s.mu.Lock(); defer s.mu.Unlock(); return s.fabric }

// ServeHTTP implements only the declared static instance IMDS versions.
func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rw := &responseWriter{ResponseWriter: w}
	defer s.trace(rw, r, s.metadataTrace)
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("Content-Type", "application/json")
	if !strings.EqualFold(r.Header.Get("Metadata"), "true") || len(r.Header.Values("Metadata")) != 1 || r.Header.Values("X-Forwarded-For") != nil {
		http.Error(rw, "Metadata:true required; forwarded requests are rejected", 400)
		return
	}
	if r.Method != "GET" {
		rw.Header().Set("Allow", "GET")
		http.Error(rw, "method not allowed", 405)
		return
	}
	if r.URL.Path == "/metadata/versions" {
		_ = json.NewEncoder(rw).Encode(struct {
			APIVersions []string `json:"apiVersions"`
		}{instanceAPIVersions[:]})
		return
	}
	q := r.URL.Query()
	version := q.Get("api-version")
	supported := false
	for _, candidate := range instanceAPIVersions {
		if version == candidate {
			supported = true
			break
		}
	}
	if len(q["api-version"]) != 1 || !supported {
		n := len(instanceAPIVersions)
		rw.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(rw).Encode(struct {
			Error          string   `json:"error"`
			NewestVersions []string `json:"newest-versions"`
		}{"api-version is invalid or missing", []string{instanceAPIVersions[n-1], instanceAPIVersions[n-2], instanceAPIVersions[n-3]}})
		return
	}
	if format := q.Get("format"); format != "" && format != "json" && format != "text" {
		http.Error(rw, "format must be json or text", 400)
		return
	}
	path := strings.TrimSuffix(r.URL.Path, "/")
	const prefix = "/metadata/instance"
	if path != prefix && !strings.HasPrefix(path, prefix+"/") {
		http.NotFound(rw, r)
		return
	}
	var value any = s.instance(version)
	if path != prefix {
		for _, part := range strings.Split(strings.TrimPrefix(path, prefix+"/"), "/") {
			switch node := value.(type) {
			case map[string]any:
				var ok bool
				value, ok = node[part]
				if !ok {
					http.NotFound(rw, r)
					return
				}
			case []any:
				i, err := strconv.Atoi(part)
				if err != nil || i < 0 || i >= len(node) || strconv.Itoa(i) != part {
					http.NotFound(rw, r)
					return
				}
				value = node[i]
			default:
				http.NotFound(rw, r)
				return
			}
		}
	}
	if q.Get("extended") == "true" && path == prefix {
		data := value.(map[string]any)
		data["extended"] = map[string]any{"compute": map[string]any{"ppsType": "None"}}
	}
	text, leaf := value.(string)
	if q.Get("format") == "text" {
		if !leaf {
			http.Error(rw, "text format requires a leaf field", 400)
			return
		}
		rw.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(rw, text)
		return
	}
	// IMDS documents that format=json does not work for a leaf node; the
	// request must ask for format=text explicitly.
	if leaf {
		http.Error(rw, "a leaf field requires format=text", 400)
		return
	}
	_ = json.NewEncoder(rw).Encode(value)
}

// azureSubnet is one IMDS ipv4.subnet entry: the network address and the
// prefix length as a string, as IMDS reports them.
func azureSubnet(cidr string) map[string]any {
	p := netip.MustParsePrefix(cidr)
	return map[string]any{"address": p.Addr().String(), "prefix": strconv.Itoa(p.Bits())}
}

// instance is the static instance document for an accepted api-version.
func (s *Service) instance(version string) map[string]any {
	c := s.config
	keys := []any{}
	for _, key := range c.PublicKeys {
		keys = append(keys, map[string]any{"keyData": key, "path": "/home/" + c.AdminUser + "/.ssh/authorized_keys"})
	}
	compute := map[string]any{
		"azEnvironment": "AzurePublicCloud", "location": c.Location, "zone": c.Zone, "name": c.Hostname, "vmId": c.VMID,
		"vmSize": "pouf.local", "osType": "Linux", "platformFaultDomain": "0", "platformUpdateDomain": "0",
		"subscriptionId": "00000000-0000-0000-0000-000000000000", "resourceGroupName": "pouf-local",
		"publicKeys": keys, "osProfile": map[string]any{"adminUsername": c.AdminUser, "computerName": c.Hostname, "disablePasswordAuthentication": "true"},
	}
	// The versions are ISO dates, so string order is release order.
	if version >= userDataAPIVersion {
		compute["userData"] = base64.StdEncoding.EncodeToString(c.IMDSUserData)
	}
	return map[string]any{
		"compute": compute,
		"network": map[string]any{"interface": []any{map[string]any{
			"macAddress": strings.ToUpper(strings.ReplaceAll(c.MAC, ":", "")),
			"ipv4":       map[string]any{"ipAddress": []any{map[string]any{"privateIpAddress": c.PrivateIP, "publicIpAddress": ""}}, "subnet": []any{azureSubnet(c.SubnetCIDR)}},
			"ipv6":       map[string]any{"ipAddress": []any{}},
		}}},
	}
}
func (s *Service) WireHandler() http.Handler { return http.HandlerFunc(s.serveWire) }
func (s *Service) serveWire(w http.ResponseWriter, r *http.Request) {
	rw := &responseWriter{ResponseWriter: w}
	defer s.trace(rw, r, s.wireTrace)
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("Content-Type", "text/xml")
	path := strings.TrimSuffix(r.URL.Path, "/")
	component := r.URL.Query().Get("comp")
	if r.Method == "GET" && path == "" && component == "versions" {
		fmt.Fprint(rw, `<?xml version="1.0"?><Versions><Preferred><Version>2012-11-30</Version></Preferred><Supported><Version>2012-11-30</Version></Supported></Versions>`)
		return
	}
	if r.Header.Get("x-ms-version") != "2012-11-30" {
		http.Error(rw, "unsupported WireServer protocol", 400)
		return
	}
	if r.Method == "GET" && path == "/machine" && component == "goalstate" {
		s.mu.Lock()
		s.fabric.GoalStates++
		s.mu.Unlock()
		fmt.Fprintf(rw, `<?xml version="1.0"?><GoalState><Version>2012-11-30</Version><Incarnation>1</Incarnation><ExpectedState>Started</ExpectedState><Container><ContainerId>%s</ContainerId><RoleInstanceList><RoleInstance><InstanceId>%s</InstanceId><Configuration><ConfigName>%s</ConfigName><HostingEnvironmentConfig>http://168.63.129.16/machine?comp=hostingEnvironmentConfig</HostingEnvironmentConfig><SharedConfig>http://168.63.129.16/machine?comp=sharedConfig</SharedConfig></Configuration></RoleInstance></RoleInstanceList></Container></GoalState>`, s.containerID, s.config.VMID, s.configName())
		return
	}
	if r.Method == "GET" && path == "/machine" && component == "hostingEnvironmentConfig" {
		s.mu.Lock()
		s.fabric.HostingConfigs++
		s.mu.Unlock()
		fmt.Fprintf(rw, `<?xml version="1.0"?><HostingEnvironmentConfig version="1.0.0.0" goalStateIncarnation="1"><Deployment name="%s"/><Incarnation number="1" instance="%s"/><Role name="pouf"/></HostingEnvironmentConfig>`, s.containerID, s.config.Hostname)
		return
	}
	if r.Method == "GET" && path == "/machine" && component == "sharedConfig" {
		s.mu.Lock()
		s.fabric.SharedConfigs++
		s.mu.Unlock()
		fmt.Fprintf(rw, `<?xml version="1.0"?><SharedConfig version="1.0.0.0" goalStateIncarnation="1"><Deployment name="%s"/></SharedConfig>`, s.config.VMID)
		return
	}
	if r.Method == "POST" && path == "/machine" && component == "health" {
		r.Body = http.MaxBytesReader(rw, r.Body, 65536)
		var health struct {
			XMLName      xml.Name `xml:"Health"`
			Incarnations []string `xml:"GoalStateIncarnation"`
			Containers   []struct {
				IDs   []string `xml:"ContainerId"`
				Roles []struct {
					IDs    []string `xml:"InstanceId"`
					Health []struct {
						States []string `xml:"State"`
					} `xml:"Health"`
				} `xml:"RoleInstanceList>Role"`
			} `xml:"Container"`
		}
		data, err := io.ReadAll(r.Body)
		decoder := xml.NewDecoder(bytes.NewReader(data))
		if err != nil || decoder.Decode(&health) != nil || decoder.Decode(new(any)) != io.EOF || len(health.Incarnations) != 1 || health.Incarnations[0] != "1" || len(health.Containers) != 1 {
			http.Error(rw, "invalid health report", 400)
			return
		}
		container := health.Containers[0]
		if len(container.IDs) != 1 || container.IDs[0] != s.containerID || len(container.Roles) != 1 {
			http.Error(rw, "health identity mismatch", 409)
			return
		}
		role := container.Roles[0]
		if len(role.IDs) != 1 || role.IDs[0] != s.config.VMID || len(role.Health) != 1 || len(role.Health[0].States) != 1 {
			http.Error(rw, "health role mismatch", 409)
			return
		}
		state := role.Health[0].States[0]
		if state != "Ready" && state != "NotReady" {
			http.Error(rw, "unsupported health state", 400)
			return
		}
		s.mu.Lock()
		if s.fabric.GoalStates == 0 {
			s.mu.Unlock()
			http.Error(rw, "goal state must be retrieved first", 409)
			return
		}
		if state == "Ready" {
			s.fabric.Ready++
		} else {
			s.fabric.NotReady++
		}
		s.fabric.LastState = state
		s.mu.Unlock()
		rw.WriteHeader(http.StatusAccepted)
		return
	}
	http.NotFound(rw, r)
}

// HostPluginHandler is a bounded legacy-fallback endpoint, not an extension
// service. A 404 for vmSettings tells the guest that FastTrack is unavailable.
func (s *Service) HostPluginHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rw := &responseWriter{ResponseWriter: w}
		defer s.trace(rw, r, s.wireTrace)
		rw.Header().Set("Cache-Control", "no-store")
		s.mu.Lock()
		s.fabric.HostPluginRequests++
		s.mu.Unlock()
		if r.Method != "GET" {
			http.NotFound(rw, r)
			return
		}
		switch r.URL.Path {
		case "/vmSettings":
			if r.Header.Get("x-ms-version") != "2015-09-01" || r.Header.Get("x-ms-containerid") != s.containerID || r.Header.Get("x-ms-host-config-name") != s.configName() {
				http.Error(rw, "host plugin identity mismatch", http.StatusBadRequest)
				return
			}
			s.mu.Lock()
			s.fabric.VMSettingsUnsupported++
			s.mu.Unlock()
			http.NotFound(rw, r)
		case "/versions":
			rw.Header().Set("Content-Type", "application/json")
			fmt.Fprint(rw, `["2015-09-01"]`)
		case "/health":
			rw.WriteHeader(http.StatusOK)
		default:
			http.NotFound(rw, r)
		}
	})
}
