// SPDX-License-Identifier: MIT OR Apache-2.0

// Package gce implements a bounded, mutable GCE metadata fixture for cloud-init.
// OAuth tokens, identity JWTs, OS Login, guest-attribute writes, and metadata
// mutation from the guest are deliberately outside the supported scope.
package gce

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

// DefaultBootDiskName is the device name exposed by the GCE disk profile.
const DefaultBootDiskName = "persistent-disk-0"

type Config struct {
	FreezeStartupScript bool
	BootDiskName        string
	Initial             Update
	InstanceID          string
	ProjectID           string
	ProjectNumber       string
	Zone                string
	Name                string
	Hostname            string
	PrivateIP           string
	MAC                 string
	// SubnetCIDR and Gateway are the network-interfaces/0 subnet (reported
	// as subnetmask) and gateway; empty means 10.0.2.0/24 and 10.0.2.2.
	SubnetCIDR string
	Gateway    string
	// MTU is the network-interfaces/0/mtu value. It must match the MTU the
	// runner's isolated network advertises; zero selects 1500.
	MTU        int
	SSHUser    string
	PublicKeys []string
	UserData   []byte
}

type directory map[string]any
type attributes map[string]string
type sequence []directory

type Service struct {
	freezeStartupScript bool
	mu                  sync.RWMutex
	changed             chan struct{}
	closed              bool
	waiters             int
	updates             uint64
	root                directory
	trace               *json.Encoder
	traceMu             sync.Mutex
}

var resourceName = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidBootDiskName reports whether a device name is supported by this
// metadata fixture and can be used consistently as the SCSI serial.
func ValidBootDiskName(name string) bool { return resourceName.MatchString(name) }

var sshUser = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_.-]{0,63}$`)

func ValidSSHUser(user string) bool { return sshUser.MatchString(user) }

func New(c Config, trace io.Writer) (*Service, error) {
	if c.InstanceID == "" {
		c.InstanceID = "1"
	}
	id, err := ParseID(c.InstanceID)
	if err != nil {
		return nil, err
	}
	if c.ProjectID == "" {
		c.ProjectID = "pouf-local"
	}
	if c.ProjectNumber == "" {
		c.ProjectNumber = "100000000000"
	}
	projectNumber, err := ParseID(c.ProjectNumber)
	if err != nil {
		return nil, fmt.Errorf("project number: %w", err)
	}
	if c.Zone == "" {
		c.Zone = "us-central1-a"
	}
	if c.Name == "" {
		c.Name = "pouf"
	}
	for field, value := range map[string]string{"project ID": c.ProjectID, "zone": c.Zone, "name": c.Name} {
		if !resourceName.MatchString(value) {
			return nil, fmt.Errorf("invalid GCE %s", field)
		}
	}
	if c.Hostname == "" {
		c.Hostname = c.Name + ".c." + c.ProjectID + ".internal"
	}
	if len(c.Hostname) > 253 || strings.ContainsAny(c.Hostname, " /\t\r\n\x00") {
		return nil, fmt.Errorf("invalid GCE hostname")
	}
	if c.PrivateIP == "" {
		c.PrivateIP = "10.0.2.15"
	}
	if ip := net.ParseIP(c.PrivateIP); ip == nil || ip.To4() == nil {
		return nil, fmt.Errorf("private IP must be IPv4")
	}
	if c.MAC == "" {
		c.MAC = "52:54:00:12:34:56"
	}
	if mac, err := net.ParseMAC(c.MAC); err != nil || len(mac) != 6 {
		return nil, fmt.Errorf("MAC must be Ethernet")
	}
	if c.SubnetCIDR == "" {
		c.SubnetCIDR = "10.0.2.0/24"
	}
	subnet, err := netip.ParsePrefix(c.SubnetCIDR)
	if err != nil || !subnet.Addr().Is4() || subnet != subnet.Masked() {
		return nil, fmt.Errorf("subnet CIDR %q must be an IPv4 network such as 10.0.2.0/24", c.SubnetCIDR)
	}
	if c.Gateway == "" {
		c.Gateway = "10.0.2.2"
	}
	if gw, err := netip.ParseAddr(c.Gateway); err != nil || !gw.Is4() {
		return nil, fmt.Errorf("gateway %q must be IPv4", c.Gateway)
	}
	subnetMask := net.IP(net.CIDRMask(subnet.Bits(), 32)).String()
	if c.MTU == 0 {
		c.MTU = 1500
	}
	if c.MTU < 68 || c.MTU > 65535 {
		return nil, fmt.Errorf("network MTU must be between 68 and 65535")
	}
	if len(c.UserData) > 16*1024*1024 {
		return nil, fmt.Errorf("user data exceeds 16 MiB")
	}
	attr := attributes{}
	if len(c.UserData) > 0 {
		// Preserve binary cloud-init payloads through the UTF-8 metadata API.
		if utf8.Valid(c.UserData) {
			attr["user-data"] = string(c.UserData)
		} else {
			attr["user-data"] = base64.StdEncoding.EncodeToString(c.UserData)
			attr["user-data-encoding"] = "base64"
		}
	}
	if len(c.PublicKeys) > 0 {
		if !ValidSSHUser(c.SSHUser) {
			return nil, fmt.Errorf("GCE SSH keys require a valid --ssh-user")
		}
		keys, seen := []string{}, map[string]bool{}
		size := 0
		for _, key := range c.PublicKeys {
			if strings.ContainsAny(key, "\r\n") {
				return nil, fmt.Errorf("SSH public key must be a single line")
			}
			if _, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(key)); err != nil || len(rest) > 0 {
				return nil, fmt.Errorf("invalid SSH public key")
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			size += len(key) + len(c.SSHUser) + 2
			if size > 64*1024 {
				return nil, fmt.Errorf("SSH keys exceed 64 KiB")
			}
			keys = append(keys, c.SSHUser+":"+key)
		}
		attr["ssh-keys"] = strings.Join(keys, "\n")
	}
	prefix := "projects/" + c.ProjectNumber
	root := directory{
		"instance": directory{
			"id": id, "name": c.Name, "hostname": c.Hostname,
			"zone":         prefix + "/zones/" + c.Zone,
			"machine-type": prefix + "/machineTypes/pouf.local",
			"attributes":   attr, "service-accounts": directory{}, "tags": []string{},
			"network-interfaces": sequence{directory{
				"ip": c.PrivateIP, "mac": c.MAC, "gateway": c.Gateway, "mtu": c.MTU,
				"network": prefix + "/networks/pouf-local", "subnetmask": subnetMask,
				"access-configs": sequence{},
			}},
		},
		"project": directory{"project-id": c.ProjectID, "numeric-project-id": projectNumber, "attributes": attributes{}},
	}
	if c.BootDiskName != "" {
		if !ValidBootDiskName(c.BootDiskName) {
			return nil, fmt.Errorf("invalid GCE boot disk device name")
		}
		root["instance"].(directory)["disks"] = sequence{directory{"device-name": c.BootDiskName, "index": 0, "mode": "READ_WRITE", "type": "PERSISTENT"}}
	}
	if trace == nil {
		trace = io.Discard
	}
	if len(c.PublicKeys) > 0 {
		if _, exists := c.Initial.InstanceAttributes["ssh-keys"]; exists {
			return nil, fmt.Errorf("initial ssh-keys conflicts with supplied or managed SSH keys")
		}
	}
	if len(c.UserData) > 0 {
		for _, key := range []string{"user-data", "user-data-encoding"} {
			if _, exists := c.Initial.InstanceAttributes[key]; exists {
				return nil, fmt.Errorf("initial user-data conflicts with --user-data")
			}
		}
	}
	service := &Service{root: root, changed: make(chan struct{}), trace: json.NewEncoder(trace)}
	if _, err := service.Apply(c.Initial); err != nil {
		return nil, err
	}
	service.updates = 0
	service.freezeStartupScript = c.FreezeStartupScript
	return service, nil
}

type responseWriter struct {
	http.ResponseWriter
	status int
}

func (w *responseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *responseWriter) WriteHeader(code int) {
	if w.status != 0 {
		return
	}
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}
func (w *responseWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rw := &responseWriter{ResponseWriter: w}
	defer func() {
		status := rw.status
		if status == 0 {
			status = http.StatusOK
		}
		s.traceMu.Lock()
		defer s.traceMu.Unlock()
		// Headers, query strings, and payloads (including keys and data) are omitted.
		_ = s.trace.Encode(struct {
			Time   time.Time `json:"time"`
			Method string    `json:"method"`
			Path   string    `json:"path"`
			Status int       `json:"status"`
		}{time.Now().UTC(), r.Method, r.URL.Path, status})
	}()
	rw.Header().Set("Metadata-Flavor", "Google")
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("Content-Type", "text/plain")
	if len(r.Header.Values("Metadata-Flavor")) != 1 || r.Header.Get("Metadata-Flavor") != "Google" || r.Header.Values("X-Forwarded-For") != nil {
		http.Error(rw, "Metadata-Flavor: Google required; forwarded requests are rejected", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {
		rw.Header().Set("Allow", "GET")
		http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	opts, err := parseQuery(r.URL.Query())
	if err != nil {
		http.Error(rw, err.Error(), http.StatusBadRequest)
		return
	}
	const prefix = "/computeMetadata/v1/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		http.NotFound(rw, r)
		return
	}
	path := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, prefix), "/")
	// Pass the original writer so ResponseController can reach the connection.
	s.serveValue(rw, r, path, opts)

}

func lookup(root directory, path string) (any, bool) {
	var value any = root
	if path == "" {
		return value, true
	}
	for _, part := range strings.Split(path, "/") {
		var ok bool
		switch node := value.(type) {
		case directory:
			value, ok = node[part]
		case attributes:
			value, ok = node[part]
		case sequence:
			i, err := strconv.Atoi(part)
			if err == nil && i >= 0 && i < len(node) && strconv.Itoa(i) == part {
				value, ok = node[i], true
			}
		default:
			return nil, false
		}
		if !ok {
			return nil, false
		}
	}
	return value, true
}
func isDirectory(value any) bool {
	switch value.(type) {
	case directory, attributes, sequence:
		return true
	}
	return false
}
func list(value any) []string {
	var keys []string
	switch node := value.(type) {
	case directory:
		for key, v := range node {
			if isDirectory(v) {
				key += "/"
			}
			keys = append(keys, key)
		}
	case attributes:
		for key := range node {
			keys = append(keys, key)
		}
	case sequence:
		for i := range node {
			keys = append(keys, strconv.Itoa(i)+"/")
		}
	}
	sort.Strings(keys)
	return keys
}
func camel(key string) string {
	parts := strings.Split(key, "-")
	for i := 1; i < len(parts); i++ {
		if len(parts[i]) > 0 {
			parts[i] = strings.ToUpper(parts[i][:1]) + parts[i][1:]
		}
	}
	return strings.Join(parts, "")
}
func jsonValue(value any) any {
	switch node := value.(type) {
	case directory:
		out := map[string]any{}
		for key, v := range node {
			out[camel(key)] = jsonValue(v)
		}
		return out
	case sequence:
		out := make([]any, len(node))
		for i, v := range node {
			out[i] = jsonValue(v)
		}
		return out
	default:
		return value
	}
}
func scalarText(value any) string {
	if values, ok := value.([]string); ok {
		return strings.Join(values, "\n")
	}
	return fmt.Sprint(value)
}
func textValues(value any, prefix string, lines *[]string) {
	if !isDirectory(value) {
		*lines = append(*lines, prefix+" "+scalarText(value))
		return
	}
	for _, entry := range list(value) {
		key := strings.TrimSuffix(entry, "/")
		var child any
		switch node := value.(type) {
		case directory:
			child = node[key]
		case attributes:
			child = node[key]
		case sequence:
			i, _ := strconv.Atoi(key)
			child = node[i]
		}
		path := key
		if prefix != "" {
			path = prefix + "/" + key
		}
		textValues(child, path, lines)
	}
}
