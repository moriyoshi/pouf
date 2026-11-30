// SPDX-License-Identifier: MIT OR Apache-2.0

// Package ec2 implements a bounded, synthetic EC2 IMDS fixture.
// It does not mint AWS credentials or authentic provider identity signatures.
package ec2

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Config struct {
	Architecture string
	InstanceID   string
	Region       string
	Zone         string
	Hostname     string
	PrivateIP    string
	// MAC is the guest NIC's address; the per-MAC network metadata that
	// cloud-init matches against the interface is keyed by it.
	MAC string
	// SubnetCIDR is the subnet-ipv4-cidr-block of the NIC; empty means the
	// default 10.0.2.0/24. VPCCIDR, if set, is served as the NIC's
	// vpc-ipv4-cidr-block and vpc-ipv4-cidr-blocks; empty omits both keys.
	SubnetCIDR     string
	VPCCIDR        string
	PublicKey      string
	PublicKeys     []string
	UserData       []byte
	RequireToken   bool
	RootDeviceName string
}

type Service struct {
	config  Config
	mu      sync.Mutex
	tokens  map[string]time.Time
	now     func() time.Time
	trace   *json.Encoder
	traceMu sync.Mutex
}

func New(c Config, trace io.Writer) (*Service, error) {
	if c.Architecture == "" {
		c.Architecture = "x86_64"
	}
	if c.InstanceID == "" {
		c.InstanceID = "i-00000000000000001"
	}
	if c.Region == "" {
		c.Region = "us-east-1"
	}
	if c.Zone == "" {
		c.Zone = c.Region + "a"
	}
	if c.Hostname == "" {
		c.Hostname = "pouf.local"
	}
	if c.RootDeviceName == "" {
		c.RootDeviceName = "/dev/vda"
	}
	if c.PrivateIP == "" {
		c.PrivateIP = "10.0.2.15"
	}
	ip := net.ParseIP(c.PrivateIP)
	if ip == nil || ip.To4() == nil {
		return nil, fmt.Errorf("private IP must be IPv4")
	}
	if c.MAC == "" {
		c.MAC = "52:54:00:12:34:56"
	}
	mac, err := net.ParseMAC(c.MAC)
	if err != nil || len(mac) != 6 {
		return nil, fmt.Errorf("MAC must be a 6-byte Ethernet address")
	}
	c.MAC = mac.String()
	if c.SubnetCIDR == "" {
		c.SubnetCIDR = "10.0.2.0/24"
	}
	for field, cidr := range map[string]string{"subnet": c.SubnetCIDR, "VPC": c.VPCCIDR} {
		if cidr == "" {
			continue
		}
		if p, err := netip.ParsePrefix(cidr); err != nil || !p.Addr().Is4() || p != p.Masked() {
			return nil, fmt.Errorf("%s CIDR %q must be an IPv4 network such as 10.0.2.0/24", field, cidr)
		}
	}
	keys := append([]string{c.PublicKey}, c.PublicKeys...)
	c.PublicKeys = nil
	seen := map[string]bool{}
	for _, key := range keys {
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		if strings.ContainsAny(key, "\r\n") {
			return nil, fmt.Errorf("SSH public key must be a single line")
		}
		c.PublicKeys = append(c.PublicKeys, key)
	}
	if strings.ContainsAny(c.PublicKey, "\r\n") {
		return nil, fmt.Errorf("SSH public key must be a single line")
	}
	if trace == nil {
		trace = io.Discard
	}
	c.UserData = append([]byte(nil), c.UserData...)
	return &Service{config: c, tokens: map[string]time.Time{}, now: time.Now, trace: json.NewEncoder(trace)}, nil
}

type responseWriter struct {
	http.ResponseWriter
	status int
}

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
		code := rw.status
		if code == 0 {
			code = http.StatusOK
		}
		// Tokens, headers, query strings, user data and keys are never traced.
		s.traceMu.Lock()
		defer s.traceMu.Unlock()
		_ = s.trace.Encode(struct {
			Time   time.Time `json:"time"`
			Method string    `json:"method"`
			Path   string    `json:"path"`
			Status int       `json:"status"`
		}{s.now().UTC(), r.Method, r.URL.Path, code})
	}()
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("Content-Type", "text/plain")
	if r.URL.Path == "/latest/api/token" {
		s.token(rw, r)
		return
	}
	if r.Method != http.MethodGet {
		rw.Header().Set("Allow", "GET")
		http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.authorized(r) {
		http.Error(rw, "valid IMDSv2 token required", http.StatusUnauthorized)
		return
	}
	if r.URL.Path == "/" {
		fmt.Fprint(rw, "2009-04-04\n2016-09-02\n2021-03-23\nlatest\n")
		return
	}
	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/"), "/", 2)
	if len(parts) != 2 || !supportedVersion(parts[0]) {
		http.NotFound(rw, r)
		return
	}
	path := parts[1]
	if path == "user-data" {
		if len(s.config.UserData) == 0 {
			http.NotFound(rw, r)
			return
		}
		_, _ = rw.Write(s.config.UserData)
		return
	}
	if path == "dynamic/instance-identity/document" {
		rw.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rw).Encode(map[string]any{
			"architecture": s.config.Architecture,
			"instanceId":   s.config.InstanceID, "region": s.config.Region,
			"availabilityZone": s.config.Zone, "privateIp": s.config.PrivateIP,
			"accountId": "000000000000", "imageId": "ami-00000000000000001",
			"instanceType": "pouf.local", "version": "2017-09-30",
		})
		return
	}
	if path == "dynamic/" || path == "dynamic" {
		fmt.Fprint(rw, "instance-identity/")
		return
	}
	if path == "dynamic/instance-identity/" || path == "dynamic/instance-identity" {
		fmt.Fprint(rw, "document")
		return
	}
	if path != "meta-data" && !strings.HasPrefix(path, "meta-data/") {
		http.NotFound(rw, r)
		return
	}
	relative := strings.TrimPrefix(strings.TrimPrefix(path, "meta-data"), "/")
	values := s.values()
	if val, ok := values[relative]; ok {
		fmt.Fprint(rw, val)
		return
	}
	prefix := relative
	if prefix != "" && !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	if value, ok := values[prefix]; ok {
		fmt.Fprint(rw, value)
		return
	}
	set := map[string]bool{}
	for key := range values {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		remainder := strings.TrimPrefix(key, prefix)
		if idx := strings.IndexByte(remainder, '/'); idx >= 0 {
			remainder = remainder[:idx+1]
		}
		if remainder != "" {
			set[remainder] = true
		}
	}
	if len(set) == 0 {
		http.NotFound(rw, r)
		return
	}
	keys := make([]string, 0, len(set))
	for key := range set {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	fmt.Fprint(rw, strings.Join(keys, "\n"))
}

func supportedVersion(version string) bool {
	switch version {
	case "latest", "2009-04-04", "2016-09-02", "2021-03-23":
		return true
	}
	return false
}

func (s *Service) authorized(r *http.Request) bool {
	token := r.Header.Get("X-aws-ec2-metadata-token")
	if token == "" {
		return !s.config.RequireToken
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	expiry, ok := s.tokens[token]
	if ok && s.now().Before(expiry) {
		return true
	}
	delete(s.tokens, token)
	return false
}

func (s *Service) token(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		w.Header().Set("Allow", "PUT")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if _, exists := r.Header[http.CanonicalHeaderKey("X-Forwarded-For")]; exists {
		http.Error(w, "forwarded token requests are forbidden", http.StatusForbidden)
		return
	}
	ttl, err := strconv.Atoi(r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds"))
	if err != nil || ttl < 1 || ttl > 21600 {
		http.Error(w, "TTL must be an integer between 1 and 21600", http.StatusBadRequest)
		return
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		http.Error(w, "token generation failed", 500)
		return
	}
	token := base64.RawURLEncoding.EncodeToString(buf)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for key, expiry := range s.tokens {
		if !now.Before(expiry) {
			delete(s.tokens, key)
		}
	}
	if len(s.tokens) >= 1024 {
		http.Error(w, "too many active tokens", http.StatusTooManyRequests)
		return
	}
	s.tokens[token] = now.Add(time.Duration(ttl) * time.Second)
	w.Header().Set("X-aws-ec2-metadata-token-ttl-seconds", strconv.Itoa(ttl))
	fmt.Fprint(w, token)
}

func (s *Service) values() map[string]string {
	c := s.config
	values := map[string]string{
		"ami-id": "ami-00000000000000001", "ami-launch-index": "0",
		"instance-id": c.InstanceID, "instance-type": "pouf.local",
		"hostname": c.Hostname, "local-hostname": c.Hostname, "local-ipv4": c.PrivateIP,
		"placement/availability-zone": c.Zone, "placement/region": c.Region,
		"reservation-id": "r-00000000000000001", "security-groups": "pouf",
		"mac": c.MAC, "block-device-mapping/ami": c.RootDeviceName,
		"block-device-mapping/root": c.RootDeviceName,
	}
	nic := "network/interfaces/macs/" + c.MAC + "/"
	for key, value := range map[string]string{
		"mac": c.MAC, "local-ipv4s": c.PrivateIP, "device-number": "0",
		"subnet-ipv4-cidr-block": c.SubnetCIDR, "subnet-id": "subnet-00000000000000001",
		"interface-id": "eni-00000000000000001", "vpc-id": "vpc-00000000000000001",
	} {
		values[nic+key] = value
	}
	if c.VPCCIDR != "" {
		values[nic+"vpc-ipv4-cidr-block"] = c.VPCCIDR
		values[nic+"vpc-ipv4-cidr-blocks"] = c.VPCCIDR
	}
	if len(c.PublicKeys) > 0 {
		var labels []string
		for i, key := range c.PublicKeys {
			label := "pouf"
			if i > 0 {
				label = fmt.Sprintf("pouf-%d", i)
			}
			labels = append(labels, fmt.Sprintf("%d=%s", i, label))
			values[fmt.Sprintf("public-keys/%d/openssh-key", i)] = key
		}
		values["public-keys/"] = strings.Join(labels, "\n")
	}
	return values
}
