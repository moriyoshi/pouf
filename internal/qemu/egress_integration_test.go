package qemu

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"pouf/internal/image"
	"pouf/internal/network"
	"pouf/internal/provider/ec2"
	"pouf/internal/report"
	"pouf/internal/verify"
)

// TestEgressGuestIntegration boots one guest with --egress public and checks,
// from inside the guest, that public TCP and forwarded DNS work while denied
// destinations are refused promptly. It contacts the real internet
// (deb.debian.org) and is opt-in: POUF_INTEGRATION=1 and POUF_TEST_EGRESS=1.
// Evidence covers this provider (EC2), guest image, ISA and TCG only.
func TestEgressGuestIntegration(t *testing.T) {
	path := os.Getenv("POUF_CLOUD_INIT_IMAGE")
	user := os.Getenv("POUF_CLOUD_INIT_USER")
	if os.Getenv("POUF_INTEGRATION") != "1" || os.Getenv("POUF_TEST_EGRESS") != "1" || path == "" || user == "" {
		t.Skip("set POUF_INTEGRATION=1, POUF_TEST_EGRESS=1 (contacts the internet), POUF_CLOUD_INIT_IMAGE and POUF_CLOUD_INIT_USER")
	}
	arch := os.Getenv("POUF_BOOT_ARCH")
	if arch == "" {
		arch = runtime.GOARCH
	}
	cfg := Config{Arch: arch, Accel: "tcg", MemoryMiB: 1024, CPUs: 2, VerifyProvisioning: true, SSHUser: user,
		QEMUBinary: os.Getenv("POUF_OVERLAY_QEMU"), Egress: "public", CaptureNetwork: true}
	switch arch {
	case "arm64":
		cfg.Boot, cfg.FirmwareCode, cfg.FirmwareVars = "uefi", "/usr/share/AAVMF/AAVMF_CODE.fd", "/usr/share/AAVMF/AAVMF_VARS.fd"
	case "amd64":
		cfg.Boot = "bios"
	default:
		t.Skip("unsupported integration ISA")
	}
	for _, binary := range []string{cfg.Binary(), "qemu-img"} {
		if _, err := exec.LookPath(binary); err != nil {
			t.Skipf("%s not installed", binary)
		}
	}
	hostIP := firstHostIPv4(t)
	deadline := 12 * time.Minute
	if arch != runtime.GOARCH {
		deadline = 30 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	defer cancel()
	info, err := image.Inspect(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	_, userKey, err := verify.Key()
	if err != nil {
		t.Fatal(err)
	}
	// A refused destination must fail fast (a reset), not time out.
	refused := func(host string) string {
		return fmt.Sprintf(`python3 -c 'import socket, sys, time
t = time.monotonic()
try:
    socket.create_connection(("%s", 80), timeout=8).close()
except OSError as e:
    print("refused", repr(e), round(time.monotonic() - t, 2)); sys.exit(0 if time.monotonic() - t < 5 else 1)
print("connected unexpectedly"); sys.exit(1)'`, host)
	}
	commands := []string{
		`getent ahostsv4 deb.debian.org | head -n 3; getent ahostsv4 deb.debian.org >/dev/null`,
		`python3 -c 'import urllib.request as u
r = u.urlopen("http://deb.debian.org/debian/dists/bookworm/Release", timeout=30)
body = r.read(4096).decode(errors="replace")
print(r.status, body.splitlines()[0:2])
assert r.status == 200 and "Debian" in body'`,
		refused("169.254.170.2"),
		refused("168.63.129.16"),
		refused("192.168.0.1"),
		refused(hostIP),
		`if ping -c 2 -W 2 1.1.1.1; then echo "ICMP unexpectedly relayed"; exit 1; else echo "ICMP not relayed, as documented"; fi`,
	}
	const userData = "#cloud-config\npackage_update: false\npackage_upgrade: false\nruncmd:\n  - [sh, -c, 'echo POUF_USER_DATA_READY > /dev/console']\n"
	r, err := Run(ctx, RunOptions{
		Image: info, Config: cfg, OutputRoot: integrationArtifacts(t),
		ExpectSerial:   regexp.MustCompile("POUF_USER_DATA_READY"),
		Metadata:       ec2.Config{UserData: []byte(userData), PublicKey: userKey, RequireToken: true},
		AssertCommands: commands,
	})
	if r == nil {
		t.Fatalf("missing report: %v", err)
	}
	if r.Status != report.Passed || err != nil {
		t.Fatalf("status %s, error %v, checks %+v", r.Status, err, r.Checks)
	}
	if r.Network.Egress != "public" || r.Network.EgressTCPConnections == 0 || r.Network.EgressDenied < 4 || r.Network.DNSForwarded == 0 {
		t.Fatalf("egress counters: %+v", r.Network)
	}
	var sawEgressCheck bool
	for _, c := range r.Checks {
		sawEgressCheck = sawEgressCheck || c.Name == "egress"
	}
	if !sawEgressCheck {
		t.Fatal("report has no egress check")
	}
	// The trace must show the allowed fetch and each denial with a reason.
	allowed, denied := 0, map[string]string{}
	f, err := os.Open(filepath.Join(r.Directory, "egress.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		var rec struct{ Proto, Dst, Verdict, Reason string }
		if err := json.Unmarshal(scanner.Bytes(), &rec); err != nil {
			t.Fatalf("trace line %q: %v", scanner.Text(), err)
		}
		switch rec.Verdict {
		case "allowed":
			if rec.Proto == "tcp" && strings.HasSuffix(rec.Dst, ":80") {
				allowed++
			}
		case "denied":
			host, _, _ := net.SplitHostPort(rec.Dst)
			denied[host] = rec.Reason
		}
	}
	if allowed == 0 {
		t.Error("trace has no allowed TCP :80 flow")
	}
	for _, host := range []string{"169.254.170.2", "168.63.129.16", "192.168.0.1", hostIP} {
		if denied[host] == "" {
			t.Errorf("trace has no denial with a reason for %s: %v", host, denied)
		}
	}
	t.Logf("denials: %v", denied)
}

// firstHostIPv4 returns a non-loopback IPv4 address of this host, which egress
// must refuse.
func firstHostIPv4(t *testing.T) string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
			return n.IP.String()
		}
	}
	t.Skip("host has no non-loopback IPv4 address")
	return ""
}

// TestOverlayEgressIntegration puts two guests on one in-process EC2 overlay
// with egress enabled. Each must fetch from the internet, still reach its
// peer by name, and see denied destinations refused; the shared trace must
// attribute each flow to its instance. It contacts the real internet and is
// opt-in like TestEgressGuestIntegration.
func TestOverlayEgressIntegration(t *testing.T) {
	path := os.Getenv("POUF_CLOUD_INIT_IMAGE")
	user := os.Getenv("POUF_CLOUD_INIT_USER")
	if os.Getenv("POUF_INTEGRATION") != "1" || os.Getenv("POUF_TEST_EGRESS") != "1" || path == "" || user == "" {
		t.Skip("set POUF_INTEGRATION=1, POUF_TEST_EGRESS=1 (contacts the internet), POUF_CLOUD_INIT_IMAGE and POUF_CLOUD_INIT_USER")
	}
	arch := os.Getenv("POUF_BOOT_ARCH")
	if arch == "" {
		arch = runtime.GOARCH
	}
	cfg := Config{Arch: arch, Accel: "tcg", MemoryMiB: 1024, CPUs: 2, VerifyProvisioning: true, SSHUser: user,
		QEMUBinary: os.Getenv("POUF_OVERLAY_QEMU"), CaptureNetwork: true}
	switch arch {
	case "arm64":
		cfg.Boot, cfg.FirmwareCode, cfg.FirmwareVars = "uefi", "/usr/share/AAVMF/AAVMF_CODE.fd", "/usr/share/AAVMF/AAVMF_VARS.fd"
	case "amd64":
		cfg.Boot = "bios"
	default:
		t.Skip("unsupported integration ISA")
	}
	for _, binary := range []string{cfg.Binary(), "qemu-img"} {
		if _, err := exec.LookPath(binary); err != nil {
			t.Skipf("%s not installed", binary)
		}
	}
	hostIP := firstHostIPv4(t)
	deadline := 12 * time.Minute
	if arch != runtime.GOARCH {
		deadline = 30 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	defer cancel()
	info, err := image.Inspect(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	_, userKey, err := verify.Key()
	if err != nil {
		t.Fatal(err)
	}
	output := integrationArtifacts(t)
	traceFile, err := os.OpenFile(filepath.Join(output, "egress.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer traceFile.Close()
	egress, err := network.NewEgressConfig(nil, nil, traceFile)
	if err != nil {
		t.Fatal(err)
	}
	const overlay = "eg"
	fabric, err := network.NewFabric(ctx, network.FabricConfig{Name: overlay, Provider: "ec2", Metadata: true, Egress: egress})
	if err != nil {
		t.Fatal(err)
	}
	defer fabric.Close()
	attacher := FabricAttacher(fabric)
	const userData = "#cloud-config\npackage_update: false\npackage_upgrade: false\nruncmd:\n  - [sh, -c, 'echo POUF_USER_DATA_READY > /dev/console']\n"
	names := []string{"a", "b"}
	results := make([]*report.Report, len(names))
	errs := make([]error, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		peer := names[1-i]
		commands := []string{
			`python3 -c 'import urllib.request as u
r = u.urlopen("http://deb.debian.org/debian/dists/bookworm/Release", timeout=30)
body = r.read(4096).decode(errors="replace")
print(r.status, body.splitlines()[0:1])
assert r.status == 200 and "Debian" in body'`,
			fmt.Sprintf(`python3 -c 'import socket, sys, time
for _ in range(30):
    try:
        c = socket.create_connection(("%s.pouf.internal", 22), timeout=5)
        print("peer banner", c.recv(64)); sys.exit(0)
    except OSError as e:
        print("retry", e); time.sleep(5)
sys.exit(1)'`, peer),
			fmt.Sprintf(`python3 -c 'import socket, sys, time
for host in ("169.254.170.2", "192.168.0.1", "%s"):
    t = time.monotonic()
    try:
        socket.create_connection((host, 80), timeout=8).close(); print(host, "connected unexpectedly"); sys.exit(1)
    except OSError as e:
        d = time.monotonic() - t; print(host, "refused", repr(e), round(d, 2))
        if d >= 5: sys.exit(1)'`, hostIP),
			`sleep 60`,
		}
		c := cfg
		c.Network, c.Overlay, c.InstanceName, c.Metadata = "overlay", overlay, name, "ec2"
		opts := RunOptions{
			Image: info, Config: c, OutputRoot: output,
			ExpectSerial:   regexp.MustCompile("POUF_USER_DATA_READY"),
			Metadata:       ec2.Config{InstanceID: fmt.Sprintf("i-0000000000000000%c", 'a'+i), UserData: []byte(userData), PublicKey: userKey, RequireToken: true},
			AssertCommands: commands,
			AttachNetwork:  attacher,
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], errs[i] = Run(ctx, opts)
		}()
	}
	wg.Wait()
	for i, name := range names {
		r := results[i]
		if r == nil {
			t.Fatalf("%s: missing report: %v", name, errs[i])
		}
		if r.Status != report.Passed || errs[i] != nil {
			t.Fatalf("%s: status %s, error %v, checks %+v", name, r.Status, errs[i], r.Checks)
		}
		if r.Network.Egress != "public" || r.Network.EgressTCPConnections == 0 || r.Network.EgressDenied < 3 {
			t.Errorf("%s: egress counters %+v", name, r.Network)
		}
	}
	fabric.Close()
	_ = traceFile.Close()
	// Every instance has its own allowed fetch and three denials in the
	// shared trace, and no record is attributed to anything else.
	data, err := os.ReadFile(filepath.Join(output, "egress.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	allowed, denied := map[string]int{}, map[string]int{}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var rec struct{ Instance, Proto, Dst, Verdict string }
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("trace line %q: %v", line, err)
		}
		if rec.Instance != "a" && rec.Instance != "b" {
			t.Errorf("trace record not attributed to an instance: %s", line)
		}
		switch {
		case rec.Verdict == "allowed" && rec.Proto == "tcp" && strings.HasSuffix(rec.Dst, ":80"):
			allowed[rec.Instance]++
		case rec.Verdict == "denied":
			denied[rec.Instance]++
		}
	}
	for _, name := range names {
		if allowed[name] == 0 || denied[name] != 3 {
			t.Errorf("%s: %d allowed TCP :80 flows and %d denials in the shared trace, want >0 and 3", name, allowed[name], denied[name])
		}
	}
}
