// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"pouf/internal/image"
	"pouf/internal/network"
	"pouf/internal/provider/ec2"
	"pouf/internal/report"
)

// This test uses an explicitly supplied, unchanged CirrOS image. It never
// downloads an image or connects the guest to the host/external network.
func TestGuestNetworkIntegration(t *testing.T) {
	path := os.Getenv("POUF_CIRROS_IMAGE")
	if os.Getenv("POUF_INTEGRATION") != "1" || path == "" {
		t.Skip("set POUF_INTEGRATION=1 and POUF_CIRROS_IMAGE to a matching-ISA CirrOS disk")
	}
	cfg := Config{Arch: runtime.GOARCH, Accel: "tcg", MemoryMiB: 1024, CPUs: 1, SSH: true}
	switch cfg.Arch {
	case "arm64":
		cfg.Boot = "uefi"
		cfg.FirmwareCode = "/usr/share/AAVMF/AAVMF_CODE.fd"
		cfg.FirmwareVars = "/usr/share/AAVMF/AAVMF_VARS.fd"
		for _, path := range []string{cfg.FirmwareCode, cfg.FirmwareVars} {
			if _, err := os.Stat(path); err != nil {
				t.Skip("ARM64 guest test requires AAVMF firmware")
			}
		}
	case "amd64":
		cfg.Boot = "bios"
	default:
		t.Skip("unsupported test ISA")
	}
	for _, binary := range []string{cfg.Binary(), "qemu-img", "ssh", "ssh-keygen"} {
		if _, err := exec.LookPath(binary); err != nil {
			t.Skipf("%s not installed", binary)
		}
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("key generation: %v %s", err, out)
	}
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	info, err := image.Inspect(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	const instanceID = "i-0123456789abcdef0"
	ready := make(chan network.Snapshot, 1)
	done := make(chan struct{})
	var result *report.Report
	var runErr error
	go func() {
		result, runErr = Run(ctx, RunOptions{
			Image: info, Config: cfg, OutputRoot: dir, ExpectSerial: regexp.MustCompile("POUF_NETWORK_TEST_DONE"),
			// CirrOS 0.6.3 bootstraps with IMDSv1. The guest later exercises IMDSv2.
			Metadata:       ec2.Config{InstanceID: instanceID, PublicKey: strings.TrimSpace(string(pub)), RequireToken: false},
			OnNetworkReady: func(s network.Snapshot) { ready <- s },
		})
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("runner failed to stop")
		}
	})
	var config network.Snapshot
	select {
	case config = <-ready:
	case <-done:
		t.Fatalf("runner exited early: %v", runErr)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	host, port, err := net.SplitHostPort(config.SSHAddress)
	if err != nil {
		t.Fatal(err)
	}
	sshArgs := []string{
		"-F", "/dev/null", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new",
		"-o", "UserKnownHostsFile=" + filepath.Join(dir, "known_hosts"), "-o", "LogLevel=ERROR",
		"-o", "ConnectTimeout=2", "-i", key, "-p", port, "cirros@" + host,
	}
	ssh := func(command string) ([]byte, error) {
		callCtx, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		args := append(append([]string(nil), sshArgs...), command)
		return exec.CommandContext(callCtx, "ssh", args...).CombinedOutput()
	}
	var last []byte
	wait := time.NewTicker(300 * time.Millisecond)
	defer wait.Stop()
	for {
		out, err := ssh("echo POUF_SSH_READY")
		last = out
		if err == nil && strings.Contains(string(out), "POUF_SSH_READY") {
			break
		}
		select {
		case <-done:
			t.Fatalf("VM stopped before SSH: %v %s", runErr, last)
		case <-ctx.Done():
			t.Fatalf("SSH not ready: %s: %v", last, ctx.Err())
		case <-wait.C:
		}
	}

	canary, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer canary.Close()
	canaryPort := canary.Addr().(*net.TCPAddr).Port
	probe := fmt.Sprintf(`set -eu
ip -4 addr show dev eth0
nslookup -type=A metadata.pouf.internal
TOKEN=$(curl --noproxy '*' -fsS -X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' http://169.254.169.254/latest/api/token)
test -n "$TOKEN"
curl --noproxy '*' -fsS -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/instance-id
echo
if curl --noproxy '*' -fsS --connect-timeout 1 --max-time 2 http://10.0.2.2:%d/; then exit 1; fi
if curl --noproxy '*' -fsS --connect-timeout 1 --max-time 2 http://192.0.2.1/; then exit 1; fi
echo POUF_EGRESS_DENIED
`, canaryPort)
	out, err := ssh(probe)
	if err != nil {
		t.Fatalf("guest network probe: %v\n%s", err, out)
	}
	for _, expected := range []string{network.GuestIP, network.MetadataIP, instanceID, "POUF_EGRESS_DENIED"} {
		if !strings.Contains(string(out), expected) {
			t.Fatalf("guest output lacks %q:\n%s", expected, out)
		}
	}
	_ = canary.(*net.TCPListener).SetDeadline(time.Now().Add(30 * time.Millisecond))
	if c, err := canary.Accept(); err == nil {
		c.Close()
		t.Fatal("guest connection escaped to host")
	}
	// QEMU may quit as soon as the serial assertion arrives, interrupting this
	// SSH command's transport. The runner result establishes marker delivery.
	markerOut, markerErr := ssh("sudo sh -c 'echo POUF_NETWORK_TEST_DONE > /dev/console'")
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatalf("serial marker not observed: %v %s", markerErr, markerOut)
	}
	if runErr != nil || result == nil || result.Status != report.Passed {
		t.Fatalf("run failed: %v %+v", runErr, result)
	}
	if result.Network.DHCPACKs == 0 || result.Network.DNSQueries == 0 || result.Network.MetadataRequests == 0 {
		t.Fatalf("missing guest evidence: %+v", result.Network)
	}
	t.Logf("CirrOS DHCP, DNS, IMDSv2, SSH key provisioning, host/egress isolation, serial assertion, and source preservation passed; network: %+v", result.Network)
}
