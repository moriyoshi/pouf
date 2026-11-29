package qemu

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"sync"
	"testing"
	"time"

	"pouf/internal/image"
	"pouf/internal/network"
	"pouf/internal/provider/ec2"
	"pouf/internal/report"
	"pouf/internal/verify"
)

// TestOverlayTwoGuestsIntegration boots two guests from one image on one
// in-process EC2 fabric. Each must see its own derived IMDS instance ID and
// reach the other by name. It exercises provisioning verification, IMDS and
// guest-to-guest DNS and ICMP only; it is not evidence for other providers,
// architectures or accelerators than the one it runs on.
func TestOverlayTwoGuestsIntegration(t *testing.T) {
	path := os.Getenv("POUF_CLOUD_INIT_IMAGE")
	user := os.Getenv("POUF_CLOUD_INIT_USER")
	if os.Getenv("POUF_INTEGRATION") != "1" || path == "" || user == "" {
		t.Skip("set POUF_INTEGRATION, POUF_CLOUD_INIT_IMAGE, and POUF_CLOUD_INIT_USER")
	}
	// POUF_BOOT_ARCH selects a foreign guest ISA (as in the other integration
	// tests) and POUF_OVERLAY_QEMU an explicit emulator, e.g. a Bazel build.
	arch := os.Getenv("POUF_BOOT_ARCH")
	if arch == "" {
		arch = runtime.GOARCH
	}
	cfg := Config{Arch: arch, Accel: "tcg", MemoryMiB: 1024, CPUs: 2, VerifyProvisioning: true, SSHUser: user, QEMUBinary: os.Getenv("POUF_OVERLAY_QEMU")}
	switch cfg.Arch {
	case "arm64":
		cfg.Boot = "uefi"
		cfg.FirmwareCode = "/usr/share/AAVMF/AAVMF_CODE.fd"
		cfg.FirmwareVars = "/usr/share/AAVMF/AAVMF_VARS.fd"
		for _, p := range []string{cfg.FirmwareCode, cfg.FirmwareVars} {
			if _, err := os.Stat(p); err != nil {
				t.Skip("AAVMF firmware not installed")
			}
		}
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
	// Emulating a foreign ISA under TCG is several times slower.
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
	_, userKey, keyErr := verify.Key()
	if keyErr != nil {
		t.Fatal(keyErr)
	}
	const overlay = "it"
	fabric, err := network.NewFabric(ctx, network.FabricConfig{Name: overlay, Provider: "ec2", Metadata: true})
	if err != nil {
		t.Fatal(err)
	}
	defer fabric.Close()
	attacher := FabricAttacher(fabric)

	// The serial console is the only guest channel when SSH never works, so
	// user-data also prints the guest's network state there.
	const userData = "#cloud-config\npackage_update: false\npackage_upgrade: false\nruncmd:\n" +
		"  - [sh, -c, '{ echo POUF_NET_STATE_BEGIN; ip -br link; ip -br addr; ip route; ip neigh; networkctl --no-pager status 2>&1 | head -n 40; echo POUF_NET_STATE_END; } > /dev/console 2>&1']\n" +
		"  - [sh, -c, 'echo POUF_USER_DATA_READY > /dev/console']\n"
	output := integrationArtifacts(t)
	names := []string{"a", "b"}
	results := make([]*report.Report, len(names))
	errs := make([]error, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		peer := names[1-i]
		// Each instance gets an explicit, distinct ID, so the guest can check
		// it was answered by its own metadata service and not its peer's.
		id := fmt.Sprintf("i-0000000000000000%c", 'a'+i)
		// The peer may still be booting, so reachability is retried. The
		// trailing sleep keeps this guest up while the peer finishes its own
		// checks.
		// Only tools cloud-init itself needs (python3, getent) are assumed.
		// Reachability is a guest-to-guest TCP connection to the peer's SSH
		// port; ICMP is checked too when the image ships ping.
		commands := []string{
			fmt.Sprintf(`python3 -c 'import sys, urllib.request as u
t = u.urlopen(u.Request("http://169.254.169.254/latest/api/token", method="PUT", headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"}), timeout=10).read().decode()
i = u.urlopen(u.Request("http://169.254.169.254/latest/meta-data/instance-id", headers={"X-aws-ec2-metadata-token": t}), timeout=10).read().decode()
print("instance-id", i)
sys.exit(i != "%s")'`, id),
			fmt.Sprintf(`for i in $(seq 1 30); do getent hosts %[1]s.pouf.internal && break; sleep 5; done; getent hosts %[1]s.pouf.internal`, peer),
			fmt.Sprintf(`python3 -c 'import socket, sys, time
for _ in range(30):
    try:
        c = socket.create_connection(("%[1]s.pouf.internal", 22), timeout=5)
        print("peer banner", c.recv(64)); sys.exit(0)
    except OSError as e:
        print("retry", e); time.sleep(5)
sys.exit(1)'`, peer),
			fmt.Sprintf(`if command -v ping >/dev/null; then ping -c 3 -W 5 %[1]s.pouf.internal; else echo "ping not installed; ICMP not checked"; fi`, peer),
			`sleep 60`,
		}
		c := cfg
		c.Network, c.Overlay, c.InstanceName, c.Metadata = "overlay", overlay, name, "ec2"
		c.CaptureNetwork = true // network.pcap per run, for reproducible diagnosis
		opts := RunOptions{
			Image: info, Config: c, OutputRoot: output,
			ExpectSerial:   regexp.MustCompile("POUF_USER_DATA_READY"),
			Metadata:       ec2.Config{InstanceID: id, UserData: []byte(userData), PublicKey: userKey, RequireToken: true},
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
		if r.Network.Overlay != overlay || r.Network.InstanceName != name {
			t.Errorf("%s: network identity %q/%q", name, r.Network.Overlay, r.Network.InstanceName)
		}
		if r.Network.GuestIP == "" {
			t.Errorf("%s: no lease IP", name)
		}
	}
	if results[0] != nil && results[1] != nil {
		if results[0].Network.GuestIP == results[1].Network.GuestIP || results[0].Network.GuestMAC == results[1].Network.GuestMAC {
			t.Fatalf("leases are not distinct: %+v %+v", results[0].Network, results[1].Network)
		}
	}
}
