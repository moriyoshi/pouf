// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"pouf/internal/hyperv/netvsp"
	"pouf/internal/hyperv/storvsp"
	"pouf/internal/hyperv/vmbus"
	"pouf/internal/network"
	"pouf/internal/provider/azure"
	"pouf/internal/verify"
)

type msvmIsolatedNetworkProbe struct {
	stack              *network.Network
	service            *azure.Service
	nic                *netvsp.Device
	optical            *storvsp.Device
	opticalReads       atomic.Uint64
	mu                 sync.Mutex
	stream             *netvsp.SharedBackend
	metadataPath       string
	metadataStatus     int
	metadataAfterDHCP  atomic.Bool
	azureIMDSSuccess   atomic.Bool
	sshVerified        atomic.Bool
	sshHostFingerprint string
	sshCancel          context.CancelFunc
	sshDone            chan struct{}
}

func (p *msvmIsolatedNetworkProbe) Devices() []vmbus.AdapterDevice {
	devices := []vmbus.AdapterDevice{p.nic}
	if p.optical != nil {
		devices = append(devices, p.optical)
	}
	return devices
}
func (p *msvmIsolatedNetworkProbe) OpticalReads() uint64   { return p.opticalReads.Load() }
func (p *msvmIsolatedNetworkProbe) DHCPAcknowledged() bool { return p.stack.Snapshot().DHCPACKs > 0 }
func (p *msvmIsolatedNetworkProbe) MetadataRequested() bool {
	return p.metadataAfterDHCP.Load()
}
func (p *msvmIsolatedNetworkProbe) AzureMetadataSucceeded() bool { return p.azureIMDSSuccess.Load() }
func (p *msvmIsolatedNetworkProbe) AzureGoalStateRequested() bool {
	return p.service.Snapshot().GoalStates > 0
}
func (p *msvmIsolatedNetworkProbe) AzureReadyReported() bool { return p.service.Snapshot().Ready > 0 }
func (p *msvmIsolatedNetworkProbe) AuthenticatedSSH() bool   { return p.sshVerified.Load() }
func (p *msvmIsolatedNetworkProbe) SSHHostFingerprint() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sshHostFingerprint
}
func (p *msvmIsolatedNetworkProbe) MetadataEvidence() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.metadataAfterDHCP.Load() {
		return "none after DHCP"
	}
	return fmt.Sprintf("HTTP %s returned %d", p.metadataPath, p.metadataStatus)
}
func (p *msvmIsolatedNetworkProbe) Close() error {
	if p.sshCancel != nil {
		p.sshCancel()
		<-p.sshDone
	}
	p.mu.Lock()
	if p.stream != nil {
		_ = p.stream.Close()
	}
	p.mu.Unlock()
	p.stack.Close()
	return nil
}

func (p *msvmIsolatedNetworkProbe) verifySSH(ctx context.Context, signer ssh.Signer) {
	defer close(p.sshDone)
	reopened := false
	var expectedHostKey string
	for ctx.Err() == nil {
		fingerprint, err := p.trySSH(ctx, signer, os.Getenv("POUF_TEST_MSVM_NETWORK_REOPEN") == "1" && !reopened)
		if err == nil {
			if os.Getenv("POUF_TEST_MSVM_NETWORK_REOPEN") == "1" && !reopened {
				expectedHostKey = fingerprint
				reopened = true
				continue // Require a new SSH connection after cycling the NIC.
			}
			if reopened && fingerprint != expectedHostKey {
				fmt.Fprintln(os.Stderr, "guest SSH host key changed after network cycle")
				return
			}
			p.mu.Lock()
			p.sshHostFingerprint = fingerprint
			p.mu.Unlock()
			p.sshVerified.Store(true)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func (p *msvmIsolatedNetworkProbe) trySSH(ctx context.Context, signer ssh.Signer, reopen bool) (string, error) {
	dialCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	conn, err := p.stack.DialGuestSSH(dialCtx)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	stop := context.AfterFunc(dialCtx, func() { _ = conn.Close() })
	defer stop()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return "", err
	}
	var fingerprint string
	config := &ssh.ClientConfig{User: "pouf", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
		fingerprint = ssh.FingerprintSHA256(key)
		return nil
	}}
	connection, channels, requests, err := ssh.NewClientConn(conn, "private-guest:22", config)
	if err != nil {
		return "", err
	}
	client := ssh.NewClient(connection, channels, requests)
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer session.Close()
	if fingerprint == "" {
		return "", fmt.Errorf("missing guest host key")
	}
	if err := session.Run(`test "$(cat /var/tmp/pouf-azure-provisioned)" = ready && test -L /sys/bus/vmbus/drivers/hv_storvsc/12345678-1234-1234-1234-123456789abc && test -L /sys/bus/vmbus/drivers/hv_netvsc/fdb1d8c1-1111-2222-3333-123456789abc && test "$(findmnt -n -o SOURCE /)" = /dev/sda1 && case "$(readlink -f /sys/class/block/sda)" in *12345678-1234-1234-1234-123456789abc*) true;; *) false;; esac`); err != nil {
		return "", err
	}
	if reopen {
		cycle, err := client.NewSession()
		if err != nil {
			return "", err
		}
		defer cycle.Close()
		// The current SSH connection traverses this NIC. Both operations run
		// in one root shell, so the interface is restored before it exits.
		if output, err := cycle.CombinedOutput(`test -f /var/lib/cloud/instance/boot-finished && sudo -n sh -c 'iface=$(ls /sys/bus/vmbus/drivers/hv_netvsc/fdb1d8c1-1111-2222-3333-123456789abc/net); test -n "$iface" && ip link set "$iface" down && ip link set "$iface" up'`); err != nil {
			fmt.Fprintf(os.Stderr, "network cycle failed: %v %s\n", err, output)
			return "", err
		}
	} else if os.Getenv("POUF_TEST_MSVM_NETWORK_REOPEN") == "1" {
		metadata, err := client.NewSession()
		if err != nil {
			return "", err
		}
		defer metadata.Close()
		if output, err := metadata.CombinedOutput(`python3 -c 'import json,urllib.request; r=urllib.request.Request("http://169.254.169.254/metadata/instance?api-version=2021-02-01", headers={"Metadata":"true"}); assert json.load(urllib.request.urlopen(r, timeout=2))["compute"]["vmId"] == "12345678-1234-4234-8234-123456789abc"'`); err != nil {
			fmt.Fprintf(os.Stderr, "post-cycle metadata failed: %v %s\n", err, output)
			return "", err
		}
	}
	return fingerprint, nil
}

type msvmOpticalLease struct {
	storvsp.Backend
	reads *atomic.Uint64
}

func (l *msvmOpticalLease) ReadAt(p []byte, off int64) (int, error) {
	l.reads.Add(1)
	return l.Backend.ReadAt(p, off)
}

type msvmMetadataResponse struct {
	http.ResponseWriter
	status int
}

func (w *msvmMetadataResponse) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}
func (w *msvmMetadataResponse) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func init() {
	newMSVMNetworkProbe = func(t *testing.T) msvmNetworkProbe {
		t.Helper()
		dir, err := os.MkdirTemp("/tmp", "pouf-msvm-net-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		socket := filepath.Join(dir, "net.sock")
		cfg := azure.Config{VMID: "12345678-1234-4234-8234-123456789abc"}
		var signer ssh.Signer
		if os.Getenv("POUF_TEST_MSVM_AZURE_SSH_PROBE") == "1" {
			var public string
			var err error
			signer, public, err = verify.Key()
			if err != nil {
				t.Fatal(err)
			}
			cfg.PublicKeys = []string{public}
		}
		if os.Getenv("POUF_TEST_MSVM_AZURE_PROVISION_PROBE") == "1" {
			cfg.UserData = []byte("#cloud-config\nwrite_files:\n - path: /var/tmp/pouf-azure-provisioned\n   permissions: '0644'\n   content: ready\nruncmd:\n - [ sh, -c, 'echo POUF_AZURE_CLOUD_INIT_OK > /dev/console' ]\n")
		}
		service, err := azure.New(cfg, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		probe := &msvmIsolatedNetworkProbe{service: service}
		var stackRef atomic.Pointer[network.Network]
		metadata := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			response := &msvmMetadataResponse{ResponseWriter: w}
			service.ServeHTTP(response, r)
			if stack := stackRef.Load(); stack != nil && stack.Snapshot().DHCPACKs > 0 {
				if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/metadata/instance") && response.status == http.StatusOK {
					probe.azureIMDSSuccess.Store(true)
				}
				probe.mu.Lock()
				if !probe.metadataAfterDHCP.Load() {
					probe.metadataPath, probe.metadataStatus = r.URL.Path, response.status
					probe.metadataAfterDHCP.Store(true)
				}
				probe.mu.Unlock()
			}
		})
		stack, err := network.New(context.Background(), network.Config{SocketPath: socket, MetadataProvider: "azure", Metadata: metadata, WireServer: service.WireHandler()})
		if err != nil {
			t.Fatal(err)
		}
		id, _ := vmbus.ParseGUID("fdb1d8c1-1111-2222-3333-123456789abc")
		probe.stack = stack
		stackRef.Store(stack)
		nic, err := netvsp.NewDevice(id, [6]byte{0x52, 0x54, 0, 0x12, 0x34, 0x56}, func() (netvsp.FrameBackend, error) {
			probe.mu.Lock()
			defer probe.mu.Unlock()
			if probe.stream != nil {
				return probe.stream.Open()
			}
			conn, err := net.Dial("unix", socket)
			if err != nil {
				return nil, err
			}
			stream, err := netvsp.NewFrameStream(conn, 32)
			if err != nil {
				_ = conn.Close()
				return nil, err
			}
			probe.stream, err = netvsp.NewSharedBackend(stream)
			if err != nil {
				_ = stream.Close()
				return nil, err
			}
			return probe.stream.Open()
		})
		if err != nil {
			stack.Close()
			t.Fatal(err)
		}
		probe.nic = nic
		if os.Getenv("POUF_TEST_MSVM_AZURE_OVF_PROBE") == "1" {
			iso, err := service.WriteMedia(context.Background(), dir)
			if err != nil {
				stack.Close()
				t.Fatal(err)
			}
			id, _ := vmbus.ParseGUID("fdb1d8c2-1111-2222-3333-123456789abc")
			probe.optical, err = storvsp.NewOpticalDevice(id, "POUF-OVF", func() (storvsp.Backend, error) {
				f, err := storvsp.OpenOpticalFile(iso)
				if err != nil {
					return nil, err
				}
				return &msvmOpticalLease{Backend: f, reads: &probe.opticalReads}, nil
			})
			if err != nil {
				stack.Close()
				t.Fatal(err)
			}
		}
		if signer != nil {
			ctx, cancel := context.WithCancel(context.Background())
			probe.sshCancel, probe.sshDone = cancel, make(chan struct{})
			go probe.verifySSH(ctx, signer)
		}
		return probe
	}
}

// The guest image must run a DHCP client on the synthetic NIC. This experiment
// uses instrumented firmware and the isolated network; it does not permit
// forwarding guest traffic to the host network.
func TestKVMMSVMARM64InstrumentedNetwork(t *testing.T) {
	runMSVMNetworkProbe(t, false, false, false, false, false)
}

func TestKVMMSVMARM64InstrumentedNetworkMetadata(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_NETWORK_METADATA") != "1" {
		t.Skip("set POUF_TEST_MSVM_NETWORK_METADATA=1 with a guest that requests metadata")
	}
	runMSVMNetworkProbe(t, true, false, false, false, false)
}

func TestKVMMSVMARM64HardwareBreakpointNetworkMetadata(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_HW_PROBE") != "1" || os.Getenv("POUF_TEST_MSVM_NETWORK_METADATA") != "1" {
		t.Skip("set POUF_TEST_MSVM_HW_PROBE=1 and POUF_TEST_MSVM_NETWORK_METADATA=1")
	}
	runMSVMNetworkProbe(t, true, true, false, false, false)
}

func TestKVMMSVMARM64HardwareBreakpointAzureIMDS(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_HW_PROBE") != "1" || os.Getenv("POUF_TEST_MSVM_AZURE_IMDS") != "1" {
		t.Skip("set POUF_TEST_MSVM_HW_PROBE=1 and POUF_TEST_MSVM_AZURE_IMDS=1")
	}
	runMSVMNetworkProbe(t, false, true, true, false, false)
}

func TestKVMMSVMARM64HardwareBreakpointAzureFabric(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_HW_PROBE") != "1" || os.Getenv("POUF_TEST_MSVM_AZURE_FABRIC") != "1" {
		t.Skip("set POUF_TEST_MSVM_HW_PROBE=1 and POUF_TEST_MSVM_AZURE_FABRIC=1")
	}
	runMSVMNetworkProbe(t, false, true, false, true, false)
}

func TestKVMMSVMARM64HardwareBreakpointAzureReady(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_HW_PROBE") != "1" || os.Getenv("POUF_TEST_MSVM_AZURE_READY") != "1" {
		t.Skip("set POUF_TEST_MSVM_HW_PROBE=1 and POUF_TEST_MSVM_AZURE_READY=1")
	}
	runMSVMNetworkProbe(t, false, true, false, false, true)
}

func TestKVMMSVMARM64InstrumentedAzureOVF(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_AZURE_OVF") != "1" {
		t.Skip("set POUF_TEST_MSVM_AZURE_OVF=1 and supply xorriso")
	}
	t.Setenv("POUF_TEST_MSVM_AZURE_OVF_PROBE", "1")
	runMSVMNetworkProbe(t, false, false, false, false, false)
}

func TestKVMMSVMARM64InstrumentedAzureOVFRead(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_AZURE_OVF_READ") != "1" {
		t.Skip("set POUF_TEST_MSVM_AZURE_OVF_READ=1 with a prepared guest image")
	}
	t.Setenv("POUF_TEST_MSVM_AZURE_OVF_PROBE", "1")
	t.Setenv("POUF_TEST_MSVM_AZURE_OVF_READ_PROBE", "1")
	runMSVMNetworkProbe(t, false, false, false, false, false)
}

func TestKVMMSVMARM64InstrumentedAzureProvisioning(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_AZURE_PROVISION") != "1" {
		t.Skip("set POUF_TEST_MSVM_AZURE_PROVISION=1 with an Azure-capable cloud-init image")
	}
	t.Setenv("POUF_TEST_MSVM_AZURE_OVF_PROBE", "1")
	t.Setenv("POUF_TEST_MSVM_AZURE_PROVISION_PROBE", "1")
	runMSVMNetworkProbe(t, false, false, false, false, false)
}

func TestKVMMSVMARM64HardwareBreakpointAzureProvisioning(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_HW_PROBE") != "1" || os.Getenv("POUF_TEST_MSVM_AZURE_PROVISION") != "1" {
		t.Skip("set POUF_TEST_MSVM_HW_PROBE=1 and POUF_TEST_MSVM_AZURE_PROVISION=1")
	}
	t.Setenv("POUF_TEST_MSVM_AZURE_OVF_PROBE", "1")
	t.Setenv("POUF_TEST_MSVM_AZURE_PROVISION_PROBE", "1")
	runMSVMNetworkProbe(t, false, true, false, false, false)
}

func TestKVMMSVMARM64HardwareBreakpointAzureSSH(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_HW_PROBE") != "1" || os.Getenv("POUF_TEST_MSVM_AZURE_SSH") != "1" {
		t.Skip("set POUF_TEST_MSVM_HW_PROBE=1 and POUF_TEST_MSVM_AZURE_SSH=1")
	}
	t.Setenv("POUF_TEST_MSVM_AZURE_OVF_PROBE", "1")
	t.Setenv("POUF_TEST_MSVM_AZURE_PROVISION_PROBE", "1")
	t.Setenv("POUF_TEST_MSVM_AZURE_SSH_PROBE", "1")
	runMSVMNetworkProbe(t, false, true, false, false, false)
}

// This combines the real disposable-disk backend, OVF optical media, guest
// provisioning and authenticated SSH in a single VM run.
func TestKVMMSVMARM64PreparedAzureSSH(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_HW_PROBE") != "1" || os.Getenv("POUF_TEST_MSVM_PREPARED_AZURE_SSH") != "1" {
		t.Skip("set POUF_TEST_MSVM_HW_PROBE=1 and POUF_TEST_MSVM_PREPARED_AZURE_SSH=1")
	}
	t.Setenv("POUF_TEST_MSVM_AZURE_OVF_PROBE", "1")
	t.Setenv("POUF_TEST_MSVM_AZURE_PROVISION_PROBE", "1")
	t.Setenv("POUF_TEST_MSVM_AZURE_SSH_PROBE", "1")
	t.Setenv("POUF_TEST_MSVM_RAW_COPY_PROBE", "1")
	runMSVMNetworkProbe(t, false, true, false, false, false)
}

// Without SOURCE_FIRMWARE=1 this uses an unsafe test-only word substitution.
// With that flag, the caller supplies firmware built with the HVC #0 conduit.
func TestKVMMSVMARM64LegacySMCCCProvisioning(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_LEGACY_SMCCC_PROBE") != "1" {
		t.Skip("set POUF_TEST_MSVM_LEGACY_SMCCC_PROBE=1")
	}
	t.Setenv("POUF_TEST_MSVM_LEGACY_SMCCC", "1")
	t.Setenv("POUF_TEST_MSVM_AZURE_OVF_PROBE", "1")
	t.Setenv("POUF_TEST_MSVM_AZURE_PROVISION_PROBE", "1")
	t.Setenv("POUF_TEST_MSVM_AZURE_SSH_PROBE", "1")
	t.Setenv("POUF_TEST_MSVM_RAW_COPY_PROBE", "1")
	runMSVMNetworkProbe(t, false, false, false, false, false)
}

func TestKVMMSVMARM64StandardSMCCCProvisioning(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_STANDARD_SMCCC_PROBE") != "1" {
		t.Skip("set POUF_TEST_MSVM_STANDARD_SMCCC_PROBE=1")
	}
	t.Setenv("POUF_TEST_MSVM_STANDARD_SMCCC", "1")
	t.Setenv("POUF_TEST_MSVM_AZURE_OVF_PROBE", "1")
	t.Setenv("POUF_TEST_MSVM_AZURE_PROVISION_PROBE", "1")
	t.Setenv("POUF_TEST_MSVM_AZURE_SSH_PROBE", "1")
	t.Setenv("POUF_TEST_MSVM_RAW_COPY_PROBE", "1")
	runMSVMNetworkProbe(t, false, false, false, false, false)
}

func runMSVMNetworkProbe(t *testing.T, metadata, hardware, azureIMDS, fabric, ready bool) {
	t.Helper()
	if os.Getenv("POUF_TEST_MSVM_NETWORK") != "1" || os.Getenv("POUF_TEST_MSVM_ARM64") == "" || os.Getenv("POUF_TEST_MSVM_LINUX_IMAGE") == "" {
		t.Skip("set POUF_TEST_MSVM_NETWORK=1, POUF_TEST_MSVM_ARM64 and POUF_TEST_MSVM_LINUX_IMAGE")
	}
	verifyMSVMDiskPreserved(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKVMMSVMARM64ConfiguredFirmware$", "-test.v")
	cmd.Env = append(os.Environ(), "POUF_TEST_MSVM_CONFIG_CHILD=1", "POUF_TEST_MSVM_LEGACY_PROBE=1", "POUF_TEST_MSVM_LINUX_PROBE=1", "POUF_TEST_MSVM_NETWORK_PROBE=1")
	if metadata {
		cmd.Env = append(cmd.Env, "POUF_TEST_MSVM_NETWORK_METADATA_PROBE=1")
	}
	if hardware {
		cmd.Env = append(cmd.Env, "POUF_TEST_MSVM_HW_BREAKPOINTS=1")
	}
	if azureIMDS {
		cmd.Env = append(cmd.Env, "POUF_TEST_MSVM_AZURE_IMDS_PROBE=1")
	}
	if fabric {
		cmd.Env = append(cmd.Env, "POUF_TEST_MSVM_AZURE_FABRIC_PROBE=1")
	}
	if ready {
		cmd.Env = append(cmd.Env, "POUF_TEST_MSVM_AZURE_READY_PROBE=1")
	}
	out, err := cmd.CombinedOutput()
	if err != nil || ctx.Err() != nil {
		t.Fatalf("guest VMBus network: %v %v\n%s", err, ctx.Err(), out)
	}
	if os.Getenv("POUF_TEST_MSVM_NETWORK_REOPEN") == "1" && os.Getenv("POUF_TEST_MSVM_AZURE_SSH_PROBE") == "1" {
		t.Log("guest cycled its synthetic NIC, reconnected with the same SSH host key, and verified the IMDS VM ID")
	}
	if os.Getenv("POUF_TEST_MSVM_LEGACY_SMCCC") == "1" {
		for _, line := range strings.Split(string(out), "\n") {
			if strings.Contains(line, "legacy firmware calls through HVC #0") {
				t.Log(strings.TrimSpace(line))
			}
		}
	}
	if os.Getenv("POUF_TEST_MSVM_STANDARD_SMCCC") == "1" {
		for _, line := range strings.Split(string(out), "\n") {
			if strings.Contains(line, "standard SMCCC calls without debug breakpoints") {
				t.Log(strings.TrimSpace(line))
			}
		}
	}
	if metadata || azureIMDS || fabric || ready || os.Getenv("POUF_TEST_MSVM_AZURE_OVF_PROBE") == "1" {
		for _, line := range strings.Split(string(out), "\n") {
			if strings.Contains(line, "metadata evidence:") {
				t.Log(strings.TrimSpace(line))
				return
			}
		}
		t.Fatal("missing guest metadata evidence")
	} else {
		t.Log("isolated network sent a DHCP acknowledgement for the VMBus guest")
	}
}
