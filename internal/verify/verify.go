// SPDX-License-Identifier: MIT OR Apache-2.0

// Package verify checks guest-reported provisioning evidence over an
// authenticated connection on the private VM network.
package verify

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"pouf/internal/provider"
	"pouf/internal/report"
)

type Options struct {
	VerifyVMBusHeartbeat       bool
	ReadVMBus                  func(context.Context) (VMBusHostEvidence, error)
	GuestAgent                 bool
	VerifyStartupScript        bool
	VerifyAzureNetworkReopen   bool
	VerifyAzureAgentGoalState  bool
	VerifyAzureKVPExchange     bool
	VerifyAzureStorageIO       bool
	AzureStorageCounters       func() (uint64, uint64, uint64)
	SetAzureKVP                func(context.Context, string, string) error
	DeleteAzureKVP             func(context.Context, string) error
	EnumerateAzureKVP          func(context.Context, uint8, uint32) (string, string, error)
	GetAzureKVP                func(context.Context, uint8, string) (string, error)
	LookupAzureKVP             func(context.Context, uint8, string) (string, bool, error)
	Poweroff                   bool
	PreviousSigner             ssh.Signer
	PreviousInstanceID         string
	Reboot                     bool
	ExpectedHostKeyFingerprint string
	ExpectedBootID             string
	User                       string
	Signer                     ssh.Signer
	Dial                       func(context.Context) (net.Conn, error)
	Identity                   *provider.Identity
	InstanceID                 string
	Directory                  string
	Commands                   []string
	// OnAssertion observes command boundaries; callbacks must not block or
	// reenter verification. Index is zero-based, and done indicates completion.
	OnAssertion func(index int, done bool)
	// OnAuthenticated runs after authentication and before cloud-init polling.
	// It is used by integration diagnostics and must honor the supplied context.
	OnAuthenticated func(context.Context, *ssh.Client)
	// OnVerified runs once all provisioning checks and Commands of the final
	// boot have passed, while the SSH client is still open. When the first
	// boot is followed by a reboot (Reboot), only the post-reboot boot calls
	// it. Its outcome is recorded as the required check named OnVerifiedCheck
	// (never prefixed "reboot-"): passed for nil, inconclusive when ctx ended,
	// failed otherwise; a failure fails verification.
	OnVerified      func(context.Context, *ssh.Client) error
	OnVerifiedCheck string
}

type Evidence struct {
	ChassisAssetTag  string   `json:"chassis_asset_tag"`
	BootID           string   `json:"boot_id"`
	CurrentBoot      bool     `json:"current_boot"`
	Complete         bool     `json:"complete"`
	Datasource       string   `json:"datasource"`
	InstanceID       string   `json:"instance_id"`
	Hostname         string   `json:"hostname"`
	Product          string   `json:"product"`
	Manufacturer     string   `json:"manufacturer"`
	UUID             string   `json:"uuid"`
	CloudInitVersion string   `json:"cloud_init_version"`
	Errors           []string `json:"errors"`
}

type Result struct {
	VMBusEvidence               *VMBusEvidence
	GuestAgentEvidence          *AgentEvidence
	RebootGuestAgentEvidence    *AgentEvidence
	StartupScriptEvidence       *StartupEvidence
	RebootStartupScriptEvidence *StartupEvidence
	Boots                       []report.Boot
	RebootEvidence              *Evidence
	Checks                      []report.Check
	Evidence                    *Evidence
	HostKeyFingerprint          string
}

func Key() (ssh.Signer, string, error) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		return nil, "", err
	}
	return signer, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), nil
}

// Verify only authenticates with the generated key. It never uses an SSH agent,
// a password, host SSH configuration, or the user's private key files.
func verifyBoot(ctx context.Context, opts Options) (result Result, err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	log, err := os.OpenFile(filepath.Join(opts.Directory, "provisioning.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		result.add("provisioning-evidence", report.Inconclusive, "Cannot create provisioning log.")
		return result, err
	}
	defer log.Close()
	var lastErr error
	var client *ssh.Client
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	fmt.Fprintln(log, "Waiting for SSH public-key authentication on the private guest network.")
	for client == nil {
		client, result.HostKeyFingerprint, lastErr = connect(ctx, opts)
		if errors.Is(lastErr, ErrHostKeyChanged) {
			result.add("ssh-host-identity", report.Failed, "SSH host key changed across the reboot.")
			return result, lastErr
		}
		if errors.Is(lastErr, ErrKeyNotUsed) {
			fmt.Fprintln(log, "SSH error:", lastErr)
			result.add("ssh-key-delivery", report.Failed, "Guest SSH server accepted the login without the ephemeral public key (for example \"none\" authentication for an empty-password account); key delivery was not established.")
			return result, lastErr
		}
		if client != nil {
			break
		}
		if evidence, fingerprint := diagnoseCachedState(ctx, opts); evidence != nil {
			result.Evidence = evidence
			result.HostKeyFingerprint = fingerprint
			if err := saveEvidence(opts.Directory, evidence); err != nil {
				result.add("provisioning-evidence", report.Inconclusive, "Cannot save stale-cache evidence.")
				return result, err
			}
			result.add("cached-instance-state", report.Failed, "Completed boot retained the previous instance ID and accepts its old SSH key; fresh key delivery was not established.")
			return result, errors.New("cached image retained the previous instance identity")
		}
		select {
		case <-ctx.Done():
			fmt.Fprintln(log, "Last SSH error:", lastErr)
			result.add("ssh-key-delivery", report.Inconclusive, "SSH key authentication was not established before cancellation/deadline.")
			return result, ctx.Err()
		case <-ticker.C:
		}
	}
	defer client.Close()
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stop()
	// Registered last so it runs first, while the client is still open.
	defer func() {
		if err != nil {
			collectGuestDiagnostics(ctx, client, opts, &result)
		}
	}()
	result.add("ssh-key-delivery", report.Passed, "Authenticated using an ephemeral key supplied only through provider metadata.")
	fmt.Fprintln(log, "Authenticated host key:", result.HostKeyFingerprint)
	if opts.OnAuthenticated != nil {
		opts.OnAuthenticated(ctx, client)
	}

	var bootID string
	if opts.GuestAgent {
		var agentChecks []report.Check
		var agentErr error
		result.GuestAgentEvidence, agentChecks, agentErr = verifyAgent(ctx, client, opts)
		result.Checks = append(result.Checks, agentChecks...)
		if agentErr != nil {
			return result, agentErr
		}
		bootID = result.GuestAgentEvidence.BootID
	} else {
		for {
			stdout, stderr, probeErr := command(ctx, client, probeCommand())
			if ctx.Err() != nil {
				result.add("cloud-init", report.Inconclusive, "Cancelled before cloud-init completion was established.")
				return result, ctx.Err()
			}
			if probeErr != nil {
				fmt.Fprintln(log, "Probe error:", probeErr)
				_, _ = log.Write(stderr)
				result.add("provisioning-evidence", report.Inconclusive, "Could not read cloud-init evidence (requires python3 and root or passwordless sudo); see provisioning.log.")
				return result, fmt.Errorf("guest provisioning probe failed: %w", probeErr)
			}
			var evidence Evidence
			if err := json.Unmarshal(stdout, &evidence); err != nil {
				result.add("provisioning-evidence", report.Inconclusive, "Guest returned invalid provisioning evidence.")
				return result, fmt.Errorf("decode guest evidence: %w", err)
			}
			result.Evidence = &evidence
			if err := saveEvidence(opts.Directory, &evidence); err != nil {
				result.add("provisioning-evidence", report.Inconclusive, "Could not save provisioning evidence.")
				return result, err
			}
			if opts.ExpectedBootID != "" && evidence.BootID != opts.ExpectedBootID {
				result.add("boot-identity", report.Failed, "Guest boot ID changed unexpectedly during reboot verification.")
				return result, errors.New("unexpected guest boot identity")
			}
			if evidence.Complete && (opts.ExpectedBootID == "" || evidence.CurrentBoot) {
				result.Checks = append(result.Checks, Evaluate(evidence, opts.InstanceID, opts.Identity)...)
				for _, check := range result.Checks {
					if check.Required && check.Status != report.Passed {
						return result, errors.New("guest provisioning checks did not pass; see guest-evidence.json")
					}
				}
				break
			}
			select {
			case <-ctx.Done():
				result.add("cloud-init", report.Inconclusive, "Cloud-init did not finish before cancellation/deadline.")
				return result, ctx.Err()
			case <-ticker.C:
			}
		}
		bootID = result.Evidence.BootID
	}

	if opts.VerifyStartupScript {
		var startupChecks []report.Check
		var startupErr error
		result.StartupScriptEvidence, startupChecks, startupErr = verifyStartup(ctx, client, opts, bootID)
		result.Checks = append(result.Checks, startupChecks...)
		if startupErr != nil {
			return result, startupErr
		}
	}
	for index, cmd := range opts.Commands {
		fmt.Fprintf(log, "\nAssertion %d: %s\n", index+1, cmd)
		if opts.OnAssertion != nil {
			opts.OnAssertion(index, false)
		}
		run := runCommand(ctx, client, cmd)
		stdout, stderr, commandErr := run.stdout, run.stderr, run.err
		recordAssertion(opts.Directory, index, cmd, run)
		if opts.OnAssertion != nil {
			opts.OnAssertion(index, true)
		}
		_, _ = log.Write(stdout)
		_, _ = log.Write(stderr)
		name := fmt.Sprintf("workload-%d", index+1)
		if ctx.Err() != nil {
			result.add(name, report.Inconclusive, "Guest assertion was cancelled.")
			return result, ctx.Err()
		}
		if commandErr != nil {
			result.add(name, report.Failed, "Guest assertion failed; see provisioning.log.")
			return result, fmt.Errorf("guest assertion %d: %w", index+1, commandErr)
		}
		result.add(name, report.Passed, "Guest assertion exited successfully.")
	}
	if opts.VerifyAzureStorageIO {
		if err := verifyAzureStorageIO(ctx, client, opts); err != nil {
			status := report.Failed
			if ctx.Err() != nil {
				status = report.Inconclusive
			}
			result.add("azure-storage-io", status, "Direct root-filesystem write, sync, readback, or storage counters failed.")
			return result, err
		}
		result.add("azure-storage-io", report.Passed, "Verified direct root-filesystem write, sync and readback through the synthetic storage backend.")
	}
	if opts.VerifyAzureNetworkReopen {
		if err := verifyAzureNetworkReopen(ctx, client, opts, bootID, result.HostKeyFingerprint); err != nil {
			status := report.Failed
			if ctx.Err() != nil {
				status = report.Inconclusive
			}
			result.add("azure-network-reopen", status, "Synthetic NIC reopen or post-reopen identity check failed.")
			return result, err
		}
		result.add("azure-network-reopen", report.Passed, "Reconnected with the same SSH host key and boot ID, then fetched matching Azure metadata after cycling the synthetic NIC.")
	}
	if opts.VerifyAzureAgentGoalState {
		if err := verifyAzureAgentGoalState(ctx, client, opts); err != nil {
			status := report.Failed
			if ctx.Err() != nil {
				status = report.Inconclusive
			}
			result.add("azure-agent-goal-state", status, "Guest agent did not establish the expected legacy configuration.")
			return result, err
		}
		result.add("azure-agent-goal-state", report.Passed, "A running Azure Linux Agent stored the current instance's legacy shared configuration.")
	}
	if opts.VerifyAzureKVPExchange {
		if err := verifyAzureKVPExchange(ctx, client, opts); err != nil {
			status := report.Failed
			if ctx.Err() != nil {
				status = report.Inconclusive
			}
			result.add("azure-kvp-exchange", status, "KVP set, enumeration, guest readback, or delete failed.")
			return result, err
		}
		result.add("azure-kvp-exchange", report.Passed, "Host set, enumerated and deleted a key, verified over SSH, and read a guest automatic-pool entry.")
	}
	if opts.OnVerified != nil && !opts.Reboot {
		name := opts.OnVerifiedCheck
		if name == "" {
			name = "verified-hook"
		}
		hookErr := opts.OnVerified(ctx, client)
		switch {
		case ctx.Err() != nil:
			result.add(name, report.Inconclusive, "Cancelled while the verified session was in use.")
			return result, ctx.Err()
		case hookErr != nil:
			result.add(name, report.Failed, hookErr.Error())
			return result, fmt.Errorf("%s: %w", name, hookErr)
		}
		result.add(name, report.Passed, "The verified guest session completed without error.")
	}
	if opts.VerifyVMBusHeartbeat {
		evidence, checks, verifyErr := verifyVMBus(ctx, client, opts, bootID)
		result.VMBusEvidence = evidence
		result.Checks = append(result.Checks, checks...)
		if verifyErr != nil {
			return result, verifyErr
		}
	}
	return result, nil
}

func (r *Result) add(name string, status report.Status, detail string) {
	r.Checks = append(r.Checks, report.Check{Name: name, Status: status, Required: true, Detail: detail})
}

// Evaluate rejects stale instance state, the wrong datasource, incomplete
// stages, and both fatal and recoverable cloud-init errors.
func Evaluate(e Evidence, instanceID string, identity *provider.Identity) []report.Check {
	var checks []report.Check
	add := func(name string, status report.Status, detail string) {
		checks = append(checks, report.Check{Name: name, Status: status, Required: true, Detail: detail})
	}
	switch {
	case !e.Complete:
		add("cloud-init", report.Inconclusive, "Final cloud-init stage has not completed.")
	case len(e.Errors) > 0:
		add("cloud-init", report.Failed, "Cloud-init reported errors; see guest-evidence.json.")
	default:
		add("cloud-init", report.Passed, "All cloud-init stages completed without reported errors.")
	}
	name := ""
	if fields := strings.Fields(e.Datasource); len(fields) > 0 {
		name = strings.SplitN(fields[0], "[", 2)[0]
	}
	profile := "ec2"
	if identity != nil {
		profile = identity.Provider
	}
	expected := map[string][]string{"ec2": {"DataSourceEc2", "DataSourceEc2Local"}, "gce": {"DataSourceGCE", "DataSourceGCELocal"}, "azure": {"DataSourceAzure"}}
	selected := false
	for _, candidate := range expected[profile] {
		selected = selected || name == candidate
	}
	if selected {
		add("datasource-selected", report.Passed, "Guest selected the "+profile+" datasource.")
	} else {
		add("datasource-selected", report.Failed, "Guest did not select the "+profile+" datasource.")
	}

	if profile == "azure" {
		if strings.Contains(e.Datasource, "[seed=/dev/sr0]") {
			add("azure-provisioning-media", report.Passed, "Native Azure datasource selected the attached optical provisioning media.")
		} else {
			add("azure-provisioning-media", report.Inconclusive, "Optical OVF consumption was not established from native datasource evidence.")
		}
		if identity != nil && e.ChassisAssetTag == identity.ChassisAssetTag {
			add("azure-detection", report.Passed, "Guest reports the Azure chassis detection tag.")
		} else {
			add("azure-detection", report.Failed, "Guest chassis detection tag differs from the Azure profile.")
		}
	}
	if e.InstanceID == instanceID && instanceID != "" {
		add("instance-identity", report.Passed, "Guest instance ID matches this run's metadata.")
	} else {
		add("instance-identity", report.Failed, "Guest instance ID differs from this run; cached or incorrect provisioning state.")
	}
	if identity == nil || e.UUID == "" || e.Manufacturer == "" || ((identity.Provider == "gce" || identity.Provider == "azure") && e.Product == "") {
		add("machine-identity", report.Inconclusive, "Guest SMBIOS evidence is unavailable.")
	} else if !strings.EqualFold(e.UUID, identity.UUID) || e.Manufacturer != identity.Manufacturer || ((identity.Provider == "gce" || identity.Provider == "azure") && e.Product != identity.Product) {
		add("machine-identity", report.Failed, "Guest SMBIOS identity differs from the configured machine profile.")
	} else {
		add("machine-identity", report.Passed, "Guest SMBIOS UUID and manufacturer match this run.")
	}
	return checks
}

func connect(ctx context.Context, opts Options) (*ssh.Client, string, error) {
	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := opts.Dial(dialCtx)
	if err != nil {
		return nil, "", err
	}
	stop := context.AfterFunc(dialCtx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var fingerprint string
	// x/crypto always tries the "none" method first. Record whether the
	// public-key method was reached so that a server accepting "none" (for
	// example an empty-password account) cannot count as key delivery. The
	// public-key method is the only one offered, so success after it was
	// reached means the server accepted that method.
	var keyOffered atomic.Bool
	config := &ssh.ClientConfig{
		User: opts.User,
		Auth: []ssh.AuthMethod{ssh.PublicKeysCallback(func() ([]ssh.Signer, error) {
			keyOffered.Store(true)
			return []ssh.Signer{opts.Signer}, nil
		})},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			fingerprint = ssh.FingerprintSHA256(key)
			if opts.ExpectedHostKeyFingerprint != "" && fingerprint != opts.ExpectedHostKeyFingerprint {
				return ErrHostKeyChanged
			}
			return nil
		},
	}
	client, channels, requests, err := ssh.NewClientConn(conn, "private-guest:22", config)
	if err != nil {
		conn.Close()
		if opts.ExpectedHostKeyFingerprint != "" && fingerprint != "" && fingerprint != opts.ExpectedHostKeyFingerprint {
			return nil, "", ErrHostKeyChanged
		}
		return nil, "", err
	}
	if !keyOffered.Load() {
		_ = client.Close()
		return nil, fingerprint, ErrKeyNotUsed
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(client, channels, requests), fingerprint, nil
}

type boundedBuffer struct {
	mu        sync.Mutex
	data      bytes.Buffer
	truncated bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	size := len(p)
	remaining := 256*1024 - b.data.Len()
	if len(p) > remaining {
		p = p[:remaining]
		b.truncated = true
	}
	_, _ = b.data.Write(p)
	return size, nil
}
func (b *boundedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}
func (b *boundedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.data.Bytes()...)
}

func command(ctx context.Context, client *ssh.Client, cmd string) ([]byte, []byte, error) {
	r := runCommand(ctx, client, cmd)
	return r.stdout, r.stderr, r.err
}

func saveEvidence(dir string, e *Evidence) error {
	data, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "guest-evidence.json"), append(data, '\n'), 0600)
}

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }

func probeCommand() string {
	script := quote(probe)
	return "if [ \"$(id -u)\" -eq 0 ]; then exec python3 -c " + script + "; else exec sudo -n python3 -c " + script + "; fi"
}

// Only selected fields are returned. User data, private instance-data fields,
// authorized keys, and guest file contents are not copied into the evidence.
const probe = `import json, pathlib, socket, subprocess
def text(path):
    try:
        return pathlib.Path(path).read_text().strip()
    except FileNotFoundError:
        return ""
def load(path):
    value = text(path)
    return json.loads(value) if value else {}
status = load("/run/cloud-init/status.json")
result = load("/run/cloud-init/result.json")
status = status.get("v1", status)
result = result.get("v1", result)
errors = []
def collect(value):
    if isinstance(value, dict):
        for key, child in value.items():
            if key in ("errors", "recoverable_errors"):
                def flatten(item):
                    if isinstance(item, dict):
                        for v in item.values(): flatten(v)
                    elif isinstance(item, list):
                        for v in item: flatten(v)
                    elif item:
                        errors.append(str(item)[:4096])
                flatten(child)
            else:
                collect(child)
collect(status)
collect(result)
stages = ["init-local", "init", "modules-config", "modules-final"]
boot_epoch = next((int(line.split()[1]) for line in text("/proc/stat").splitlines() if line.startswith("btime ")), 0)
current_boot = boot_epoch > 0 and all(float(status.get(s, {}).get("start") or 0) >= boot_epoch for s in stages)
if not current_boot and boot_epoch > 0:
    # Newer cloud-init reports stage times in seconds since boot. Require all
    # completed stages to fit the current uptime and the status file's mtime
    # to agree with the final stage's boot-relative completion time. This
    # rejects ordinary stale status copied from an earlier boot.
    try:
        uptime = float(text("/proc/uptime").split()[0])
        times = [(float(status[s]["start"]), float(status[s]["finished"])) for s in stages]
        status_mtime = pathlib.Path("/run/cloud-init/status.json").stat().st_mtime
        current_boot = (all(0 <= start <= end <= uptime + 1 for start, end in times)
                        and abs(status_mtime - (boot_epoch + max(end for _, end in times))) <= 5)
    except (OSError, KeyError, TypeError, ValueError, IndexError):
        current_boot = False
complete = bool(result) and current_boot and status.get("stage") is None and all(status.get(s, {}).get("finished") for s in stages)
version = ""
if complete:
    version = subprocess.run(["cloud-init", "--version"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True).stdout.strip()[:256]
print(json.dumps({
    "complete": bool(complete),
    "current_boot": current_boot,
    "boot_id": text("/proc/sys/kernel/random/boot_id"),
    "datasource": result.get("datasource") or status.get("datasource") or "",
    "instance_id": text("/var/lib/cloud/data/instance-id"),
    "hostname": socket.gethostname(),
    "manufacturer": text("/sys/class/dmi/id/sys_vendor"),
    "product": text("/sys/class/dmi/id/product_name"),
    "chassis_asset_tag": text("/sys/class/dmi/id/chassis_asset_tag"),
    "uuid": text("/sys/class/dmi/id/product_uuid"),
    "cloud_init_version": version,
    "errors": errors[:20],
}))
`

var _ io.Writer = (*boundedBuffer)(nil)

// ExecResult is the outcome of Exec.
type ExecResult struct {
	Stdout, Stderr []byte
	// Truncated reports that an output stream exceeded its 256 KiB bound.
	Truncated bool
	// ExitStatus is the remote exit status, or -1 when the command did not
	// complete normally (connection loss, cancellation); see Err.
	ExitStatus int
	// Err is nil for exit status 0, an *ssh.ExitError for a nonzero status,
	// and the transport or context error otherwise.
	Err error
}

// Exec runs cmd on an authenticated client and returns when it finishes or
// ctx ends.
func Exec(ctx context.Context, client *ssh.Client, cmd string) ExecResult {
	run := runCommand(ctx, client, cmd)
	return ExecResult{Stdout: run.stdout, Stderr: run.stderr, Truncated: run.truncated, ExitStatus: run.exitStatus(), Err: run.err}
}
