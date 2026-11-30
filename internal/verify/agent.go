// SPDX-License-Identifier: MIT OR Apache-2.0

package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"pouf/internal/provider"
	"pouf/internal/report"
)

// AgentEvidence contains only selected state, never authorized-key contents.
type AgentEvidence struct {
	BootID           string `json:"boot_id"`
	Hostname         string `json:"hostname"`
	Manufacturer     string `json:"manufacturer"`
	Product          string `json:"product"`
	UUID             string `json:"uuid"`
	InstanceID       string `json:"instance_id"`
	InstanceIDPath   string `json:"instance_id_path"`
	CloudInitChecked bool   `json:"cloud_init_checked"`
	CloudInitRan     bool   `json:"cloud_init_ran"`
	LoadState        string `json:"load_state"`
	UnitFileState    string `json:"unit_file_state"`
	ActiveState      string `json:"active_state"`
	SubState         string `json:"sub_state"`
	ServiceType      string `json:"service_type"`
	ServiceResult    string `json:"service_result"`
	InvocationID     string `json:"invocation_id"`
	PID              int    `json:"pid"`
	StartUS          uint64 `json:"start_us"`
	AgentCommand     bool   `json:"agent_command"`
	AgentProcess     bool   `json:"agent_process"`
	AgentVersion     string `json:"agent_version"`
	ManagedKey       bool   `json:"managed_key"`
	KeyFileComplete  bool   `json:"key_file_complete"`
	ProbeError       string `json:"probe_error,omitempty"`
}

func assessAgent(e AgentEvidence, expectedID, bootID string, identity *provider.Identity) ([]report.Check, bool) {
	var checks []report.Check
	add := func(name string, status report.Status, detail string) {
		checks = append(checks, report.Check{Name: "gce-agent-" + name, Status: status, Required: true, Detail: detail})
	}
	if e.ProbeError != "" || !bootIDPattern.MatchString(e.BootID) {
		add("evidence", report.Inconclusive, "Native guest-agent evidence is unavailable; see guest-agent-evidence.json.")
		return checks, true
	}
	if bootID != "" && e.BootID != bootID {
		add("boot", report.Failed, "Guest rebooted during guest-agent verification.")
		return checks, true
	}
	add("boot", report.Passed, "Native evidence belongs to the authenticated boot.")
	if !e.CloudInitChecked {
		add("cloud-init-inactive", report.Inconclusive, "Could not establish the state of every cloud-init unit in this boot.")
		return checks, true
	}
	if e.CloudInitRan {
		add("cloud-init-inactive", report.Unsupported, "Cloud-init ran in this boot; this scope requires the independent guest-agent provisioning path.")
		return checks, true
	}
	add("cloud-init-inactive", report.Passed, "Cloud-init units have not executed in this boot; cached cloud-init files are not used.")
	if identity == nil || identity.Provider != "gce" || e.UUID == "" || e.Product == "" || e.Manufacturer == "" {
		add("machine", report.Inconclusive, "GCE machine identity evidence is unavailable.")
		return checks, true
	}
	if !strings.EqualFold(e.UUID, identity.UUID) || e.Product != identity.Product || e.Manufacturer != identity.Manufacturer {
		add("machine", report.Failed, "Native guest machine identity differs from this run's GCE profile.")
		return checks, true
	}
	add("machine", report.Passed, "Guest SMBIOS manufacturer, product and UUID match this GCE run.")
	if e.LoadState != "loaded" || !e.AgentCommand || e.ServiceType != "notify" {
		add("service", report.Unsupported, "Requires a direct google_guest_agent in google-guest-agent.service with notify readiness.")
		return checks, true
	}
	if e.ActiveState == "failed" || ((e.UnitFileState == "disabled" || e.UnitFileState == "masked" || e.UnitFileState == "masked-runtime") && e.PID == 0) {
		add("service", report.Failed, "Guest-agent service failed or was disabled without executing.")
		return checks, true
	}
	if e.ActiveState != "active" || e.SubState != "running" || e.ServiceResult != "success" || e.PID <= 0 || e.StartUS == 0 || !e.AgentProcess || !invocationIDPattern.MatchString(e.InvocationID) {
		add("service", report.Inconclusive, "Waiting for the native process and notify-ready service invocation.")
		return checks, false
	}
	add("service", report.Passed, "Direct native process is running in a notify-ready service invocation.")
	if e.InstanceID == "" {
		add("instance", report.Inconclusive, "Waiting for the native agent's recorded instance ID.")
		return checks, false
	}
	if e.InstanceID != expectedID || expectedID == "" {
		add("instance", report.Failed, "Native agent retained a different instance ID from the current metadata.")
		return checks, true
	}
	add("instance", report.Passed, "The agent's instance ID matches this run's metadata.")
	if !e.ManagedKey {
		add("key", report.Inconclusive, "Waiting for the authenticated ephemeral key under the agent's Google-managed key marker.")
		return checks, false
	}
	add("key", report.Passed, "The authenticated metadata key is recorded as Google-managed in the selected account.")
	return checks, true
}

func verifyAgent(ctx context.Context, client *ssh.Client, opts Options) (*AgentEvidence, []report.Check, error) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var evidence *AgentEvidence
	var checks []report.Check
	bootID := opts.ExpectedBootID
	for {
		data, _, err := command(ctx, client, agentProbeCommand(opts))
		if ctx.Err() != nil {
			if len(checks) == 0 {
				checks = []report.Check{{Name: "gce-agent-evidence", Status: report.Inconclusive, Required: true, Detail: "Guest-agent verification was canceled before evidence was available."}}
			}
			return evidence, checks, ctx.Err()
		}
		if err != nil {
			return evidence, []report.Check{{Name: "gce-agent-evidence", Status: report.Inconclusive, Required: true, Detail: "Could not read native agent evidence; Python 3, systemd and root or passwordless sudo are required."}}, fmt.Errorf("native guest-agent probe: %w", err)
		}
		var current AgentEvidence
		if err := json.Unmarshal(data, &current); err != nil {
			return evidence, []report.Check{{Name: "gce-agent-evidence", Status: report.Inconclusive, Required: true, Detail: "Native agent probe returned invalid evidence."}}, err
		}
		evidence = &current
		encoded, _ := json.MarshalIndent(evidence, "", "  ")
		if err := os.WriteFile(filepath.Join(opts.Directory, "guest-agent-evidence.json"), append(encoded, '\n'), 0600); err != nil {
			return evidence, []report.Check{{Name: "gce-agent-evidence", Status: report.Inconclusive, Required: true, Detail: "Could not retain native agent evidence."}}, err
		}
		if bootID == "" && bootIDPattern.MatchString(current.BootID) {
			bootID = current.BootID
		}
		var done bool
		checks, done = assessAgent(current, opts.InstanceID, bootID, opts.Identity)
		if done {
			for _, check := range checks {
				if check.Required && check.Status != report.Passed {
					return evidence, checks, errors.New("native GCE guest-agent verification did not pass")
				}
			}
			return evidence, checks, nil
		}
		select {
		case <-ctx.Done():
			return evidence, checks, ctx.Err()
		case <-ticker.C:
		}
	}
}
func agentProbeCommand(opts Options) string {
	args := quote(agentProbe) + " " + quote(opts.User) + " " + quote(ssh.FingerprintSHA256(opts.Signer.PublicKey()))
	return "if [ \"$(id -u)\" -eq 0 ]; then exec python3 -c " + args + "; else exec sudo -n python3 -c " + args + "; fi"
}
