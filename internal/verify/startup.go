// SPDX-License-Identifier: MIT OR Apache-2.0

package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"golang.org/x/crypto/ssh"

	"pouf/internal/report"
)

type StartupEvidence struct {
	BootID          string   `json:"boot_id"`
	LoadState       string   `json:"load_state"`
	UnitFileState   string   `json:"unit_file_state"`
	ActiveState     string   `json:"active_state"`
	SubState        string   `json:"sub_state"`
	ServiceResult   string   `json:"service_result"`
	InvocationID    string   `json:"invocation_id"`
	RunnerPath      string   `json:"runner_path"`
	RunnerVersion   string   `json:"runner_version"`
	RunnerCommand   bool     `json:"runner_command"`
	PID             int      `json:"pid"`
	StartUS         uint64   `json:"start_us"`
	ExitUS          uint64   `json:"exit_us"`
	ExitCode        int      `json:"exit_code"`
	ExitStatus      int      `json:"exit_status"`
	JournalComplete bool     `json:"journal_complete"`
	FoundScript     bool     `json:"found_script"`
	Finished        bool     `json:"finished"`
	Successes       int      `json:"successes"`
	Failures        []string `json:"failures"`
	ProbeError      string   `json:"probe_error,omitempty"`
}

var invocationIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// assessStartup treats the unit exit status and script result separately:
// supported native runners can return zero after a script exits nonzero.
func assessStartup(e StartupEvidence, bootID string) ([]report.Check, bool) {
	var checks []report.Check
	add := func(name string, status report.Status, detail string) {
		checks = append(checks, report.Check{Name: "gce-startup-" + name, Status: status, Detail: detail, Required: true})
	}
	if !bootIDPattern.MatchString(bootID) || e.BootID == "" || e.ProbeError != "" {
		add("evidence", report.Inconclusive, "Current-boot startup evidence is unavailable; see startup-script-evidence.json.")
		return checks, true
	}
	if e.BootID != bootID {
		add("boot", report.Failed, "Guest boot ID changed during startup-script verification.")
		return checks, true
	}
	add("boot", report.Passed, "Startup evidence belongs to the authenticated provisioning boot.")
	if e.LoadState != "loaded" {
		add("service", report.Unsupported, "google-startup-scripts.service is unavailable; the validator does not install an agent.")
		return checks, true
	}
	if !e.RunnerCommand {
		add("service", report.Unsupported, "Startup service does not use the supported direct google_metadata_script_runner startup entrypoint.")
		return checks, true
	}
	if e.StartUS == 0 && (e.UnitFileState == "disabled" || e.UnitFileState == "masked" || e.UnitFileState == "masked-runtime") {
		add("service", report.Failed, "Native startup service is disabled or masked and did not run.")
		return checks, true
	}
	if e.ActiveState == "failed" || (e.ExitUS > 0 && (e.ExitCode != 1 || e.ExitStatus != 0 || e.ServiceResult != "success")) {
		add("service", report.Failed, "Native startup service did not exit successfully.")
		return checks, true
	}
	if e.PID <= 0 || e.StartUS == 0 || e.ExitUS < e.StartUS || e.ExitUS == 0 || (e.ActiveState != "inactive" && !(e.ActiveState == "active" && e.SubState == "exited")) {
		add("service", report.Inconclusive, "Waiting for the native startup service to finish.")
		return checks, false
	}
	add("service", report.Passed, "Native startup service completed in this boot.")
	if !e.JournalComplete || !invocationIDPattern.MatchString(e.InvocationID) {
		add("script", report.Inconclusive, "Waiting for bounded journal evidence from the completed runner invocation.")
		return checks, false
	}
	if len(e.Failures) > 0 {
		add("script", report.Failed, "Native runner reported an inline startup-script failure; see startup-script-evidence.json.")
		return checks, true
	}
	if e.Successes > 1 {
		add("script", report.Inconclusive, "Runner evidence contains multiple script success records; a single execution was not established.")
		return checks, true
	}
	if !e.FoundScript || !e.Finished || e.Successes != 1 {
		add("script", report.Inconclusive, "Waiting for the runner's script discovery, exit-status, and completion records.")
		return checks, false
	}
	add("script", report.Passed, "Native runner discovered startup-script and reported exit status zero for its completed invocation.")
	return checks, true
}

func verifyStartup(ctx context.Context, client *ssh.Client, opts Options, bootID string) (*StartupEvidence, []report.Check, error) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var evidence *StartupEvidence
	var checks []report.Check
	for {
		stdout, _, err := command(ctx, client, startupProbeCommand())
		if ctx.Err() != nil {
			if len(checks) == 0 {
				checks = []report.Check{{Name: "gce-startup-evidence", Status: report.Inconclusive, Required: true, Detail: "Startup verification was canceled before evidence was available."}}
			}
			return evidence, checks, ctx.Err()
		}
		if err != nil {
			return evidence, []report.Check{{Name: "gce-startup-evidence", Status: report.Inconclusive, Required: true, Detail: "Could not read native service/journal evidence (requires systemd, journalctl, Python 3, and root or passwordless sudo)."}}, fmt.Errorf("startup probe: %w", err)
		}
		var current StartupEvidence
		if err := json.Unmarshal(stdout, &current); err != nil {
			return evidence, []report.Check{{Name: "gce-startup-evidence", Status: report.Inconclusive, Required: true, Detail: "Native startup probe returned invalid JSON."}}, err
		}
		evidence = &current
		data, _ := json.MarshalIndent(evidence, "", "  ")
		if err := os.WriteFile(filepath.Join(opts.Directory, "startup-script-evidence.json"), append(data, '\n'), 0600); err != nil {
			return evidence, []report.Check{{Name: "gce-startup-evidence", Status: report.Inconclusive, Required: true, Detail: "Could not retain startup evidence."}}, err
		}
		var done bool
		checks, done = assessStartup(current, bootID)
		if done {
			for _, check := range checks {
				if check.Required && check.Status != report.Passed {
					return evidence, checks, errors.New("native GCE startup-script verification did not pass")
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

func startupProbeCommand() string {
	return "if [ \"$(id -u)\" -eq 0 ]; then python3 -c " + quote(startupProbe) + "; else sudo -n python3 -c " + quote(startupProbe) + "; fi"
}
