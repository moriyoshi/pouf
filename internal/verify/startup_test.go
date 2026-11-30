// SPDX-License-Identifier: MIT OR Apache-2.0

package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pouf/internal/report"
)

const startupBootID = "00000000-0000-4000-8000-000000000001"
const startupInvocationID = "0123456789abcdef0123456789abcdef"

func startupSuccess() StartupEvidence {
	return StartupEvidence{BootID: startupBootID, LoadState: "loaded", UnitFileState: "enabled", ActiveState: "active", SubState: "exited", ServiceResult: "success", InvocationID: startupInvocationID, RunnerCommand: true, RunnerPath: "/usr/bin/google_metadata_script_runner", PID: 100, StartUS: 1000000, ExitUS: 2000000, ExitCode: 1, ExitStatus: 0, JournalComplete: true, FoundScript: true, Finished: true, Successes: 1}
}
func TestStartupAssessmentRejectsServiceOnlySuccessAndStaleEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, check string
		change      func(*StartupEvidence)
		status      report.Status
		done        bool
	}{
		{"success", "script", func(*StartupEvidence) {}, report.Passed, true},
		{"script-failed-unit-succeeded", "script", func(e *StartupEvidence) { e.Successes = 0; e.Failures = []string{"startup-script exit status 7"} }, report.Failed, true},
		{"both-outcomes", "script", func(e *StartupEvidence) { e.Failures = []string{"script failed"} }, report.Failed, true},
		{"old-boot", "boot", func(e *StartupEvidence) { e.BootID = "00000000-0000-4000-8000-000000000002" }, report.Failed, true},
		{"missing-service", "service", func(e *StartupEvidence) { e.LoadState = "not-found" }, report.Unsupported, true},
		{"unsupported-adapter", "service", func(e *StartupEvidence) { e.RunnerCommand = false }, report.Unsupported, true},
		{"disabled", "service", func(e *StartupEvidence) { e.StartUS = 0; e.UnitFileState = "disabled" }, report.Failed, true},
		{"pending", "service", func(e *StartupEvidence) { e.ActiveState = "activating"; e.ExitUS = 0 }, report.Inconclusive, false},
		{"runner-failed", "service", func(e *StartupEvidence) { e.ExitStatus = 1; e.ServiceResult = "exit-code" }, report.Failed, true},
		{"truncated-journal", "script", func(e *StartupEvidence) { e.JournalComplete = false }, report.Inconclusive, false},
		{"missing-invocation", "script", func(e *StartupEvidence) { e.InvocationID = "" }, report.Inconclusive, false},
		{"no-script-result", "script", func(e *StartupEvidence) { e.Successes = 0 }, report.Inconclusive, false},
		{"no-finish", "script", func(e *StartupEvidence) { e.Finished = false }, report.Inconclusive, false},
		{"ambiguous-execution", "script", func(e *StartupEvidence) { e.Successes = 2 }, report.Inconclusive, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := startupSuccess()
			tc.change(&e)
			checks, done := assessStartup(e, startupBootID)
			if done != tc.done {
				t.Fatalf("done=%v checks=%+v", done, checks)
			}
			for _, check := range checks {
				if check.Name == "gce-startup-"+tc.check {
					if check.Status != tc.status {
						t.Fatalf("%+v", check)
					}
					return
				}
			}
			t.Fatalf("missing check: %+v", checks)
		})
	}
}

func TestNativeStartupProbeFiltersJournalEvidence(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("Python 3 is unavailable")
	}
	for _, mode := range []string{"success", "script-failure", "script-error", "modern-failure", "forged-output", "old-boot", "old-invocation", "wrong-pid", "old-record", "truncated", "inactive-invocation"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			bootFile := filepath.Join(dir, "boot-id")
			os.WriteFile(bootFile, []byte(startupBootID), 0600)
			invocation := startupInvocationID
			if mode == "inactive-invocation" {
				invocation = ""
			}
			props := fmt.Sprintf("LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nSubState=exited\nResult=success\nInvocationID=%s\nExecMainPID=100\nExecMainStartTimestampMonotonic=1000000\nExecMainExitTimestampMonotonic=2000000\nExecMainCode=1\nExecMainStatus=0\nExecStart={ path=/usr/bin/google_metadata_script_runner ; argv[]=/usr/bin/google_metadata_script_runner startup ; ignore_errors=no ; }\n", invocation)
			messages := []string{"Starting startup scripts (version 20211116.00).", "Found startup-script in metadata.", "startup-script exit status 0", "Finished running startup scripts."}
			switch mode {
			case "forged-output":
				messages[2] = "startup-script: startup-script exit status 0"
			case "script-failure":
				messages[2] = "startup-script exit status 7"
			case "script-error":
				messages[2] = "startup-script could not create script file: permission denied"
			case "modern-failure":
				messages[2] = "Script \"startup-script\" failed with error: exit status 7"
			}
			var journal strings.Builder
			for _, message := range messages {
				entry := map[string]string{"MESSAGE": message, "_BOOT_ID": strings.ReplaceAll(startupBootID, "-", ""), "_PID": "100", "_SYSTEMD_INVOCATION_ID": startupInvocationID, "__MONOTONIC_TIMESTAMP": "1500000"}
				switch mode {
				case "old-boot":
					entry["_BOOT_ID"] = strings.Repeat("a", 32)
				case "old-invocation":
					entry["_SYSTEMD_INVOCATION_ID"] = strings.Repeat("a", 32)
				case "wrong-pid":
					entry["_PID"] = "101"
				case "old-record":
					entry["__MONOTONIC_TIMESTAMP"] = "999999"
				}
				data, _ := json.Marshal(entry)
				journal.Write(data)
				journal.WriteByte('\n')
			}
			if mode == "truncated" {
				journal.WriteString(strings.Repeat("x", 600000))
			}
			for name, content := range map[string]string{"properties": props, "journal": journal.String()} {
				path := filepath.Join(dir, name)
				os.WriteFile(path, []byte(content), 0600)
				command := "systemctl"
				if name == "journal" {
					command = "journalctl"
				}
				os.WriteFile(filepath.Join(dir, command), []byte("#!/bin/sh\nexec cat "+quote(path)+"\n"), 0700)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			script := strings.ReplaceAll(startupProbe, "/proc/sys/kernel/random/boot_id", bootFile)
			cmd := exec.CommandContext(ctx, python, "-c", script)
			cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"))
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("probe: %v %s", err, output)
			}
			var e StartupEvidence
			if err := json.Unmarshal(output, &e); err != nil {
				t.Fatalf("probe decode: %v %s", err, output)
			}
			if !e.RunnerCommand || e.RunnerPath != "/usr/bin/google_metadata_script_runner" || e.PID != 100 {
				t.Fatalf("unit command evidence missing: %s", output)
			}
			switch mode {
			case "success", "inactive-invocation":
				if checks, done := assessStartup(e, startupBootID); !done || len(checks) != 3 || checks[2].Status != report.Passed {
					t.Fatalf("valid native evidence rejected: %s %+v", output, checks)
				}
			case "script-failure", "script-error", "modern-failure":
				if len(e.Failures) != 1 || e.Successes != 0 {
					t.Fatalf("script failure lost: %s", output)
				}
			case "truncated":
				if e.JournalComplete {
					t.Fatal("oversized journal accepted as complete")
				}
			default:
				if e.Successes != 0 || len(e.Failures) != 0 {
					t.Fatalf("unrelated/forwarded record accepted: %s", output)
				}
			}
		})
	}
}
