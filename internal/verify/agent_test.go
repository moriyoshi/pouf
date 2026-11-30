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

	"golang.org/x/crypto/ssh"

	"pouf/internal/provider/gce"
	"pouf/internal/report"
)

func agentSuccess() AgentEvidence {
	return AgentEvidence{BootID: startupBootID, CloudInitChecked: true, Manufacturer: "Google", Product: "Google Compute Engine", InstanceID: "1234567890123456789", LoadState: "loaded", UnitFileState: "enabled", ActiveState: "active", SubState: "running", ServiceType: "notify", ServiceResult: "success", InvocationID: startupInvocationID, PID: 100, StartUS: 1000000, AgentCommand: true, AgentProcess: true, ManagedKey: true, KeyFileComplete: true}
}
func TestAgentAssessmentRequiresIndependentNativeEvidence(t *testing.T) {
	identity, _ := gce.NewIdentity("1234567890123456789")
	for _, tc := range []struct {
		name, check string
		change      func(*AgentEvidence)
		want        report.Status
		done        bool
	}{
		{"valid", "key", func(*AgentEvidence) {}, report.Passed, true},
		{"cloud-init-ran", "cloud-init-inactive", func(e *AgentEvidence) { e.CloudInitRan = true }, report.Unsupported, true},
		{"cloud-init-unchecked", "cloud-init-inactive", func(e *AgentEvidence) { e.CloudInitChecked = false }, report.Inconclusive, true},
		{"wrong-boot", "boot", func(e *AgentEvidence) { e.BootID = "00000000-0000-4000-8000-000000000002" }, report.Failed, true},
		{"wrong-machine", "machine", func(e *AgentEvidence) { e.Product = "other" }, report.Failed, true},
		{"no-agent", "service", func(e *AgentEvidence) { e.LoadState = "not-found" }, report.Unsupported, true},
		{"manager-adapter", "service", func(e *AgentEvidence) { e.AgentCommand = false }, report.Unsupported, true},
		{"no-notify", "service", func(e *AgentEvidence) { e.ServiceType = "simple" }, report.Unsupported, true},
		{"agent-failed", "service", func(e *AgentEvidence) { e.ActiveState = "failed" }, report.Failed, true},
		{"agent-disabled", "service", func(e *AgentEvidence) { e.UnitFileState = "disabled"; e.PID = 0 }, report.Failed, true},
		{"not-ready", "service", func(e *AgentEvidence) { e.ActiveState = "activating" }, report.Inconclusive, false},
		{"wrong-process", "service", func(e *AgentEvidence) { e.AgentProcess = false }, report.Inconclusive, false},
		{"missing-invocation", "service", func(e *AgentEvidence) { e.InvocationID = "" }, report.Inconclusive, false},
		{"cached-instance", "instance", func(e *AgentEvidence) { e.InstanceID = "1234567890123456788" }, report.Failed, true},
		{"missing-instance", "instance", func(e *AgentEvidence) { e.InstanceID = "" }, report.Inconclusive, false},
		{"unmanaged-key", "key", func(e *AgentEvidence) { e.ManagedKey = false }, report.Inconclusive, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := agentSuccess()
			e.UUID = identity.UUID
			tc.change(&e)
			checks, done := assessAgent(e, identity.InstanceID, startupBootID, identity)
			if done != tc.done {
				t.Fatalf("done=%v checks=%+v", done, checks)
			}
			for _, check := range checks {
				if check.Name == "gce-agent-"+tc.check {
					if check.Status != tc.want {
						t.Fatalf("%+v", check)
					}
					return
				}
			}
			t.Fatal(checks)
		})
	}
}
func TestNativeAgentProbeSelectsIdentityAndManagedKey(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("Python 3 is unavailable")
	}
	signer, key, _ := Key()
	_, other, _ := Key()
	for _, mode := range []string{"success", "cloud-init-absent", "cloud-init-ran", "cloud-init-incomplete", "unmanaged-key", "wrong-key", "malformed-key", "invalid-id", "wrong-process", "old-version-invocation"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			for _, sub := range []string{"bin", "home/.ssh", "state"} {
				os.MkdirAll(filepath.Join(dir, sub), 0700)
			}
			unit := "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nSubState=running\nType=notify\nResult=success\nInvocationID=" + startupInvocationID + "\nMainPID=100\nExecMainStartTimestampMonotonic=1000000\nExecStart={ path=/usr/bin/google_guest_agent ; argv[]=/usr/bin/google_guest_agent ; ignore_errors=no ; }\n"
			var cloudStates strings.Builder
			units := []string{"cloud-init-local.service", "cloud-init.service", "cloud-config.service", "cloud-final.service"}
			for i, name := range units {
				if mode == "cloud-init-incomplete" && i == 3 {
					continue
				}
				load := "loaded"
				start := 0
				if mode == "cloud-init-absent" {
					load = "not-found"
				}
				if mode == "cloud-init-ran" && i == 0 {
					start = 100
				}
				fmt.Fprintf(&cloudStates, "Id=%s\nLoadState=%s\nActiveState=inactive\nExecMainStartTimestampMonotonic=%d\n\n", name, load, start)
			}
			instanceID := "1234567890123456789"
			if mode == "invalid-id" {
				instanceID = "SECRET_FROM_INVALID_STATE_FILE"
			}
			os.WriteFile(filepath.Join(dir, "state/google_instance_id"), []byte(instanceID+"\n"), 0600)
			authorized := "# Added by Google\n" + key + "\n"
			switch mode {
			case "unmanaged-key":
				authorized = "# Added by Google\n" + other + "\n" + key + "\n"
			case "wrong-key":
				authorized = "# Added by Google\n" + other + "\n"
			case "malformed-key":
				authorized = "# Added by Google\nssh-ed25519 ???\n"
			}
			os.WriteFile(filepath.Join(dir, "home/.ssh/authorized_keys"), []byte(authorized), 0600)
			config := "[Instance]\ninstance_id_dir = " + filepath.Join(dir, "state") + "\n"
			id, _ := gce.NewIdentity("1234567890123456789")
			replacements := map[string]string{
				"/proc/sys/kernel/random/boot_id":   startupBootID,
				"/sys/class/dmi/id/sys_vendor":      "Google",
				"/sys/class/dmi/id/product_name":    "Google Compute Engine",
				"/sys/class/dmi/id/product_uuid":    id.UUID,
				"/etc/default/instance_configs.cfg": config,
			}
			probe := agentProbe
			for original, content := range replacements {
				path := filepath.Join(dir, filepath.Base(original))
				os.WriteFile(path, []byte(content), 0600)
				probe = strings.ReplaceAll(probe, original, path)
			}
			homeJSON, _ := json.Marshal(filepath.Join(dir, "home"))
			probe = strings.ReplaceAll(probe, "home=pwd.getpwnam(sys.argv[1]).pw_dir", "home="+string(homeJSON))
			actual := `actual=command.group(1)`
			if mode == "wrong-process" {
				actual = `actual="/usr/bin/unrelated"`
			}
			probe = strings.ReplaceAll(probe, `actual=os.readlink("/proc/"+str(e["pid"])+"/exe")`, actual)
			entry := map[string]string{"MESSAGE": "GCE Agent Started (version test-version)", "_BOOT_ID": strings.ReplaceAll(startupBootID, "-", ""), "_PID": "100", "_SYSTEMD_INVOCATION_ID": startupInvocationID}
			if mode == "old-version-invocation" {
				entry["_SYSTEMD_INVOCATION_ID"] = strings.Repeat("a", 32)
			}
			log, _ := json.Marshal(entry)
			for name, content := range map[string]string{"agent": unit, "cloud": cloudStates.String(), "journal": string(log) + "\n"} {
				os.WriteFile(filepath.Join(dir, name), []byte(content), 0600)
			}
			systemctl := "#!/bin/sh\ncase \"$*\" in *google-guest-agent.service*) exec cat " + quote(filepath.Join(dir, "agent")) + ";; *) exec cat " + quote(filepath.Join(dir, "cloud")) + ";; esac\n"
			os.WriteFile(filepath.Join(dir, "bin/systemctl"), []byte(systemctl), 0700)
			os.WriteFile(filepath.Join(dir, "bin/journalctl"), []byte("#!/bin/sh\nexec cat "+quote(filepath.Join(dir, "journal"))+"\n"), 0700)
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, python, "-c", probe, "test-account", ssh.FingerprintSHA256(signer.PublicKey()))
			cmd.Env = append(os.Environ(), "PATH="+filepath.Join(dir, "bin")+":"+os.Getenv("PATH"))
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("probe: %v %s", err, output)
			}
			var e AgentEvidence
			if err := json.Unmarshal(output, &e); err != nil {
				t.Fatalf("probe JSON: %v %s", err, output)
			}
			if strings.Contains(string(output), key) || strings.Contains(string(output), "SECRET_FROM_INVALID_STATE_FILE") {
				t.Fatal("probe disclosed a key or unrelated file contents")
			}
			if !e.AgentCommand {
				t.Fatal("native command not recognized")
			}
			switch mode {
			case "success", "cloud-init-absent":
				if checks, done := assessAgent(e, id.InstanceID, startupBootID, id); !done || checks[len(checks)-1].Status != report.Passed {
					t.Fatalf("valid native evidence rejected: %s %+v", output, checks)
				}
			case "cloud-init-ran":
				if !e.CloudInitChecked || !e.CloudInitRan {
					t.Fatal(string(output))
				}
			case "cloud-init-incomplete":
				if e.CloudInitChecked || e.ProbeError == "" {
					t.Fatal("missing unit evidence was accepted")
				}
			case "unmanaged-key", "wrong-key", "malformed-key":
				if e.ManagedKey {
					t.Fatal("key credited to agent without matching marker and fingerprint")
				}
			case "invalid-id":
				if e.InstanceID != "" {
					t.Fatal("invalid state used as instance identity")
				}
			case "wrong-process":
				if e.AgentProcess {
					t.Fatal("unrelated process credited as agent")
				}
			case "old-version-invocation":
				if e.AgentVersion != "" {
					t.Fatal("cached journal version accepted")
				}
			}
		})
	}
}
