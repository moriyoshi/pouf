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

	"pouf/internal/provider/azure"
	"pouf/internal/provider/ec2"
	"pouf/internal/report"
)

func TestEvaluateRejectsWrongOrStaleEvidence(t *testing.T) {
	identity, _ := ec2.NewIdentity("i-0123456789abcdef0")
	base := Evidence{Complete: true, Datasource: "DataSourceEc2Local", InstanceID: identity.InstanceID, Manufacturer: identity.Manufacturer, UUID: identity.UUID}
	cases := []struct {
		name   string
		change func(*Evidence)
		check  string
		want   report.Status
	}{
		{"valid", func(*Evidence) {}, "cloud-init", report.Passed},
		{"incomplete", func(e *Evidence) { e.Complete = false }, "cloud-init", report.Inconclusive},
		{"errors", func(e *Evidence) { e.Errors = []string{"fatal or recoverable error"} }, "cloud-init", report.Failed},
		{"wrong-datasource", func(e *Evidence) { e.Datasource = "DataSourceNoCloud" }, "datasource-selected", report.Failed},
		{"deceptive-name", func(e *Evidence) { e.Datasource = "DataSourceEc2LocalFake" }, "datasource-selected", report.Failed},
		{"legacy-repr", func(e *Evidence) { e.Datasource = "DataSourceEc2 [seed=http://169.254.169.254]" }, "datasource-selected", report.Passed},
		{"cached-state", func(e *Evidence) { e.InstanceID = "i-00000000000000000" }, "instance-identity", report.Failed},
		{"missing-dmi", func(e *Evidence) { e.UUID = "" }, "machine-identity", report.Inconclusive},
		{"wrong-dmi", func(e *Evidence) { e.UUID = "other" }, "machine-identity", report.Failed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := base
			tc.change(&e)
			for _, c := range Evaluate(e, identity.InstanceID, identity) {
				if c.Name == tc.check {
					if c.Status != tc.want {
						t.Fatalf("%s: %s != %s", c.Name, c.Status, tc.want)
					}
					return
				}
			}
			t.Fatal("check missing")
		})
	}
}

func TestKeyIsUniqueAndMatchesSigner(t *testing.T) {
	signer, key, err := Key()
	if err != nil {
		t.Fatal(err)
	}
	_, other, err := Key()
	if err != nil {
		t.Fatal(err)
	}
	public, _, _, _, err := ssh.ParseAuthorizedKey([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	if key == other || string(public.Marshal()) != string(signer.PublicKey().Marshal()) {
		t.Fatal("managed key mismatch")
	}
}

func TestNativeProbeCapturesRecoverableErrors(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	dir := t.TempDir()
	status := map[string]any{"stage": nil, "datasource": "DataSourceEc2Local"}
	for _, stage := range []string{"init-local", "init", "modules-config", "modules-final"} {
		status[stage] = map[string]any{"start": 120, "finished": 123, "errors": []string{}}
	}
	status["modules-final"] = map[string]any{"start": 120, "finished": 123, "errors": []string{}, "recoverable_errors": map[string]any{"WARN": []string{"recoverable issue"}}}
	statusJSON, _ := json.Marshal(map[string]any{"v1": status})
	resultJSON := `{"v1":{"datasource":"DataSourceEc2Local","errors":[]}}`
	replacements := map[string]string{
		"/proc/stat":                      "btime 1\n",
		"/proc/uptime":                    "130.00 0.00\n",
		"/proc/sys/kernel/random/boot_id": "00000000-0000-4000-8000-000000000001\n",
		"/run/cloud-init/status.json":     string(statusJSON),
		"/run/cloud-init/result.json":     resultJSON,
		"/var/lib/cloud/data/instance-id": "i-0123456789abcdef0\n",
		"/sys/class/dmi/id/sys_vendor":    "Amazon EC2\n",
		"/sys/class/dmi/id/product_uuid":  "ec200000-0000-4000-8000-000000000000\n",
	}
	script := probe
	for old, value := range replacements {
		path := filepath.Join(dir, filepath.Base(old))
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		script = strings.ReplaceAll(script, old, path)
	}
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "cloud-init"), []byte("#!/bin/sh\nprintf 'cloud-init test\\n'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "-c", script)
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("probe: %v %s", err, out)
	}
	var evidence Evidence
	if err := json.Unmarshal(out, &evidence); err != nil {
		t.Fatal(err)
	}
	if !evidence.Complete || !evidence.CurrentBoot || evidence.BootID == "" || evidence.Datasource != "DataSourceEc2Local" || len(evidence.Errors) != 1 || evidence.Errors[0] != "recoverable issue" || evidence.CloudInitVersion != "cloud-init test" {
		t.Fatalf("evidence: %+v", evidence)
	}
	if err := os.WriteFile(filepath.Join(dir, "stat"), []byte("btime 200\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cmd = exec.CommandContext(ctx, "python3", "-c", script)
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	out, err = cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("stale probe: %v %s", err, out)
	}
	if err := json.Unmarshal(out, &evidence); err != nil {
		t.Fatal(err)
	}
	if evidence.Complete || evidence.CurrentBoot {
		t.Fatal("previous-boot cloud-init state accepted as current")
	}

	// Cloud-init can report stage times relative to boot rather than the epoch.
	// A fresh status-file mtime ties those values to this boot; a stale one
	// must not be accepted just because its small timestamps fit the uptime.
	boot := time.Now().Unix() - 200
	statPath := filepath.Join(dir, "stat")
	if err := os.WriteFile(statPath, []byte(fmt.Sprintf("btime %d\n", boot)), 0600); err != nil {
		t.Fatal(err)
	}
	statusPath := filepath.Join(dir, "status.json")
	mtime := time.Unix(boot+123, 0)
	if err := os.Chtimes(statusPath, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	runProbe := func() Evidence {
		t.Helper()
		cmd := exec.CommandContext(ctx, "python3", "-c", script)
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("relative probe: %v %s", err, out)
		}
		var e Evidence
		if err := json.Unmarshal(out, &e); err != nil {
			t.Fatal(err)
		}
		return e
	}
	if e := runProbe(); !e.Complete || !e.CurrentBoot {
		t.Fatalf("fresh relative status rejected: %+v", e)
	}
	staleMtime := mtime.Add(-time.Minute)
	if err := os.Chtimes(statusPath, staleMtime, staleMtime); err != nil {
		t.Fatal(err)
	}
	if e := runProbe(); e.Complete || e.CurrentBoot {
		t.Fatal("stale relative status accepted")
	}

}

func TestAzureEvidenceRequiresMediaDetectionAndIdentity(t *testing.T) {
	identity, err := azure.NewIdentity("12345678-1234-4234-8234-123456789abc")
	if err != nil {
		t.Fatal(err)
	}
	base := Evidence{Complete: true, Datasource: "DataSourceAzure [seed=/dev/sr0]", InstanceID: identity.InstanceID, UUID: identity.UUID, Manufacturer: identity.Manufacturer, Product: identity.Product, ChassisAssetTag: identity.ChassisAssetTag}
	cases := []struct {
		name   string
		change func(*Evidence)
		check  string
		want   report.Status
	}{
		{"valid", func(*Evidence) {}, "azure-provisioning-media", report.Passed},
		{"wrong-source", func(e *Evidence) { e.Datasource = "DataSourceNoCloud [seed=/dev/sr0]" }, "datasource-selected", report.Failed},
		{"unproven-media", func(e *Evidence) { e.Datasource = "DataSourceAzure" }, "azure-provisioning-media", report.Inconclusive},
		{"cached-seed", func(e *Evidence) { e.Datasource = "DataSourceAzure [seed=/var/lib/waagent]" }, "azure-provisioning-media", report.Inconclusive},
		{"wrong-tag", func(e *Evidence) { e.ChassisAssetTag = "other" }, "azure-detection", report.Failed},
		{"wrong-product", func(e *Evidence) { e.Product = "other" }, "machine-identity", report.Failed},
		{"missing-product", func(e *Evidence) { e.Product = "" }, "machine-identity", report.Inconclusive},
		{"stale-identity", func(e *Evidence) { e.InstanceID = "previous-vm" }, "instance-identity", report.Failed},
		{"cloud-init-errors", func(e *Evidence) { e.Errors = []string{"failed"} }, "cloud-init", report.Failed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := base
			tc.change(&e)
			for _, c := range Evaluate(e, identity.InstanceID, identity) {
				if c.Name == tc.check {
					if c.Status != tc.want {
						t.Fatalf("%s: %s != %s", c.Name, c.Status, tc.want)
					}
					return
				}
			}
			t.Fatal("missing check")
		})
	}
}
