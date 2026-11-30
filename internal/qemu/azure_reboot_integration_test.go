// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pouf/internal/image"
	"pouf/internal/provider/azure"
	"pouf/internal/report"
)

// This verifies a cloud-init guest across a reboot on the Azure profile. It
// does not exercise the separate native MSVM VMBus runner.
func TestAzureRebootIntegration(t *testing.T) {
	path, user := os.Getenv("POUF_CLOUD_INIT_IMAGE"), os.Getenv("POUF_CLOUD_INIT_USER")
	binary, code, vars := os.Getenv("POUF_AZURE_NVME_QEMU"), os.Getenv("POUF_AZURE_NVME_UEFI_CODE"), os.Getenv("POUF_AZURE_NVME_UEFI_VARS")
	if os.Getenv("POUF_TEST_AZURE_REBOOT") != "1" || path == "" || user == "" || binary == "" || code == "" || vars == "" {
		t.Skip("set POUF_TEST_AZURE_REBOOT, POUF_CLOUD_INIT_IMAGE, POUF_CLOUD_INIT_USER and POUF_AZURE_NVME_QEMU/UEFI_CODE/UEFI_VARS")
	}
	info, err := image.Inspect(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	const data = "#cloud-config\npackage_update: false\npackage_upgrade: false\nwrite_files:\n  - path: /var/tmp/pouf-azure-reboot-persistent\n    content: persisted\nruncmd:\n  - [sh, -c, 'echo once >> /var/tmp/pouf-azure-instance-runs']\n"
	const workload = `test "$(cat /var/tmp/pouf-azure-reboot-persistent)" = persisted && test "$(wc -l < /var/tmp/pouf-azure-instance-runs)" = 1`
	cfg := Config{Profile: "azure", Arch: "amd64", Boot: "uefi", FirmwareCode: code, FirmwareVars: vars, QEMUBinary: binary, RootDevice: "azure-nvme", Accel: "tcg", MemoryMiB: 1024, CPUs: 2, VerifyReboot: true, SSHUser: user}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	r, err := Run(ctx, RunOptions{Image: info, OutputRoot: t.TempDir(), Config: cfg, AzureMetadata: azure.Config{UserData: []byte(data)}, AssertCommands: []string{workload}})
	if r == nil {
		t.Fatalf("missing report: %v", err)
	}
	if err != nil || r.Status != report.Passed {
		serial, _ := os.ReadFile(filepath.Join(r.Directory, "serial.log"))
		t.Fatalf("Azure reboot: %v, status %s, checks %+v\n%s", err, r.Status, r.Checks, serial[max(0, len(serial)-6000):])
	}
	if r.Scope != "azure-reboot" || len(r.Boots) != 2 || r.Boots[0].BootID == r.Boots[1].BootID || r.Boots[0].SSHHostKeyFingerprint == "" || r.Boots[0].SSHHostKeyFingerprint != r.Boots[1].SSHHostKeyFingerprint {
		t.Fatalf("incorrect reboot evidence: scope=%s boots=%+v", r.Scope, r.Boots)
	}
	required := map[string]bool{"reboot-boot-id": false, "reboot-cloud-init": false, "reboot-instance-identity": false, "reboot-azure-provisioning-media": false, "reboot-azure-detection": false, "azure-fabric-ready": false, "workload-1": false, "reboot-workload-1": false, "source-unchanged": false}
	for _, c := range r.Checks {
		if _, ok := required[c.Name]; ok && c.Required && c.Status == report.Passed {
			required[c.Name] = true
		}
	}
	for name, ok := range required {
		if !ok {
			t.Errorf("missing passing %s check", name)
		}
	}
	qmp, err := os.ReadFile(filepath.Join(r.Directory, "qmp.jsonl"))
	if err != nil || !strings.Contains(string(qmp), `"event":"RESET"`) {
		t.Fatalf("missing QMP reset: %v", err)
	}
}
