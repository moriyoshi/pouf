// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"pouf/internal/image"
	"pouf/internal/report"
)

// Explicit derivative fixture: enable the already-installed direct agent and
// disable cloud-init for subsequent boots, preserving the source image.
func TestPrepareGCEAgentFixture(t *testing.T) {
	if os.Getenv("POUF_PREPARE_GCE_AGENT") != "1" {
		t.Skip("explicit guest-agent fixture preparation is disabled")
	}
	base, user, output := os.Getenv("POUF_GCE_STARTUP_IMAGE"), os.Getenv("POUF_CLOUD_INIT_USER"), os.Getenv("POUF_GCE_AGENT_FIXTURE_OUTPUT")
	if base == "" || user == "" || output == "" {
		t.Fatal("set startup fixture, bootstrap user, and agent fixture output")
	}
	if _, err := os.Lstat(output); !os.IsNotExist(err) {
		t.Fatal("fixture output must not exist")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	info, err := image.Inspect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	const prepare = `sudo -n /bin/sh <<'POUF_AGENT_FIXTURE'
set -eu
touch /etc/cloud/cloud-init.disabled
cat > /etc/default/instance_configs.cfg <<'CFG'
[Accounts]
groups = adm,video
[Daemons]
accounts_daemon = true
clock_skew_daemon = false
network_daemon = false
[InstanceSetup]
network_enabled = true
set_host_keys = true
set_boto_config = false
optimize_local_ssd = false
set_multiqueue = false
[NetworkInterfaces]
setup = false
ip_forwarding = false
[IpForwarding]
ip_aliases = false
target_instance_ips = false
CFG
rm -f /etc/google_instance_id
systemctl enable google-guest-agent.service
systemctl disable google-shutdown-scripts.service
POUF_AGENT_FIXTURE`
	r, err := Run(ctx, RunOptions{Image: info, Config: startupIntegrationConfig(t, user), OutputRoot: filepath.Join(filepath.Dir(output), "pouf-gce-agent-fixture-runs"), poweroffAfterVerify: true, AssertCommands: []string{prepare, "systemctl is-enabled google-guest-agent.service >/dev/null", "test -e /etc/cloud/cloud-init.disabled"}})
	if err != nil || r == nil || r.Status != report.Passed {
		t.Fatalf("agent fixture preparation: %v %+v", err, r)
	}
	captured, err := image.Flatten(ctx, filepath.Join(r.Directory, "overlay.qcow2"), output)
	if err != nil {
		t.Fatal(err)
	}
	manifest, _ := json.MarshalIndent(map[string]any{"source": info, "fixture": captured, "preparation_report": filepath.Join(r.Directory, "report.json"), "cloud_init": "disabled", "guest_agent": "direct daemon enabled; account manager and instance setup enabled; network and clock managers disabled"}, "", "  ")
	if err := os.WriteFile(output+".json", manifest, 0600); err != nil {
		t.Fatal(err)
	}
	t.Logf("Prepared agent-only fixture: %s", output)
}
