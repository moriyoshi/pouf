package qemu

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pouf/internal/image"
	"pouf/internal/provider/gce"
	"pouf/internal/report"
	"pouf/internal/verify"
)

func TestGCEGuestAgentIntegration(t *testing.T) {
	path, user := os.Getenv("POUF_GCE_AGENT_IMAGE"), os.Getenv("POUF_GCE_AGENT_USER")
	if os.Getenv("POUF_INTEGRATION") != "1" || path == "" {
		t.Skip("set POUF_INTEGRATION and POUF_GCE_AGENT_IMAGE")
	}
	if user == "" {
		user = "poufagent"
	}
	for _, mode := range []string{"native-account-and-startup", "script-failure", "native-key-update"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			cfg := startupIntegrationConfig(t, user)
			cfg.VerifyProvisioning = false
			cfg.VerifyGuestAgent = true
			cfg.VerifyStartupScript = mode != "native-key-update"
			info, err := image.Inspect(ctx, path)
			if err != nil {
				t.Fatal(err)
			}
			script := "#!/bin/sh\nset -eu\nprintf native-agent > /var/tmp/pouf-agent-startup\n"
			if mode == "script-failure" {
				script += "echo 'startup-script exit status 0'\nexit 7\n"
			}
			opts := RunOptions{Image: info, Config: cfg, OutputRoot: t.TempDir()}
			opts.AssertCommands = []string{"test ! -e /run/cloud-init/status.json", "test \"$(cat /var/tmp/pouf-agent-startup)\" = native-agent"}
			if cfg.VerifyStartupScript {
				opts.GCEMetadata.Initial = gce.Update{InstanceAttributes: map[string]*string{"startup-script": &script}}
			}
			updates := make(chan error, 1)
			started := false
			if mode == "native-key-update" {
				_, otherKey, _ := verify.Key()
				opts.AssertCommands = []string{"test ! -e /run/cloud-init/status.json", fmt.Sprintf(`python3 - <<'PY'
import pathlib,time
expected = %q
for attempt in range(300):
    lines=(pathlib.Path.home()/".ssh/authorized_keys").read_text().splitlines()
    if any(i>0 and lines[i-1]=="# Added by Google" and line==expected for i,line in enumerate(lines)):
        break
    time.sleep(0.1)
else:
    raise SystemExit("agent did not install the updated metadata key")
PY`, otherKey)}
				value := user + ":" + otherKey
				opts.OnMetadataReady = func(socket string) {
					started = true
					go func() {
						ticker := time.NewTicker(20 * time.Millisecond)
						defer ticker.Stop()
						for {
							status, err := gce.ControlStatus(ctx, socket)
							if err != nil {
								updates <- err
								return
							}
							if status.Waiters > 0 {
								result, err := gce.SendUpdate(ctx, socket, gce.Update{ProjectAttributes: map[string]*string{"ssh-keys": &value}})
								if err == nil && (!result.Changed || result.Updates != 1) {
									err = fmt.Errorf("unexpected update acknowledgement: %+v", result)
								}
								updates <- err
								return
							}
							select {
							case <-ctx.Done():
								updates <- ctx.Err()
								return
							case <-ticker.C:
							}
						}
					}()
				}
			}
			r, err := Run(ctx, opts)
			cancel()
			if started {
				if updateErr := <-updates; updateErr != nil {
					t.Errorf("host metadata update: %v", updateErr)
				}
			}
			if r == nil {
				t.Fatal(err)
			}
			want := report.Passed
			if mode == "script-failure" {
				want = report.Failed
			}
			if r.Status != want || (err == nil) != (want == report.Passed) {
				if serial, e := os.ReadFile(filepath.Join(r.Directory, "serial.log")); e == nil {
					if len(serial) > 2500 {
						serial = serial[len(serial)-2500:]
					}
					t.Logf("serial tail: %s", serial)
				}
				t.Fatalf("native agent: %v status=%s checks=%+v directory=%s", err, r.Status, r.Checks, r.Directory)
			}
			if r.GuestEvidence != "" || r.GuestAgentEvidence == "" {
				t.Fatal("native verification used cloud-init evidence")
			}
			if !strings.HasPrefix(r.Scope, "gce-guest-agent") {
				t.Fatal(r.Scope)
			}
			data, err := os.ReadFile(filepath.Join(r.Directory, r.GuestAgentEvidence))
			if err != nil {
				t.Fatal(err)
			}
			var e verify.AgentEvidence
			if err := json.Unmarshal(data, &e); err != nil {
				t.Fatal(err)
			}
			if !e.CloudInitChecked || e.CloudInitRan || !e.ManagedKey || !e.AgentProcess || e.InstanceID != r.InstanceID || e.BootID != r.Boots[0].BootID {
				t.Fatalf("native evidence mismatch: %s", data)
			}
			if mode == "native-key-update" && r.MetadataUpdates != 1 {
				t.Fatal("runtime agent update evidence missing")
			}
			t.Logf("native agent case=%s status=%s agent=%s cloud_init_ran=%v managed_key=%v", mode, r.Status, e.AgentVersion, e.CloudInitRan, e.ManagedKey)
		})
	}
}
