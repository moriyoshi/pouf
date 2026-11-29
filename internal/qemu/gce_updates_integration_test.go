package qemu

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"pouf/internal/image"
	"pouf/internal/provider/gce"
	"pouf/internal/report"
)

func TestGCEMetadataUpdatesIntegration(t *testing.T) {
	path := os.Getenv("POUF_CLOUD_INIT_IMAGE")
	user := os.Getenv("POUF_CLOUD_INIT_USER")
	if os.Getenv("POUF_INTEGRATION") != "1" || path == "" || user == "" {
		t.Skip("set POUF_INTEGRATION, POUF_CLOUD_INIT_IMAGE, and POUF_CLOUD_INIT_USER")
	}
	cfg := Config{Arch: runtime.GOARCH, Accel: "tcg", MemoryMiB: 1024, CPUs: 2, Profile: "gce", VerifyProvisioning: true, SSHUser: user}
	switch cfg.Arch {
	case "arm64":
		cfg.Boot = "uefi"
		cfg.FirmwareCode = "/usr/share/AAVMF/AAVMF_CODE.fd"
		cfg.FirmwareVars = "/usr/share/AAVMF/AAVMF_VARS.fd"
		for _, p := range []string{cfg.FirmwareCode, cfg.FirmwareVars} {
			if _, err := os.Stat(p); err != nil {
				t.Skip("AAVMF firmware not installed")
			}
		}
	case "amd64":
		cfg.Boot = "bios"
	default:
		t.Skip("unsupported integration ISA")
	}
	for _, binary := range []string{cfg.Binary(), "qemu-img"} {
		if _, err := exec.LookPath(binary); err != nil {
			t.Skipf("%s not installed", binary)
		}
	}
	info, err := image.Inspect(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	before, after, revision := "before", "after", "changed"
	tags := []string{"updated"}
	updated := make(chan error, 1)
	started := false
	const guestCommand = `python3 - <<'PY'
import json
from urllib.request import Request, urlopen
base = "http://metadata.google.internal/computeMetadata/v1/"
def get(path):
    with urlopen(Request(base + path, headers={"Metadata-Flavor": "Google"}), timeout=50) as response:
        return response.read(), response.headers["ETag"]
body, etag = get("instance/attributes/watch")
assert body == b"before", body
body, fresh = get("instance/attributes/watch?wait_for_change=true&last_etag=" + etag + "&timeout_sec=40")
assert body == b"after" and fresh != etag, (body, fresh, etag)
tree = json.loads(get("?recursive=true")[0])
assert tree["project"]["attributes"]["revision"] == "changed", tree["project"]
assert tree["instance"]["tags"] == ["updated"], tree["instance"]["tags"]
print("POUF_METADATA_UPDATED")
PY`
	r, err := Run(ctx, RunOptions{
		Image: info, Config: cfg, OutputRoot: t.TempDir(),
		GCEMetadata:    gce.Config{UserData: []byte("#cloud-config\npackage_update: false\npackage_upgrade: false\n"), Initial: gce.Update{InstanceAttributes: map[string]*string{"watch": &before}}},
		AssertCommands: []string{guestCommand},
		OnMetadataReady: func(socket string) {
			started = true
			go func() {
				ticker := time.NewTicker(20 * time.Millisecond)
				defer ticker.Stop()
				for {
					status, err := gce.ControlStatus(ctx, socket)
					if err != nil {
						updated <- err
						return
					}
					if status.Waiters > 0 {
						result, err := gce.SendUpdate(ctx, socket, gce.Update{
							InstanceAttributes: map[string]*string{"watch": &after},
							ProjectAttributes:  map[string]*string{"revision": &revision}, Tags: &tags,
						})
						if err == nil && (!result.Changed || result.Updates != 1) {
							err = fmt.Errorf("unexpected acknowledgement: %+v", result)
						}
						updated <- err
						return
					}
					select {
					case <-ctx.Done():
						updated <- ctx.Err()
						return
					case <-ticker.C:
					}
				}
			}()
		},
	})
	cancel()
	if started {
		if updateErr := <-updated; updateErr != nil {
			t.Errorf("host update: %v", updateErr)
		}
	}
	if err != nil || r == nil || r.Status != report.Passed {
		t.Fatalf("guest update validation: %v %+v", err, r)
	}
	if r.MetadataUpdates != 1 || r.MetadataControlSocket == "" {
		t.Fatalf("missing update evidence: %+v", r)
	}
	if _, err := os.Lstat(r.MetadataControlSocket); !os.IsNotExist(err) {
		t.Fatal("metadata control socket leaked")
	}
	data, err := os.ReadFile(filepath.Join(r.Directory, "metadata-updates.jsonl"))
	if err != nil || !strings.Contains(string(data), `"changed":true`) || strings.Contains(string(data), "watch") || strings.Contains(string(data), "after") {
		t.Fatalf("invalid or sensitive audit: %v %s", err, data)
	}
	t.Log("Real guest observed host-controlled atomic metadata changes through an ETag long poll; socket removed and input preserved")
}
