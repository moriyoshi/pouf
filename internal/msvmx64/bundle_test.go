package msvmx64

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeTestBundle(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{"qemu/bin", "qemu/share/qemu"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for name, content := range map[string]string{"qemu/bin/qemu-system-x86_64": "qemu", "vmbus_tcg_probe.so": "plugin", "MSVM.fd": "firmware", "MSVM-LICENSE": "notice"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0700); err != nil {
			t.Fatal(err)
		}
	}
	digest := func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
	manifest := bundleManifest{SchemaVersion: 1, Kind: "azure-x64-tcg", QEMUVersion: "11.1.3", QEMUSHA256: digest("qemu"), PluginSHA256: digest("plugin"), FirmwareSHA256: digest("firmware")}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "manifest.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestResolveBundle(t *testing.T) {
	root := makeTestBundle(t)
	got, err := resolveBundle(context.Background(), root)
	if err != nil || got.qemu != filepath.Join(root, "qemu/bin/qemu-system-x86_64") || got.firmware != filepath.Join(root, "MSVM.fd") || got.plugin != filepath.Join(root, "vmbus_tcg_probe.so") {
		t.Fatalf("resolve: %+v: %v", got, err)
	}
	for _, tc := range []struct{ name, path, replacement, want string }{
		{"changed plugin", "vmbus_tcg_probe.so", "different", "digest mismatch"},
		{"changed firmware", "MSVM.fd", "different", "digest mismatch"},
		{"changed QEMU", "qemu/bin/qemu-system-x86_64", "different", "digest mismatch"},
		{"invalid manifest", "manifest.json", `{"schema_version":2}`, "unsupported"},
		{"unknown manifest field", "manifest.json", `{"unexpected":true}`, "unknown field"},
		{"trailing manifest data", "manifest.json", `{} {}`, "trailing"},
		{"oversized manifest", "manifest.json", strings.Repeat(" ", 65537), "manifest file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := makeTestBundle(t)
			if err := os.WriteFile(filepath.Join(root, tc.path), []byte(tc.replacement), 0700); err != nil {
				t.Fatal(err)
			}
			if _, err := resolveBundle(context.Background(), root); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q, got %v", tc.want, err)
			}
		})
	}
	if err := os.Remove(filepath.Join(root, "MSVM-LICENSE")); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveBundle(context.Background(), root); err == nil || !strings.Contains(err.Error(), "notice") {
		t.Fatalf("missing notice: %v", err)
	}
	t.Run("nonexecutable QEMU", func(t *testing.T) {
		root := makeTestBundle(t)
		if err := os.Chmod(filepath.Join(root, "qemu/bin/qemu-system-x86_64"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := resolveBundle(context.Background(), root); err == nil || !strings.Contains(err.Error(), "QEMU") {
			t.Fatalf("nonexecutable QEMU: %v", err)
		}
	})
	t.Run("missing data", func(t *testing.T) {
		root := makeTestBundle(t)
		if err := os.Remove(filepath.Join(root, "qemu/share/qemu")); err != nil {
			t.Fatal(err)
		}
		if _, err := resolveBundle(context.Background(), root); err == nil || !strings.Contains(err.Error(), "data directory") {
			t.Fatalf("missing data: %v", err)
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := resolveBundle(ctx, makeTestBundle(t)); err == nil {
			t.Fatal("accepted a cancelled digest operation")
		}
	})
}

func TestBundleRejectsExplicitArtifacts(t *testing.T) {
	for _, cfg := range []Config{
		{Bundle: "bundle", Firmware: "firmware"}, {Bundle: "bundle", QEMU: "qemu"},
		{Bundle: "bundle", QEMUData: "data"}, {Bundle: "bundle", Plugin: "plugin"},
	} {
		if _, err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "bundle cannot be combined") {
			t.Fatalf("conflicting configuration: %v", err)
		}
	}
}

// QEMU loads a private copy of the plugin. Replacing the bundle file after
// the copy cannot change the loaded bytes, and a copy that no longer matches
// the manifest is rejected before QEMU starts.
func TestCopyPluginVerifiesPrivateCopy(t *testing.T) {
	ctx := context.Background()
	root := makeTestBundle(t)
	artifacts, err := resolveBundle(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	if artifacts.pluginSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte("plugin"))) || artifacts.firmwareSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte("firmware"))) {
		t.Fatalf("manifest digests not carried: %+v", artifacts)
	}
	dir := t.TempDir()
	path, digest, err := copyPlugin(ctx, artifacts.plugin, dir, artifacts.pluginSHA256)
	if err != nil || filepath.Dir(path) != dir || digest != artifacts.pluginSHA256 {
		t.Fatalf("copy: %q %q %v", path, digest, err)
	}
	if err := os.WriteFile(artifacts.plugin, []byte("replaced"), 0700); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "plugin" {
		t.Fatalf("private copy changed with the source: %q %v", data, err)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm()&0222 != 0 {
		t.Fatalf("private copy is writable: %v", err)
	}
	// The bundle was replaced after resolution: the copy no longer matches.
	if _, _, err := copyPlugin(ctx, artifacts.plugin, t.TempDir(), artifacts.pluginSHA256); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("replaced plugin accepted: %v", err)
	}
	// Explicit artifact paths have no manifest; the copy is still reported.
	if _, digest, err := copyPlugin(ctx, artifacts.plugin, t.TempDir(), ""); err != nil || digest != fmt.Sprintf("%x", sha256.Sum256([]byte("replaced"))) {
		t.Fatalf("explicit plugin: %q %v", digest, err)
	}
	if _, _, err := copyPlugin(ctx, artifacts.plugin, dir, ""); err == nil {
		t.Fatal("existing private copy was overwritten")
	}
	if _, _, err := copyPlugin(ctx, root, t.TempDir(), ""); err == nil {
		t.Fatal("directory accepted as a plugin")
	}
	empty := filepath.Join(t.TempDir(), "empty.so")
	if err := os.WriteFile(empty, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := copyPlugin(ctx, empty, t.TempDir(), ""); err == nil {
		t.Fatal("empty plugin accepted")
	}
}

// The runner digests the firmware bytes it hands to QEMU, so a firmware file
// replaced after bundle resolution is detected.
func TestFirmwareDigestMatchesManifest(t *testing.T) {
	want := fmt.Sprintf("%x", sha256.Sum256([]byte("firmware")))
	if got, err := firmwareDigest([]byte("firmware"), want); err != nil || got != want {
		t.Fatalf("matching firmware: %q %v", got, err)
	}
	if _, err := firmwareDigest([]byte("replaced"), want); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("replaced firmware accepted: %v", err)
	}
	if got, err := firmwareDigest([]byte("explicit"), ""); err != nil || got != fmt.Sprintf("%x", sha256.Sum256([]byte("explicit"))) {
		t.Fatalf("explicit firmware: %q %v", got, err)
	}
}
