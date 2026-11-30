// SPDX-License-Identifier: MIT OR Apache-2.0

package msvmx64

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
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

// fakeQEMUData is a QEMU data directory that a fake QEMU does not change, so
// the runner's post-run data check stays meaningful in fixture tests.
func fakeQEMUData(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}

// fakePlugin is a nonempty plugin file that the runner can copy.
func fakePlugin(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "plugin.so")
	if err := os.WriteFile(path, []byte("plugin"), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeDataTree(t *testing.T, root string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, "keymaps"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"bios-256k.bin": "bios", "kvmvapic.bin": "vapic", "keymaps/en-us": "keys"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("bios-256k.bin", filepath.Join(root, "bios.bin")); err != nil {
		t.Fatal(err)
	}
}

// The data directory digest is a canonical, versioned manifest: it is fixed
// for a given tree, independent of where the tree lives, and changes with any
// file, directory or link change.
func TestDigestQEMUDataManifest(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	writeDataTree(t, root)
	sum := func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
	manifest := qemuDataManifestHeader +
		fmt.Sprintf("f %s 4 \"bios-256k.bin\"\n", sum("bios")) +
		"l \"bios-256k.bin\" \"bios.bin\"\n" +
		"d \"keymaps\"\n" +
		fmt.Sprintf("f %s 4 \"keymaps/en-us\"\n", sum("keys")) +
		fmt.Sprintf("f %s 5 \"kvmvapic.bin\"\n", sum("vapic"))
	digest, entries, err := digestQEMUData(ctx, root)
	if err != nil || digest != sum(manifest) || entries != 5 {
		t.Fatalf("digest %q entries %d: %v", digest, entries, err)
	}
	if again, _, err := digestQEMUData(ctx, root); err != nil || again != digest {
		t.Fatalf("unstable digest: %q %v", again, err)
	}
	other := t.TempDir()
	writeDataTree(t, other)
	if moved, _, err := digestQEMUData(ctx, other); err != nil || moved != digest {
		t.Fatalf("digest depends on the directory location: %q %v", moved, err)
	}
	for _, tc := range []struct {
		name   string
		change func(root string) error
	}{
		{"file content", func(root string) error {
			return os.WriteFile(filepath.Join(root, "kvmvapic.bin"), []byte("VAPIC"), 0600)
		}},
		{"added file", func(root string) error {
			return os.WriteFile(filepath.Join(root, "vgabios.bin"), nil, 0600)
		}},
		{"renamed file", func(root string) error {
			return os.Rename(filepath.Join(root, "kvmvapic.bin"), filepath.Join(root, "kvmvapic.rom"))
		}},
		{"added directory", func(root string) error { return os.Mkdir(filepath.Join(root, "empty"), 0700) }},
		{"link target", func(root string) error {
			if err := os.Remove(filepath.Join(root, "bios.bin")); err != nil {
				return err
			}
			return os.Symlink("kvmvapic.bin", filepath.Join(root, "bios.bin"))
		}},
		{"link replaced by file", func(root string) error {
			if err := os.Remove(filepath.Join(root, "bios.bin")); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(root, "bios.bin"), []byte("bios"), 0600)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeDataTree(t, root)
			if err := tc.change(root); err != nil {
				t.Fatal(err)
			}
			changed, _, err := digestQEMUData(ctx, root)
			if err != nil || changed == digest {
				t.Fatalf("change not reflected: %q %v", changed, err)
			}
			if err := verifyQEMUArtifacts(ctx, &qemuExecutable{file: mustOpen(t, filepath.Join(root, "keymaps/en-us")), digest: sum("keys"), viaFD: true}, root, digest); err == nil || !strings.Contains(err.Error(), "QEMU data directory changed during the run") {
				t.Fatalf("post-run check accepted a changed data directory: %v", err)
			}
		})
	}
	if _, _, err := digestQEMUData(ctx, filepath.Join(root, "bios-256k.bin")); err == nil {
		t.Fatal("accepted a file as the data directory")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := digestQEMUData(cancelled, root); err == nil {
		t.Fatal("accepted a cancelled digest operation")
	}
}

func mustOpen(t *testing.T, path string) *os.File {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// The byte bound covers every digested file, not only the executable.
func TestDigestOpenFileBound(t *testing.T) {
	f := mustOpen(t, fakePlugin(t))
	if _, _, err := digestOpenFile(context.Background(), f, 5); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized file accepted: %v", err)
	}
	digest, size, err := digestOpenFile(context.Background(), f, 6)
	if err != nil || size != 6 || digest != fmt.Sprintf("%x", sha256.Sum256([]byte("plugin"))) {
		t.Fatalf("digest %q size %d: %v", digest, size, err)
	}
}

// The runner digests the QEMU executable it opens, compares it with the
// bundle manifest, and re-digests the same open file after the run.
func TestOpenQEMUVerifiesBundleDigest(t *testing.T) {
	ctx := context.Background()
	root := makeTestBundle(t)
	artifacts, err := resolveBundle(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	if artifacts.qemuSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte("qemu"))) {
		t.Fatalf("manifest QEMU digest not carried: %+v", artifacts)
	}
	exe, err := openQEMU(ctx, artifacts.qemu, artifacts.qemuSHA256)
	if err != nil || exe.digest != artifacts.qemuSHA256 || exe.path != artifacts.qemu {
		t.Fatalf("open: %+v: %v", exe, err)
	}
	defer exe.Close()
	if err := exe.verify(ctx); err != nil {
		t.Fatalf("unchanged executable rejected: %v", err)
	}
	// An in-place write to the opened file is reported after the run.
	if err := os.WriteFile(artifacts.qemu, []byte("QEMU"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := exe.verify(ctx); err == nil || !strings.Contains(err.Error(), "changed during the run") {
		t.Fatalf("in-place change accepted: %v", err)
	}
	// The bundle file now differs from the manifest.
	if _, err := openQEMU(ctx, artifacts.qemu, artifacts.qemuSHA256); err == nil || !strings.Contains(err.Error(), "QEMU digest mismatch") {
		t.Fatalf("replaced QEMU accepted: %v", err)
	}
	// Explicit artifact paths have no manifest; the digest is still reported.
	if explicit, err := openQEMU(ctx, artifacts.qemu, ""); err != nil || explicit.digest != fmt.Sprintf("%x", sha256.Sum256([]byte("QEMU"))) {
		t.Fatalf("explicit QEMU: %+v %v", explicit, err)
	} else {
		_ = explicit.Close()
	}
	if err := os.Chmod(artifacts.qemu, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := openQEMU(ctx, artifacts.qemu, ""); err == nil {
		t.Fatal("non-executable QEMU accepted")
	}
	if _, err := openQEMU(ctx, root, ""); err == nil {
		t.Fatal("directory accepted as QEMU")
	}
}

// A QEMU started by path must still be named by that path after the run.
func TestQEMUStartedByPathDetectsReplacement(t *testing.T) {
	ctx := context.Background()
	root := makeTestBundle(t)
	path := filepath.Join(root, "qemu/bin/qemu-system-x86_64")
	exe, err := openQEMU(ctx, path, "")
	if err != nil {
		t.Fatal(err)
	}
	defer exe.Close()
	replacement := path + ".new"
	if err := os.WriteFile(replacement, []byte("qemu"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, path); err != nil {
		t.Fatal(err)
	}
	exe.viaFD = false
	if err := exe.verify(ctx); err == nil || !strings.Contains(err.Error(), "path was replaced") {
		t.Fatalf("replaced path accepted for a path-started QEMU: %v", err)
	}
	// Started from the digested descriptor, the same rename does not affect
	// the program that ran.
	exe.viaFD = true
	if err := exe.verify(ctx); err != nil {
		t.Fatalf("descriptor-started QEMU rejected after an unrelated rename: %v", err)
	}
}

// Without a sealed memory file the plugin is copied into the run directory,
// and a noexec run directory is reported before QEMU starts.
func TestPreparePluginRunDirectoryFallback(t *testing.T) {
	ctx := context.Background()
	defer func(memory func(string) (*os.File, error), noexec func(string) bool) {
		pluginMemoryFile, pluginDirNoexec = memory, noexec
	}(pluginMemoryFile, pluginDirNoexec)
	pluginMemoryFile = func(string) (*os.File, error) { return nil, errors.New("unavailable") }
	source, want := fakePlugin(t), fmt.Sprintf("%x", sha256.Sum256([]byte("plugin")))
	dir := t.TempDir()
	pluginDirNoexec = func(string) bool { return false }
	copied, err := preparePlugin(ctx, source, dir, want)
	if err != nil || copied.location != pluginCopyRunDirectory || filepath.Dir(copied.path) != dir || copied.digest != want || copied.file != nil {
		t.Fatalf("fallback copy: %+v: %v", copied, err)
	}
	if err := copied.Close(); err != nil {
		t.Fatal(err)
	}
	pluginDirNoexec = func(string) bool { return true }
	noexec := t.TempDir()
	if _, err := preparePlugin(ctx, source, noexec, want); err == nil || !strings.Contains(err.Error(), "noexec") {
		t.Fatalf("noexec run directory accepted: %v", err)
	}
	if entries, err := os.ReadDir(noexec); err != nil || len(entries) != 0 {
		t.Fatalf("copy left in a noexec directory: %v %v", entries, err)
	}
}
