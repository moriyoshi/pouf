package msvmx64

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"pouf/internal/image"
)

type bundleManifest struct {
	SchemaVersion  int    `json:"schema_version"`
	Kind           string `json:"kind"`
	QEMUVersion    string `json:"qemu_version"`
	QEMUSHA256     string `json:"qemu_sha256"`
	PluginSHA256   string `json:"plugin_sha256"`
	FirmwareSHA256 string `json:"firmware_sha256"`
}

// bundleArtifacts also carries the manifest digests. The runner compares the
// firmware bytes it reads and the private plugin copy it passes to QEMU with
// them, so a file replaced after resolution is still detected.
type bundleArtifacts struct {
	firmware, qemu, data, plugin string
	firmwareSHA256, pluginSHA256 string
}

// resolveBundle validates the fixed bundle layout and detects accidental
// mixing or replacement of the executable, plugin and firmware. The manifest
// is not a signature and does not authenticate an untrusted bundle.
func resolveBundle(ctx context.Context, root string) (bundleArtifacts, error) {
	var result bundleArtifacts
	root, err := filepath.Abs(root)
	if err != nil {
		return result, err
	}
	f, err := os.Open(filepath.Join(root, "manifest.json"))
	if err != nil {
		return result, fmt.Errorf("Azure x64 bundle manifest: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > 65536 {
		return result, fmt.Errorf("invalid Azure x64 bundle manifest file")
	}
	decoder := json.NewDecoder(io.LimitReader(f, 65536))
	decoder.DisallowUnknownFields()
	var manifest bundleManifest
	if err := decoder.Decode(&manifest); err != nil {
		return result, fmt.Errorf("Azure x64 bundle manifest: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return result, fmt.Errorf("Azure x64 bundle manifest has trailing data")
	}
	if manifest.SchemaVersion != 1 || manifest.Kind != "azure-x64-tcg" || manifest.QEMUVersion != "11.1.3" {
		return result, fmt.Errorf("unsupported Azure x64 bundle manifest")
	}
	result = bundleArtifacts{
		firmware: filepath.Join(root, "MSVM.fd"),
		qemu:     filepath.Join(root, "qemu", "bin", "qemu-system-x86_64"),
		data:     filepath.Join(root, "qemu", "share", "qemu"),
		plugin:   filepath.Join(root, "vmbus_tcg_probe.so"),

		firmwareSHA256: manifest.FirmwareSHA256,
		pluginSHA256:   manifest.PluginSHA256,
	}
	for _, entry := range []struct {
		name, path, digest string
		executable         bool
	}{
		{"QEMU", result.qemu, manifest.QEMUSHA256, true},
		{"VMBus plugin", result.plugin, manifest.PluginSHA256, false},
		{"firmware", result.firmware, manifest.FirmwareSHA256, false},
	} {
		st, err := os.Lstat(entry.path)
		if err != nil || !st.Mode().IsRegular() || st.Size() == 0 || entry.executable && st.Mode().Perm()&0111 == 0 {
			return bundleArtifacts{}, fmt.Errorf("invalid Azure x64 bundle %s", entry.name)
		}
		got, err := image.Digest(ctx, entry.path)
		if err != nil {
			return bundleArtifacts{}, fmt.Errorf("read Azure x64 bundle %s: %w", entry.name, err)
		}
		if len(entry.digest) != 64 || got != entry.digest {
			return bundleArtifacts{}, fmt.Errorf("Azure x64 bundle %s digest mismatch", entry.name)
		}
	}
	if st, err := os.Stat(result.data); err != nil || !st.IsDir() {
		return bundleArtifacts{}, fmt.Errorf("invalid Azure x64 bundle QEMU data directory")
	}
	if st, err := os.Lstat(filepath.Join(root, "MSVM-LICENSE")); err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
		return bundleArtifacts{}, fmt.Errorf("missing Azure x64 firmware notice")
	}
	return result, nil
}

// maxPluginSize bounds the private plugin copy; the pinned plugin is a few MiB.
const maxPluginSize = 256 << 20

// copyPlugin copies the plugin into the private run directory and digests the
// copy. QEMU then loads the copy, which closes the window between the bundle
// check and QEMU's dlopen. A nonempty want must match the copy's digest. Like
// the manifest, this detects accidental mixing; it does not authenticate.
func copyPlugin(ctx context.Context, source, dir, want string) (path, digest string, err error) {
	in, err := os.Open(source)
	if err != nil {
		return "", "", fmt.Errorf("open VMBus plugin: %w", err)
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		return "", "", err
	}
	if !st.Mode().IsRegular() || st.Size() == 0 || st.Size() > maxPluginSize {
		return "", "", fmt.Errorf("VMBus plugin must be a nonempty regular file of at most %d bytes", maxPluginSize)
	}
	path = filepath.Join(dir, "vmbus_tcg_probe.so")
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", "", fmt.Errorf("create private VMBus plugin: %w", err)
	}
	n, copyErr := io.Copy(out, io.LimitReader(in, maxPluginSize+1))
	if err := errors.Join(copyErr, out.Close()); err != nil {
		return "", "", fmt.Errorf("copy VMBus plugin: %w", err)
	}
	if n == 0 || n > maxPluginSize {
		return "", "", fmt.Errorf("VMBus plugin changed size while it was copied")
	}
	if err := os.Chmod(path, 0500); err != nil {
		return "", "", err
	}
	digest, err = image.Digest(ctx, path)
	if err != nil {
		return "", "", fmt.Errorf("digest private VMBus plugin: %w", err)
	}
	if want != "" && digest != want {
		return "", "", fmt.Errorf("Azure x64 bundle VMBus plugin digest mismatch")
	}
	return path, digest, nil
}

// firmwareDigest digests the firmware bytes that the runner writes to its
// private directory for QEMU. A nonempty want is the bundle manifest digest.
func firmwareDigest(firmware []byte, want string) (string, error) {
	digest := fmt.Sprintf("%x", sha256.Sum256(firmware))
	if want != "" && digest != want {
		return digest, fmt.Errorf("Azure x64 bundle firmware digest mismatch")
	}
	return digest, nil
}
