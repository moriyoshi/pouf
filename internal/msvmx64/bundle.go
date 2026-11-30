// SPDX-License-Identifier: MIT OR Apache-2.0

package msvmx64

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"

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
// firmware bytes it reads, the private plugin copy it passes to QEMU and the
// QEMU executable it opens for execution with them, so a file replaced after
// resolution is still detected.
type bundleArtifacts struct {
	firmware, qemu, data, plugin             string
	firmwareSHA256, pluginSHA256, qemuSHA256 string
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
		qemuSHA256:     manifest.QEMUSHA256,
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

// QEMU inherits the opened executable and a sealed plugin copy at these fixed
// descriptor numbers, so their /proc/self/fd paths are known before the
// command line is built.
const (
	qemuExecutableFD = 3
	pluginCopyFD     = 4
)

// Plugin copy locations recorded in the result.
const (
	pluginCopySealedMemory = "sealed-memfd"
	pluginCopyRunDirectory = "run-directory"
)

// pluginCopy is the private plugin image QEMU loads.
type pluginCopy struct {
	file     *os.File // sealed in-memory copy inherited at pluginCopyFD; nil for a file copy
	path     string   // the path QEMU loads
	digest   string
	location string
}

func (p *pluginCopy) Close() error {
	if p == nil || p.file == nil {
		return nil
	}
	return p.file.Close()
}

// Tests replace these to exercise the run-directory fallback.
var (
	pluginMemoryFile = newSealableFile
	pluginDirNoexec  = dirNoexec
)

// preparePlugin makes the private plugin copy that QEMU loads. On Linux the
// copy is a sealed anonymous memory file that QEMU opens through its inherited
// descriptor: it does not depend on TMPDIR's mount options, and the seals stop
// even the runner's own user from changing it after it is digested. Where that
// is unavailable, the copy is made in the private run directory as before,
// and a noexec run directory is reported instead of failing later in QEMU.
// A nonempty want must match the copy's digest.
func preparePlugin(ctx context.Context, source, dir, want string) (*pluginCopy, error) {
	in, err := os.Open(source)
	if err != nil {
		return nil, fmt.Errorf("open VMBus plugin: %w", err)
	}
	defer in.Close()
	st, err := in.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() == 0 || st.Size() > maxPluginSize {
		return nil, fmt.Errorf("VMBus plugin must be a nonempty regular file of at most %d bytes", maxPluginSize)
	}
	if out, memErr := pluginMemoryFile("pouf-vmbus-plugin"); memErr == nil {
		if !procFDUsable(out) {
			_ = out.Close()
		} else {
			copied, copyErr := sealedPluginCopy(ctx, in, out, want)
			if copyErr != nil {
				return nil, errors.Join(copyErr, out.Close())
			}
			return copied, nil
		}
	}
	if pluginDirNoexec(dir) {
		return nil, fmt.Errorf("the private VMBus plugin copy in %s cannot be loaded from a noexec file system; set TMPDIR to a directory that allows execution", dir)
	}
	path, digest, err := copyPlugin(ctx, source, dir, want)
	if err != nil {
		return nil, err
	}
	return &pluginCopy{path: path, digest: digest, location: pluginCopyRunDirectory}, nil
}

func sealedPluginCopy(ctx context.Context, in, out *os.File, want string) (*pluginCopy, error) {
	n, err := io.Copy(out, io.LimitReader(in, maxPluginSize+1))
	if err != nil {
		return nil, fmt.Errorf("copy VMBus plugin: %w", err)
	}
	if n == 0 || n > maxPluginSize {
		return nil, fmt.Errorf("VMBus plugin changed size while it was copied")
	}
	// A memory file created with exec permission sealed off rejects 0500;
	// it remains loadable because the plugin is mapped, not executed.
	if err := out.Chmod(0500); err != nil {
		if err := out.Chmod(0400); err != nil {
			return nil, err
		}
	}
	if err := sealFile(out); err != nil {
		return nil, fmt.Errorf("seal private VMBus plugin: %w", err)
	}
	digest, size, err := digestOpenFile(ctx, out, maxPluginSize)
	if err != nil {
		return nil, fmt.Errorf("digest private VMBus plugin: %w", err)
	}
	if size != n {
		return nil, fmt.Errorf("private VMBus plugin changed size after it was sealed")
	}
	if want != "" && digest != want {
		return nil, fmt.Errorf("Azure x64 bundle VMBus plugin digest mismatch")
	}
	return &pluginCopy{file: out, path: inheritedFDPath(pluginCopyFD), digest: digest, location: pluginCopySealedMemory}, nil
}

// maxQEMUSize bounds the executable digest; an unstripped QEMU is a few
// hundred MiB.
const maxQEMUSize = 2 << 30

// qemuExecutable is the opened QEMU executable. The runner digests the open
// file and, on Linux, executes the same file through its inherited
// descriptor, so replacing or renaming the path after the check cannot change
// the program that runs. An in-place write between the digest and exec is not
// prevented; the post-run check re-digests the same open file and reports it
// if it persisted. Copying the executable would close that window too, but
// would cost a large private copy per run and break QEMU's lookup of files
// relative to its own location.
type qemuExecutable struct {
	file   *os.File
	path   string // argv[0], and the execution path when the descriptor cannot be used
	digest string
	viaFD  bool
}

// openQEMU opens and digests the QEMU executable. A nonempty want is the
// bundle manifest digest.
func openQEMU(ctx context.Context, path, want string) (*qemuExecutable, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open QEMU: %w", err)
	}
	st, err := f.Stat()
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	if !st.Mode().IsRegular() || st.Size() == 0 || st.Size() > maxQEMUSize || st.Mode().Perm()&0111 == 0 {
		return nil, errors.Join(fmt.Errorf("QEMU must be a nonempty executable regular file of at most %d bytes", int64(maxQEMUSize)), f.Close())
	}
	digest, _, err := digestOpenFile(ctx, f, maxQEMUSize)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("digest QEMU: %w", err), f.Close())
	}
	if want != "" && digest != want {
		return nil, errors.Join(fmt.Errorf("Azure x64 bundle QEMU digest mismatch"), f.Close())
	}
	return &qemuExecutable{file: f, path: path, digest: digest, viaFD: procFDUsable(f)}, nil
}

func (q *qemuExecutable) Close() error { return q.file.Close() }

// executedFrom names what the result's qemu_sha256 describes.
func (q *qemuExecutable) executedFrom() string {
	if q.viaFD {
		return "digested-descriptor"
	}
	return "path"
}

// verify re-digests the opened executable after QEMU exits. When QEMU was
// started by path, the path must also still name the digested file.
func (q *qemuExecutable) verify(ctx context.Context) error {
	digest, _, err := digestOpenFile(ctx, q.file, maxQEMUSize)
	if err != nil {
		return fmt.Errorf("re-digest QEMU: %w", err)
	}
	if digest != q.digest {
		return errors.New("QEMU executable changed during the run")
	}
	if !q.viaFD {
		opened, openedErr := q.file.Stat()
		current, currentErr := os.Stat(q.path)
		if openedErr != nil || currentErr != nil || !os.SameFile(opened, current) {
			return errors.New("QEMU executable path was replaced during the run")
		}
	}
	return nil
}

// attachQEMUFiles makes cmd inherit the executable at qemuExecutableFD and a
// sealed plugin copy at pluginCopyFD, and starts the inherited executable
// when the platform allows it. argv[0] keeps the original path.
func attachQEMUFiles(cmd *exec.Cmd, q *qemuExecutable, plugin *pluginCopy) {
	cmd.ExtraFiles = []*os.File{q.file}
	if q.viaFD {
		cmd.Path = inheritedFDPath(qemuExecutableFD)
	}
	if plugin != nil && plugin.file != nil {
		cmd.ExtraFiles = append(cmd.ExtraFiles, plugin.file)
	}
}

// digestOpenFile digests f from offset zero without moving its file offset.
func digestOpenFile(ctx context.Context, f *os.File, limit int64) (string, int64, error) {
	h := sha256.New()
	buf := make([]byte, 1<<20)
	var offset int64
	for {
		if err := ctx.Err(); err != nil {
			return "", 0, err
		}
		n, err := f.ReadAt(buf, offset)
		if n > 0 {
			_, _ = h.Write(buf[:n])
			offset += int64(n)
			if offset > limit {
				return "", 0, fmt.Errorf("file exceeds %d bytes", limit)
			}
		}
		if err == io.EOF {
			return hex.EncodeToString(h.Sum(nil)), offset, nil
		}
		if err != nil {
			return "", 0, err
		}
	}
}

// QEMU data directory manifest bounds. The bundle's directory is QEMU's
// pc-bios tree, a few hundred files and well under 256 MiB.
const (
	maxQEMUDataEntries = 16384
	maxQEMUDataBytes   = 2 << 30
)

// qemuDataManifestHeader versions the canonical data directory manifest.
const qemuDataManifestHeader = "pouf-qemu-data-manifest-v1\n"

// digestQEMUData digests a canonical manifest of the directory QEMU receives
// with -L, which is where it loads its BIOS and option ROMs. The tree is
// walked in lexical order without following symbolic links. Each directory,
// regular file (with its size and SHA-256) and symbolic link (with its
// target text) is one line, and paths are relative, slash-separated and
// quoted, so the digest depends only on the tree's content. Content reached
// through a symbolic link is not covered, and other file types are rejected.
// QEMU still opens these files by path; the post-run check detects a change
// that persists, not one that was reverted before QEMU exited.
func digestQEMUData(ctx context.Context, root string) (digest string, entries int, err error) {
	st, err := os.Stat(root)
	if err != nil || !st.IsDir() {
		return "", 0, fmt.Errorf("QEMU data path must be a directory")
	}
	manifest := sha256.New()
	_, _ = io.WriteString(manifest, qemuDataManifestHeader)
	var total int64
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if path == root {
			return nil
		}
		entries++
		if entries > maxQEMUDataEntries {
			return fmt.Errorf("QEMU data directory has more than %d entries", maxQEMUDataEntries)
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		name := strconv.Quote(filepath.ToSlash(rel))
		switch {
		case d.IsDir():
			_, _ = fmt.Fprintf(manifest, "d %s\n", name)
		case d.Type()&fs.ModeSymlink != 0:
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(manifest, "l %s %s\n", strconv.Quote(target), name)
		case d.Type().IsRegular():
			fileDigest, size, err := digestDataFile(ctx, path, d, maxQEMUDataBytes-total)
			if err != nil {
				return err
			}
			total += size
			_, _ = fmt.Fprintf(manifest, "f %s %d %s\n", fileDigest, size, name)
		default:
			return fmt.Errorf("QEMU data directory entry %s is not a regular file, directory or symbolic link", name)
		}
		return nil
	})
	if err != nil {
		return "", 0, fmt.Errorf("digest QEMU data directory: %w", err)
	}
	return hex.EncodeToString(manifest.Sum(nil)), entries, nil
}

func digestDataFile(ctx context.Context, path string, d fs.DirEntry, limit int64) (string, int64, error) {
	listed, err := d.Info()
	if err != nil {
		return "", 0, err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	// Reject an entry replaced, for example by a symbolic link, after it
	// was listed.
	if !opened.Mode().IsRegular() || !os.SameFile(listed, opened) {
		return "", 0, fmt.Errorf("QEMU data file %s changed while it was digested", path)
	}
	digest, size, err := digestOpenFile(ctx, f, limit)
	if err != nil {
		return "", 0, fmt.Errorf("QEMU data file %s: %w", path, err)
	}
	return digest, size, nil
}

// verifyQEMUArtifacts re-checks the QEMU executable and data directory after
// QEMU exits.
func verifyQEMUArtifacts(ctx context.Context, q *qemuExecutable, data, dataDigest string) error {
	exeErr := q.verify(ctx)
	digest, _, dataErr := digestQEMUData(ctx, data)
	if dataErr == nil && digest != dataDigest {
		dataErr = errors.New("QEMU data directory changed during the run")
	}
	return errors.Join(exeErr, dataErr)
}
