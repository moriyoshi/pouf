// SPDX-License-Identifier: MIT OR Apache-2.0

package storvsp

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"pouf/internal/image"
)

// RawDisk owns a sparse, disposable raw disk, either empty or copied from an
// inspected source image. A source copy is not a qcow2 overlay: preparation
// may require its full virtual capacity and conversion time if cloning is
// unavailable. Disk contents persist across channel reopens.
type RawDisk struct {
	mu        sync.Mutex
	dir, path string
	file      *os.File
	capacity  int64
	source    image.Info
	leased    bool
	discard   bool
	closed    bool
}

type limitedOutput struct{ data []byte }

func (w *limitedOutput) Write(p []byte) (int, error) {
	n := len(p)
	left := 8192 - len(w.data)
	if len(p) > left {
		p = p[:left]
	}
	w.data = append(w.data, p...)
	return n, nil
}

// PrepareRawDisk converts a previously inspected, self-contained image into
// a new owner-only temporary directory under root. It checks source identity
// before and after conversion and never opens the source for writing. The
// caller must verify the source again after the VM stops and call Close when
// no leases remain. qemu-img is resolved from PATH, as in image.Inspect.
func PrepareRawDisk(ctx context.Context, info image.Info, root string) (_ *RawDisk, err error) {
	return prepareRawDisk(ctx, info, root, cloneRawDisk)
}

func prepareRawDisk(ctx context.Context, info image.Info, root string, clone func(string, string) (bool, error)) (_ *RawDisk, err error) {
	if !filepath.IsAbs(info.Path) || root == "" || info.VirtualSize <= 0 || info.VirtualSize%BlockSize != 0 {
		return nil, fmt.Errorf("invalid inspected disk or temporary root")
	}
	if info.Format != "raw" && info.Format != "qcow2" && info.Format != "vpc" && info.Format != "vhdx" {
		return nil, fmt.Errorf("unsupported source format")
	}
	if digest, decodeErr := hex.DecodeString(info.SHA256); decodeErr != nil || len(digest) != 32 {
		return nil, fmt.Errorf("invalid source digest")
	}
	// Re-inspect with the already established format: probing again would let
	// guest-written headers in a runner-owned raw disk change its format.
	current, err := image.InspectFormat(ctx, info.Path, info.Format)
	if err != nil {
		return nil, err
	}
	if current.Path != info.Path || current.Format != info.Format || current.VirtualSize != info.VirtualSize || !strings.EqualFold(current.SHA256, info.SHA256) {
		return nil, fmt.Errorf("source image changed since inspection")
	}
	check := func() error {
		digest, e := image.Digest(ctx, info.Path)
		if e != nil {
			return e
		}
		if !strings.EqualFold(digest, info.SHA256) {
			return fmt.Errorf("source image changed since inspection")
		}
		return nil
	}
	dir, err := os.MkdirTemp(root, "pouf-stor-")
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = os.RemoveAll(dir)
		}
	}()
	path := filepath.Join(dir, "disk.raw")
	cloned := false
	if info.Format == "raw" {
		cloned, err = clone(info.Path, path)
		if err != nil {
			return nil, fmt.Errorf("disk clone: %w", err)
		}
	}
	if !cloned {
		cmd := exec.CommandContext(ctx, "qemu-img", "convert", "-f", info.Format, "-O", "raw", "--", info.Path, path)
		var output limitedOutput
		cmd.Stdout = &output
		cmd.Stderr = &output
		if err = cmd.Run(); err != nil {
			if ctx.Err() != nil {
				return nil, fmt.Errorf("disk conversion: %w", ctx.Err())
			}
			return nil, fmt.Errorf("disk conversion: %w: %s", err, strings.TrimSpace(string(output.data)))
		}
	}
	if err = check(); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = file.Close()
		}
	}()
	stat, err := file.Stat()
	if err != nil {
		return nil, err
	}
	// A raw file's virtual size is rounded up to a sector by qemu-img. Its
	// cloned inode may therefore need the same zero padding as conversion.
	if cloned && stat.Mode().IsRegular() && stat.Size() < info.VirtualSize {
		if err = file.Truncate(info.VirtualSize); err != nil {
			return nil, fmt.Errorf("pad cloned disk: %w", err)
		}
		stat, err = file.Stat()
		if err != nil {
			return nil, err
		}
	}
	if !stat.Mode().IsRegular() || stat.Size() != info.VirtualSize {
		return nil, fmt.Errorf("converted disk has unexpected size or type")
	}
	if err = file.Chmod(0600); err != nil {
		return nil, err
	}
	discard, err := probeDiscard(dir)
	if err != nil {
		return nil, fmt.Errorf("discard probe cleanup: %w", err)
	}
	return &RawDisk{dir: dir, path: path, file: file, capacity: stat.Size(), source: info, discard: discard}, nil
}

// probeDiscard uses a separate file on the same filesystem. Never probe a
// converted guest image: punching even one existing sector would corrupt it.
func probeDiscard(dir string) (supported bool, err error) {
	return probeDiscardWith(dir, punchHole)
}

// ProbeDiscard checks a separate temporary file in dir; it never modifies the
// guest disk. A true result means discarded ranges were read back as zero.
func ProbeDiscard(dir string) (bool, error) { return probeDiscard(dir) }

func probeDiscardWith(dir string, punch func(*os.File, int64, int64) error) (supported bool, err error) {
	probe, openErr := os.CreateTemp(dir, "discard-probe-")
	if openErr != nil {
		return false, nil
	}
	defer func() {
		err = errors.Join(err, probe.Close(), os.Remove(probe.Name()))
	}()
	var initial, actual [8192]byte
	for i := range initial {
		initial[i] = 0xa5
	}
	if n, writeErr := probe.WriteAt(initial[:], 0); writeErr != nil || n != len(initial) {
		return false, nil
	}
	if punch(probe, 2048, 4096) != nil {
		return false, nil
	}
	if n, readErr := probe.ReadAt(actual[:], 0); readErr != nil || n != len(actual) {
		return false, nil
	}
	for i, b := range actual {
		want := byte(0xa5)
		if i >= 2048 && i < 6144 {
			want = 0
		}
		if b != want {
			return false, nil
		}
	}
	return true, nil
}

// NewEmptyRawDisk creates an owner-only, sparse, disposable disk. Its contents
// start as zeroes and persist only until Close. The caller must close all leases
// before closing the disk.
func NewEmptyRawDisk(root string, capacity int64) (_ *RawDisk, err error) {
	if root == "" || capacity <= 0 || capacity%BlockSize != 0 {
		return nil, fmt.Errorf("invalid temporary root or disk capacity")
	}
	dir, err := os.MkdirTemp(root, "pouf-stor-")
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = os.RemoveAll(dir)
		}
	}()
	path := filepath.Join(dir, "disk.raw")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = file.Truncate(capacity); err != nil {
		_ = file.Close()
		return nil, err
	}
	// An empty file cannot establish that hole punching preserves surrounding
	// bytes and makes the discarded range read as zero. Use the same separate
	// readback probe as a copied boot disk before advertising discard.
	discard, err := probeDiscard(dir)
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("discard probe cleanup: %w", err)
	}
	return &RawDisk{dir: dir, path: path, file: file, capacity: capacity, discard: discard}, nil
}

// VerifySource compares the original source bytes with their inspected digest.
// Call it after the VM has stopped, even if the disposable copy is closed.
func (d *RawDisk) VerifySource(ctx context.Context) error {
	if d.source.Path == "" {
		return fmt.Errorf("disk has no source image")
	}
	digest, err := image.Digest(ctx, d.source.Path)
	if err != nil {
		return err
	}
	if !strings.EqualFold(digest, d.source.SHA256) {
		return fmt.Errorf("source image changed since inspection")
	}
	return nil
}

// Grow expands the private disk before it is leased. It never changes the
// source, partition table or filesystem, and does not permit shrinking.
func (d *RawDisk) Grow(capacity int64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.file == nil {
		return os.ErrClosed
	}
	if d.leased {
		return fmt.Errorf("cannot grow a leased disposable disk")
	}
	if capacity < d.capacity || capacity%BlockSize != 0 {
		return fmt.Errorf("disposable disk size must be sector-aligned and no smaller than the source")
	}
	if capacity == d.capacity {
		return nil
	}
	if err := d.file.Truncate(capacity); err != nil {
		return fmt.Errorf("grow disposable disk: %w", err)
	}
	d.capacity = capacity
	return nil
}

// Sync flushes a disposable disk after its external or channel lease is closed.
func (d *RawDisk) Sync() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.file == nil {
		return os.ErrClosed
	}
	if d.leased {
		return fmt.Errorf("cannot sync a leased disposable disk")
	}
	return d.file.Sync()
}

// Transfer moves an unleased private disk to a new path after synchronizing
// it. The destination's parent must be exclusively owned by the caller and on
// the same filesystem. Close still removes the now-empty private directory.
func (d *RawDisk) Transfer(destination string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.file == nil {
		return os.ErrClosed
	}
	if d.leased {
		return fmt.Errorf("cannot transfer a leased disposable disk")
	}
	if _, err := os.Lstat(destination); !os.IsNotExist(err) {
		return fmt.Errorf("transfer destination must not exist")
	}
	if err := d.file.Sync(); err != nil {
		return err
	}
	if err := d.file.Close(); err != nil {
		d.file = nil
		return err
	}
	d.file = nil
	return os.Rename(d.path, destination)
}

// Open leases the same disposable copy for a single storage channel. The
// lease's Close flushes writes but does not delete the copy.
func (d *RawDisk) Open() (Backend, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.file == nil {
		return nil, os.ErrClosed
	}
	if d.leased {
		return nil, fmt.Errorf("disposable disk already leased")
	}
	d.leased = true
	return &rawLease{disk: d}, nil
}

// RawPathLease grants exclusive access to the private disk path to an external
// process. The caller must stop that process before releasing the lease.
type RawPathLease struct {
	disk   *RawDisk
	path   string
	closed bool
}

// LeasePath reserves the disk for one external process. Close rejects this
// active lease just as it rejects an active in-process storage backend.
func (d *RawDisk) LeasePath() (*RawPathLease, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.file == nil {
		return nil, os.ErrClosed
	}
	if d.leased {
		return nil, fmt.Errorf("disposable disk already leased")
	}
	d.leased = true
	return &RawPathLease{disk: d, path: d.path}, nil
}

// Path is valid only until the lease is closed.
func (l *RawPathLease) Path() string { return l.path }

// DiscardSupported reports the filesystem probe result while the lease is live.
func (l *RawPathLease) DiscardSupported() bool {
	d := l.disk
	d.mu.Lock()
	defer d.mu.Unlock()
	return !l.closed && !d.closed && d.discard
}

// Close releases the path after the external process has stopped.
func (l *RawPathLease) Close() error {
	d := l.disk
	d.mu.Lock()
	defer d.mu.Unlock()
	if !l.closed {
		l.closed = true
		d.leased = false
	}
	return nil
}

// Close removes only this object's generated file and private directory. It
// rejects active leases. A failed filesystem cleanup can be retried.
func (d *RawDisk) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return nil
	}
	if d.leased {
		return fmt.Errorf("disposable disk is still leased")
	}
	if d.file != nil {
		err := d.file.Close()
		d.file = nil
		if err != nil {
			return err
		}
	}
	if err := os.Remove(d.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Remove(d.dir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	d.closed = true
	return nil
}

type rawLease struct {
	disk   *RawDisk
	closed bool
}

func (l *rawLease) Capacity() int64                          { return l.disk.capacity }
func (*rawLease) ReadOnly() bool                             { return false }
func (l *rawLease) ReadAt(p []byte, off int64) (int, error)  { return l.io(p, off, false) }
func (l *rawLease) WriteAt(p []byte, off int64) (int, error) { return l.io(p, off, true) }
func (l *rawLease) io(p []byte, off int64, write bool) (int, error) {
	d := l.disk
	d.mu.Lock()
	defer d.mu.Unlock()
	if l.closed || d.closed || d.file == nil {
		return 0, os.ErrClosed
	}
	if off < 0 || off > d.capacity || int64(len(p)) > d.capacity-off {
		if write {
			return 0, io.ErrShortWrite
		}
		return 0, io.EOF
	}
	if write {
		return d.file.WriteAt(p, off)
	}
	return d.file.ReadAt(p, off)
}

// DiscardSupported reports whether the backing filesystem accepted a
// hole-punch probe without changing the virtual disk.
func (l *rawLease) DiscardSupported() bool { return l.disk.discard }

// Discard deallocates an aligned range and makes subsequent reads return zero.
func (l *rawLease) Discard(offset, length int64) error {
	d := l.disk
	d.mu.Lock()
	defer d.mu.Unlock()
	if l.closed || d.closed || d.file == nil {
		return os.ErrClosed
	}
	if !d.discard || offset < 0 || length <= 0 || offset%BlockSize != 0 || length%BlockSize != 0 || offset > d.capacity || length > d.capacity-offset {
		return fmt.Errorf("invalid or unsupported discard range")
	}
	return punchHole(d.file, offset, length)
}

func (l *rawLease) Sync() error {
	d := l.disk
	d.mu.Lock()
	defer d.mu.Unlock()
	if l.closed || d.closed || d.file == nil {
		return os.ErrClosed
	}
	return d.file.Sync()
}
func (l *rawLease) Close() error {
	d := l.disk
	d.mu.Lock()
	defer d.mu.Unlock()
	if l.closed {
		return nil
	}
	if d.closed || d.file == nil {
		return os.ErrClosed
	}
	if err := d.file.Sync(); err != nil {
		return err
	}
	l.closed = true
	d.leased = false
	return nil
}
