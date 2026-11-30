// SPDX-License-Identifier: MIT OR Apache-2.0

// Package image inspects local disks and creates disposable QEMU overlays.
package image

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

type Info struct {
	Path        string `json:"path"`
	Format      string `json:"format"`
	VirtualSize int64  `json:"virtual_size"`
	ActualSize  int64  `json:"actual_size"`
	SHA256      string `json:"sha256"`
}

type qemuDiskInfo struct {
	Format      string `json:"format"`
	VirtualSize int64  `json:"virtual-size"`
	ActualSize  int64  `json:"actual-size"`
	Backing     string `json:"backing-filename"`
	Encrypted   bool   `json:"encrypted"`
	Specific    struct {
		Data map[string]json.RawMessage `json:"data"`
	} `json:"format-specific"`
}

// A fixed VHD has a 512-byte footer rather than a header and qemu-img may
// therefore identify it as raw. Validate the footer before selecting vpc.
// Format reference: https://www.microsoft.com/en-us/download/details.aspx?id=23850
func fixedVHD(path string, fileSize int64) (bool, error) {
	if fileSize < 1024 || fileSize%512 != 0 {
		return false, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	var footer [512]byte
	if _, err := f.ReadAt(footer[:], fileSize-512); err != nil {
		return false, err
	}
	if string(footer[:8]) != "conectix" || binary.BigEndian.Uint32(footer[60:64]) != 2 {
		return false, nil
	}
	var sum uint32
	for i, b := range footer {
		if i < 64 || i >= 68 {
			sum += uint32(b)
		}
	}
	if binary.BigEndian.Uint32(footer[8:12])&2 == 0 || binary.BigEndian.Uint32(footer[12:16]) != 0x10000 || binary.BigEndian.Uint64(footer[16:24]) != ^uint64(0) || binary.BigEndian.Uint64(footer[48:56]) != uint64(fileSize-512) || binary.BigEndian.Uint32(footer[64:68]) != ^sum {
		return false, fmt.Errorf("invalid fixed VHD footer")
	}
	return true, nil
}

// Inspect probes the format of a local image. Use it for user-supplied inputs.
func Inspect(ctx context.Context, path string) (Info, error) {
	return inspect(ctx, path, "")
}

// InspectFormat inspects an image whose format the caller already knows, such
// as a runner-owned raw disk that a guest has written. qemu-img is told the
// format and does not probe the contents, so a guest-written image header in
// a raw disk is treated as data rather than changing the format or size.
func InspectFormat(ctx context.Context, path, format string) (Info, error) {
	switch format {
	case "raw", "qcow2", "vpc", "vhdx":
	default:
		return Info{}, fmt.Errorf("unsupported explicit image format %q", format)
	}
	return inspect(ctx, path, format)
}

// inspect probes the format when format is empty.
func inspect(ctx context.Context, path, format string) (Info, error) {
	var info Info
	abs, err := filepath.Abs(path)
	if err != nil {
		return info, err
	}
	abs, err = filepath.EvalSymlinks(abs)
	if err != nil {
		return info, fmt.Errorf("resolve image: %w", err)
	}
	stat, err := os.Stat(abs)
	if err != nil {
		return info, err
	}
	if !stat.Mode().IsRegular() {
		return info, fmt.Errorf("image must be a regular local file")
	}
	// Validate a VHDX before qemu-img opens it, so parent locators and
	// nonempty logs are rejected before an image tool can follow or replay them.
	vhdxValidated := false
	if (format == "" || format == "vhdx") && stat.Size() >= 8 {
		f, err := os.Open(abs)
		if err != nil {
			return info, err
		}
		var signature [8]byte
		_, readErr := f.ReadAt(signature[:], 0)
		closeErr := f.Close()
		if readErr != nil {
			return info, readErr
		}
		if closeErr != nil {
			return info, closeErr
		}
		if string(signature[:]) == "vhdxfile" {
			if err := inspectVHDX(abs, stat.Size()); err != nil {
				return info, err
			}
			vhdxValidated = true
		}
	}
	args := []string{"info", "--output=json", "--", abs}
	if format != "" {
		args = []string{"info", "-f", format, "--output=json", "--", abs}
	}
	out, err := command(ctx, args...)
	if err != nil {
		return info, err
	}
	var disk qemuDiskInfo
	if err := json.Unmarshal(out, &disk); err != nil {
		return info, fmt.Errorf("decode qemu-img output: %w", err)
	}
	if format != "" && disk.Format != format {
		return info, fmt.Errorf("qemu-img reported format %q for an explicit %q image", disk.Format, format)
	}
	if format == "" && (disk.Format == "raw" || disk.Format == "vpc") {
		fixed, err := fixedVHD(abs, stat.Size())
		if err != nil {
			return info, err
		}
		if fixed && disk.Format == "raw" {
			out, err = command(ctx, "info", "-f", "vpc", "--output=json", "--", abs)
			if err != nil {
				return info, err
			}
			disk = qemuDiskInfo{}
			if err := json.Unmarshal(out, &disk); err != nil {
				return info, fmt.Errorf("decode fixed VHD information: %w", err)
			}
		}
	}
	switch disk.Format {
	case "raw", "qcow2", "vpc", "vhdx":
	default:
		return info, fmt.Errorf("unsupported image format %q (supported: raw, qcow2, fixed/dynamic VHD, standalone VHDX)", disk.Format)
	}
	if disk.Format == "vhdx" && !vhdxValidated {
		return info, fmt.Errorf("VHDX signature was not validated")
	}
	if disk.Backing != "" {
		return info, fmt.Errorf("images with backing files are unsupported; flatten the image first")
	}
	if disk.Encrypted {
		return info, fmt.Errorf("encrypted images are unsupported")
	}
	for _, field := range []string{"data-file", "encrypt"} {
		if value := disk.Specific.Data[field]; len(value) > 0 && string(value) != "null" {
			return info, fmt.Errorf("images with %s are unsupported", field)
		}
	}
	if disk.VirtualSize <= 0 {
		return info, fmt.Errorf("image has no virtual disk capacity")
	}
	digest, err := Digest(ctx, abs)
	if err != nil {
		return info, err
	}
	return Info{Path: abs, Format: disk.Format, VirtualSize: disk.VirtualSize, ActualSize: disk.ActualSize, SHA256: digest}, nil
}

func Digest(ctx context.Context, path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 1024*1024)
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, err := f.Read(buf)
		if n > 0 {
			_, _ = h.Write(buf[:n])
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Overlay requires a destination that does not exist. The backing format is
// explicit so QEMU never probes the backing disk while the guest is running.
func Overlay(ctx context.Context, info Info, dest string) error {
	if _, err := os.Lstat(dest); !os.IsNotExist(err) {
		return fmt.Errorf("overlay destination must not exist")
	}
	_, err := command(ctx, "create", "-f", "qcow2", "-F", info.Format, "-b", info.Path, "--", dest)
	return err
}

// GrowOverlay expands an exclusively owned qcow2 image. It does not change
// partition tables or filesystems; the guest must perform any needed growth.
func GrowOverlay(ctx context.Context, path string, current, requested int64) error {
	if current <= 0 || requested < current || requested%512 != 0 {
		return fmt.Errorf("private disk size must be sector-aligned and no smaller than the source")
	}
	if requested == current {
		return nil
	}
	_, err := command(ctx, "resize", "-f", "qcow2", "--", path, strconv.FormatInt(requested, 10))
	return err
}

// ConvertVHDX creates a private, self-contained qcow2 copy for QEMU builds
// without a VHDX block driver. It rejects source changes and never opens the
// source for writing. The copy requires storage proportional to allocated data.
func ConvertVHDX(ctx context.Context, source Info, dest string) (Info, error) {
	if source.Format != "vhdx" {
		return Info{}, fmt.Errorf("VHDX source required")
	}
	current, err := Inspect(ctx, source.Path)
	if err != nil {
		return Info{}, err
	}
	if current.Path != source.Path || current.Format != source.Format || current.VirtualSize != source.VirtualSize || current.SHA256 != source.SHA256 {
		return Info{}, fmt.Errorf("source image changed since inspection")
	}
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return Info{}, fmt.Errorf("create private disk copy: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(dest)
		return Info{}, err
	}
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(dest)
		}
	}()
	if _, err := command(ctx, "convert", "-f", "vhdx", "-O", "qcow2", "--", source.Path, dest); err != nil {
		return Info{}, err
	}
	if err := os.Chmod(dest, 0600); err != nil {
		return Info{}, err
	}
	copyInfo, err := InspectFormat(ctx, dest, "qcow2")
	if err != nil {
		return Info{}, err
	}
	if copyInfo.Format != "qcow2" || copyInfo.VirtualSize != source.VirtualSize {
		return Info{}, fmt.Errorf("converted disk has unexpected format or size")
	}
	digest, err := Digest(ctx, source.Path)
	if err != nil {
		return Info{}, err
	}
	if digest != source.SHA256 {
		return Info{}, fmt.Errorf("source image changed during conversion")
	}
	keep = true
	return copyInfo, nil
}

// Flatten captures a stopped runner-owned qcow2 overlay and its backing chain.
// The caller must stop and reap the VM before calling this function.
func Flatten(ctx context.Context, overlay, dest string) (Info, error) {
	return flatten(ctx, overlay, dest, "qcow2")
}

// FlattenRaw captures a stopped runner-owned raw disk as a qcow2 image.
// The caller must stop and reap the VM and close its disk backend first.
func FlattenRaw(ctx context.Context, source, dest string) (Info, error) {
	return flatten(ctx, source, dest, "raw")
}

func flatten(ctx context.Context, source, dest, format string) (Info, error) {
	if _, err := os.Lstat(dest); !os.IsNotExist(err) {
		return Info{}, fmt.Errorf("snapshot destination must not exist")
	}
	if _, err := command(ctx, "convert", "-f", format, "-O", "qcow2", "--", source, dest); err != nil {
		_ = os.Remove(dest)
		return Info{}, err
	}
	if err := os.Chmod(dest, 0600); err != nil {
		return Info{}, err
	}
	return InspectFormat(ctx, dest, "qcow2")
}

func command(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "qemu-img", args...)
	var out limitedBuffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("qemu-img: %w", ctx.Err())
		}
		return nil, fmt.Errorf("qemu-img: %w: %s", err, strings.TrimSpace(string(out.data)))
	}
	return out.data, nil
}

type limitedBuffer struct{ data []byte }

func (b *limitedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	remaining := 64*1024 - len(b.data)
	if len(p) > remaining {
		p = p[:remaining]
	}
	b.data = append(b.data, p...)
	return n, nil
}

// RawCopy creates a private sparse raw disk from a runner-owned qcow2 image.
// The source must be quiescent. The caller keeps the source image unchanged
// until conversion completes and is responsible for managing the returned file.
func RawCopy(ctx context.Context, source, dest string, virtualSize int64) error {
	if virtualSize <= 0 || virtualSize%512 != 0 {
		return fmt.Errorf("invalid raw disk size")
	}
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create private raw disk: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(dest)
		return err
	}
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(dest)
		}
	}()
	if _, err := command(ctx, "convert", "-f", "qcow2", "-O", "raw", "-S", "4096", "--", source, dest); err != nil {
		return err
	}
	st, err := os.Stat(dest)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Size() != virtualSize {
		return fmt.Errorf("raw disk size mismatch")
	}
	if err := os.Chmod(dest, 0600); err != nil {
		return err
	}
	keep = true
	return nil
}
