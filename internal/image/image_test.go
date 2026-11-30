// SPDX-License-Identifier: MIT OR Apache-2.0

package image

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestOverlayPreservesBaseAndRejectsBackingInput(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img not installed")
	}
	ctx := context.Background()
	dir := t.TempDir()
	base := filepath.Join(dir, "base,with spaces.raw")
	f, err := os.Create(base)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(1024 * 1024); err != nil {
		t.Fatal(err)
	}
	f.Close()
	info, err := Inspect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	if info.Format != "raw" || info.VirtualSize != 1024*1024 {
		t.Fatalf("unexpected info: %+v", info)
	}
	overlay := filepath.Join(dir, "overlay.qcow2")
	if err := Overlay(ctx, info, overlay); err != nil {
		t.Fatal(err)
	}
	if _, err := Inspect(ctx, overlay); err == nil {
		t.Fatal("backing input accepted")
	}
	if err := Overlay(ctx, info, overlay); err == nil {
		t.Fatal("existing overlay overwritten")
	}
	if _, err := exec.LookPath("qemu-io"); err == nil {
		if out, err := exec.CommandContext(ctx, "qemu-io", "-f", "qcow2", "-c", "write -P 0x5a 0 512", overlay).CombinedOutput(); err != nil {
			t.Fatalf("write overlay: %v: %s", err, out)
		}
	}
	snapshot := filepath.Join(dir, "snapshot,with spaces.qcow2")
	captured, err := Flatten(ctx, overlay, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if captured.Format != "qcow2" || captured.VirtualSize != info.VirtualSize {
		t.Fatalf("capture: %+v", captured)
	}
	if _, err := Flatten(ctx, overlay, snapshot); err == nil {
		t.Fatal("snapshot overwritten")
	}
	if out, err := exec.CommandContext(ctx, "qemu-img", "compare", "-f", "qcow2", "-F", "qcow2", overlay, snapshot).CombinedOutput(); err != nil {
		t.Fatalf("snapshot content mismatch: %v %s", err, out)
	}
	if _, err := Flatten(ctx, filepath.Join(dir, "missing"), filepath.Join(dir, "failed.qcow2")); err == nil {
		t.Fatal("missing source accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, "failed.qcow2")); !os.IsNotExist(err) {
		t.Fatal("partial capture retained")
	}
	digest, err := Digest(ctx, base)
	if err != nil || digest != info.SHA256 {
		t.Fatalf("base changed: %v", err)
	}
}

func TestGrowPrivateOverlayPreservesSource(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img not installed")
	}
	ctx := context.Background()
	dir := t.TempDir()
	base := filepath.Join(dir, "base.raw")
	data := bytes.Repeat([]byte{0x5a}, 1<<20)
	if err := os.WriteFile(base, data, 0600); err != nil {
		t.Fatal(err)
	}
	info, err := Inspect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	overlay := filepath.Join(dir, "private.qcow2")
	if err := Overlay(ctx, info, overlay); err != nil {
		t.Fatal(err)
	}
	for _, size := range []int64{0, (1 << 20) - 512, (2 << 20) + 1} {
		if err := GrowOverlay(ctx, overlay, info.VirtualSize, size); err == nil {
			t.Fatalf("accepted invalid size %d", size)
		}
	}
	if err := GrowOverlay(ctx, overlay, info.VirtualSize, 2<<20); err != nil {
		t.Fatal(err)
	}
	raw := filepath.Join(dir, "private.raw")
	if err := RawCopy(ctx, overlay, raw, 2<<20); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(raw)
	if err != nil || !bytes.Equal(got[:len(data)], data) || !bytes.Equal(got[len(data):], make([]byte, len(data))) {
		t.Fatalf("resized raw disk contents: %v", err)
	}
	if digest, err := Digest(ctx, base); err != nil || digest != info.SHA256 {
		t.Fatalf("source changed: %v", err)
	}
}

func TestFlattenRawCapturesDiskContents(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img not installed")
	}
	ctx := context.Background()
	dir := t.TempDir()
	source := filepath.Join(dir, "guest.raw")
	data := make([]byte, 1024*1024)
	copy(data[4096:], "changed by guest")
	if err := os.WriteFile(source, data, 0600); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "snapshot.qcow2")
	info, err := FlattenRaw(ctx, source, dest)
	if err != nil || info.Format != "qcow2" || info.VirtualSize != int64(len(data)) {
		t.Fatalf("raw capture: %+v %v", info, err)
	}
	if out, err := exec.CommandContext(ctx, "qemu-img", "compare", "-f", "raw", "-F", "qcow2", source, dest).CombinedOutput(); err != nil {
		t.Fatalf("snapshot content mismatch: %v: %s", err, out)
	}
	if _, err := FlattenRaw(ctx, source, dest); err == nil {
		t.Fatal("existing snapshot overwritten")
	}
}

func TestFixedVHDDetectedAndFooterExcluded(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img not installed")
	}
	ctx := context.Background()
	dir := t.TempDir()
	base := filepath.Join(dir, "fixed.vhd")
	if out, err := exec.CommandContext(ctx, "qemu-img", "create", "-f", "vpc", "-o", "subformat=fixed", base, "8M").CombinedOutput(); err != nil {
		t.Fatalf("create VHD: %v: %s", err, out)
	}
	stat, err := os.Stat(base)
	if err != nil {
		t.Fatal(err)
	}
	info, err := Inspect(ctx, base)
	if err != nil || info.Format != "vpc" || info.VirtualSize != stat.Size()-512 {
		t.Fatalf("fixed VHD inspection: %+v %v", info, err)
	}
	overlay := filepath.Join(dir, "overlay.qcow2")
	if err := Overlay(ctx, info, overlay); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(ctx, "qemu-img", "compare", "-f", "vpc", "-F", "qcow2", base, overlay).CombinedOutput(); err != nil {
		t.Fatalf("overlay differs: %v: %s", err, out)
	}
	f, err := os.OpenFile(base, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte{0}, stat.Size()-512+64); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Inspect(ctx, base); err == nil {
		t.Fatal("fixed VHD with a corrupt footer was accepted as raw")
	}
}

func TestRawCopyIsPrivateAndSized(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img not installed")
	}
	ctx := context.Background()
	dir := t.TempDir()
	base := filepath.Join(dir, "base.raw")
	src := make([]byte, 8192)
	copy(src[512:], []byte("source-data"))
	if err := os.WriteFile(base, src, 0600); err != nil {
		t.Fatal(err)
	}
	info, err := Inspect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	overlay := filepath.Join(dir, "overlay.qcow2")
	if err := Overlay(ctx, info, overlay); err != nil {
		t.Fatal(err)
	}
	raw := filepath.Join(dir, "copy.raw")
	if err := RawCopy(ctx, overlay, raw, info.VirtualSize); err != nil {
		t.Fatal(err)
	}
	copied, err := os.ReadFile(raw)
	if err != nil || !bytes.Equal(copied, src) {
		t.Fatalf("copy mismatch: %v", err)
	}
	f, err := os.OpenFile(raw, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte("changed"), 512); err != nil {
		t.Fatal(err)
	}
	f.Close()
	original, err := os.ReadFile(base)
	if err != nil || !bytes.Equal(original, src) {
		t.Fatalf("source changed: %v", err)
	}
	if err := RawCopy(ctx, overlay, raw, info.VirtualSize); err == nil {
		t.Fatal("overwrote existing copy")
	}
	bad := filepath.Join(dir, "bad.raw")
	if err := RawCopy(ctx, overlay, bad, 4096); err == nil {
		t.Fatal("accepted incorrect size")
	}
	if _, err := os.Stat(bad); !os.IsNotExist(err) {
		t.Fatalf("failed conversion retained destination: %v", err)
	}
}

// A runner-owned raw disk whose first sectors hold a guest-written qcow2
// header must keep its raw format and file size when inspected explicitly.
func TestInspectFormatRawIgnoresGuestImageHeader(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img not installed")
	}
	ctx := context.Background()
	dir := t.TempDir()
	header := filepath.Join(dir, "guest.qcow2")
	if out, err := exec.CommandContext(ctx, "qemu-img", "create", "-f", "qcow2", "--", header, "64G").CombinedOutput(); err != nil {
		t.Fatalf("create qcow2 header: %v: %s", err, out)
	}
	content, err := os.ReadFile(header)
	if err != nil {
		t.Fatal(err)
	}
	disk := make([]byte, 4<<20)
	copy(disk, content)
	raw := filepath.Join(dir, "boot-0.raw")
	if err := os.WriteFile(raw, disk, 0600); err != nil {
		t.Fatal(err)
	}
	// The probing path is what user inputs use; it sees the guest header.
	if probed, err := Inspect(ctx, raw); err != nil || probed.Format != "qcow2" {
		t.Fatalf("probe fixture: %+v %v", probed, err)
	}
	info, err := InspectFormat(ctx, raw, "raw")
	if err != nil || info.Format != "raw" || info.VirtualSize != int64(len(disk)) {
		t.Fatalf("explicit raw inspection: %+v %v", info, err)
	}
	if digest, err := Digest(ctx, raw); err != nil || digest != info.SHA256 {
		t.Fatalf("explicit raw digest: %v", err)
	}
	if _, err := InspectFormat(ctx, raw, "vmdk"); err == nil {
		t.Fatal("unsupported explicit format accepted")
	}
}

// Explicit raw inspection must not open a guest-written VHDX signature with
// the VHDX validator or as a VHDX image.
func TestInspectFormatRawSkipsVHDXProbe(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img not installed")
	}
	ctx := context.Background()
	raw := filepath.Join(t.TempDir(), "captured.raw")
	disk := make([]byte, 1<<20)
	copy(disk, "vhdxfile")
	if err := os.WriteFile(raw, disk, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Inspect(ctx, raw); err == nil {
		t.Fatal("probing accepted an invalid VHDX signature")
	}
	if info, err := InspectFormat(ctx, raw, "raw"); err != nil || info.Format != "raw" || info.VirtualSize != int64(len(disk)) {
		t.Fatalf("explicit raw inspection: %+v %v", info, err)
	}
}
