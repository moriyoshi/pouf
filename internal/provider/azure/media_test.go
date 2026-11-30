// SPDX-License-Identifier: MIT OR Apache-2.0

package azure

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMediaIsPrivateAndContainsOVF(t *testing.T) {
	if _, err := exec.LookPath("xorriso"); err != nil {
		t.Skip("xorriso not installed")
	}
	s := fixture(t)
	dir := filepath.Join(t.TempDir(), "media with spaces,=punctuation")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	iso, err := s.WriteMedia(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{iso, filepath.Join(dir, "ovf-env.xml")} {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0600 {
			t.Fatalf("nonprivate file %s: %v", path, st.Mode())
		}
	}
	extracted := filepath.Join(t.TempDir(), "extracted.xml")
	out, err := exec.CommandContext(ctx, "xorriso", "-osirrox", "on", "-indev", iso, "-extract", "/ovf-env.xml", extracted).CombinedOutput()
	if err != nil {
		t.Fatalf("read ISO: %v: %s", err, out)
	}
	raw, err := os.ReadFile(extracted)
	if err != nil || string(raw) != string(s.OVF()) {
		t.Fatal("ISO OVF differs from generated document")
	}
	if _, err := s.WriteMedia(ctx, dir); err == nil {
		t.Fatal("media overwrite allowed")
	}
}
func TestMediaRejectsExistingDestination(t *testing.T) {
	if _, err := exec.LookPath("xorriso"); err != nil {
		t.Skip("xorriso not installed")
	}
	dir := t.TempDir()
	sentinel := filepath.Join(t.TempDir(), "sentinel")
	if err := os.WriteFile(sentinel, []byte("unchanged"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(sentinel, filepath.Join(dir, "provisioning.iso")); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture(t).WriteMedia(context.Background(), dir); err == nil || !strings.Contains(err.Error(), "must not exist") {
		t.Fatalf("existing destination accepted: %v", err)
	}
	data, _ := os.ReadFile(sentinel)
	if string(data) != "unchanged" {
		t.Fatal("existing destination modified")
	}
}
