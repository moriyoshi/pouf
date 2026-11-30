// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"pouf/internal/e2e/artifacts"
)

// integrationArtifacts returns an output root for the runs of one integration
// test that survives a failure. With POUF_TEST_ARTIFACTS set, the root is
// $POUF_TEST_ARTIFACTS/<test>-<UTC timestamp> and is always kept. Otherwise it
// is a fresh directory under os.TempDir(), removed only if the test passes.
// On failure the root is logged together with the tails of each run's key
// logs, so `go test` output alone shows why a guest check failed.
func integrationArtifacts(t *testing.T) string {
	t.Helper()
	name := regexp.MustCompile(`[^A-Za-z0-9_.-]+`).ReplaceAllString(t.Name(), "_")
	var root string
	keep := false
	if base := os.Getenv("POUF_TEST_ARTIFACTS"); base != "" {
		root = filepath.Join(base, name+"-"+time.Now().UTC().Format("20060102T150405Z"))
		if err := os.MkdirAll(root, 0o755); err != nil {
			t.Fatal(err)
		}
		keep = true
	} else {
		dir, err := os.MkdirTemp("", "pouf-"+name+"-")
		if err != nil {
			t.Fatal(err)
		}
		root = dir
	}
	t.Cleanup(func() {
		if !t.Failed() {
			if !keep {
				_ = os.RemoveAll(root)
			}
			return
		}
		t.Logf("run artifacts kept in %s", root)
		dumpRunArtifacts(t, root)
	})
	return root
}

// dumpRunArtifacts logs the tails of the key files of every run directory
// under root (see internal/e2e/artifacts).
func dumpRunArtifacts(t *testing.T, root string) {
	t.Helper()
	artifacts.DumpRunTails(root, t.Logf)
}
