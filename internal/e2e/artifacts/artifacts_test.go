// SPDX-License-Identifier: MIT OR Apache-2.0

package artifacts

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFileTail(t *testing.T) {
	root := t.TempDir()
	var b strings.Builder
	for i := 1; i <= 100; i++ {
		b.WriteString(strings.Repeat("x", i%3*300))
		b.WriteString("line\n")
	}
	path := filepath.Join(root, "provisioning.log")
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	tail, ok := FileTail(path, 3)
	if lines := strings.Split(tail, "\n"); !ok || len(lines) != 3 || !strings.HasSuffix(lines[2], "line") || len(lines[1]) > 512+len("…") {
		t.Fatalf("tail: %q", tail)
	}
	if _, ok := FileTail(filepath.Join(root, "missing"), 3); ok {
		t.Fatal("tail of a missing file")
	}
}

func TestDumpRunTailsFindsRunDirectories(t *testing.T) {
	root := t.TempDir()
	run := filepath.Join(root, "vms", "a", "run-1")
	if err := os.MkdirAll(run, 0o755); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(root, "vms", "b")
	if err := os.MkdirAll(other, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(run, "serial.log"), []byte("boot\nlogin:\n"), 0o644)
	os.WriteFile(filepath.Join(run, "qemu.log"), []byte("warn\n"), 0o644)
	os.WriteFile(filepath.Join(other, "qemu.log"), []byte("not a run directory\n"), 0o644)
	out := RenderRunTails(root)
	for _, want := range []string{"vms/a/run-1/serial.log (last 60 lines)", "login:", "vms/a/run-1/qemu.log", "warn"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "not a run directory") {
		t.Errorf("directory without serial.log was dumped:\n%s", out)
	}
	if strings.Contains(out, "assertions.jsonl") {
		t.Errorf("missing file was shown:\n%s", out)
	}
}
