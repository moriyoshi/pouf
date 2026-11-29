package qemu

import (
	"bufio"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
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

// artifactTails lists the run files worth showing on failure, with how many
// trailing lines to log. Missing files are skipped.
var artifactTails = []struct {
	name  string
	lines int
}{
	{"assertions.jsonl", 20},
	{"provisioning.log", 80},
	{"guest-diagnostics/index.json", 80},
	{"metadata.jsonl", 20},
	{"serial.log", 60},
	{"qemu.log", 20},
}

// dumpRunArtifacts logs the tails of the key files of every run directory
// under root. A run directory is any directory holding serial.log.
func dumpRunArtifacts(t *testing.T, root string) {
	t.Helper()
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() != "serial.log" {
			return nil
		}
		run := filepath.Dir(path)
		for _, a := range artifactTails {
			tail, ok := fileTail(filepath.Join(run, a.name), a.lines)
			if ok {
				rel, _ := filepath.Rel(root, filepath.Join(run, a.name))
				t.Logf("--- %s (last %d lines) ---\n%s", rel, a.lines, tail)
			}
		}
		return nil
	})
}

// fileTail returns the last n lines of a file, reading at most 4 MiB from its
// end and cutting each line to 512 bytes.
func fileTail(path string, n int) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	if info, err := f.Stat(); err == nil && info.Size() > 4<<20 {
		_, _ = f.Seek(-4<<20, io.SeekEnd)
	}
	var lines []string
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if len(line) > 512 {
			line = line[:512] + "…"
		}
		lines = append(lines, line)
		if len(lines) > n {
			lines = lines[1:]
		}
	}
	return strings.Join(lines, "\n"), true
}

func TestIntegrationArtifactTails(t *testing.T) {
	root := t.TempDir()
	run := filepath.Join(root, "run-1")
	if err := os.MkdirAll(run, 0o755); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for i := 1; i <= 100; i++ {
		b.WriteString(strings.Repeat("x", i%3*300))
		b.WriteString("line\n")
	}
	if err := os.WriteFile(filepath.Join(run, "provisioning.log"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	tail, ok := fileTail(filepath.Join(run, "provisioning.log"), 3)
	if lines := strings.Split(tail, "\n"); !ok || len(lines) != 3 || !strings.HasSuffix(lines[2], "line") || len(lines[1]) > 512+len("…") {
		t.Fatalf("tail: %q", tail)
	}
	if _, ok := fileTail(filepath.Join(run, "missing"), 3); ok {
		t.Fatal("tail of a missing file")
	}
}
