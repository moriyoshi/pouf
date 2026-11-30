// SPDX-License-Identifier: MIT OR Apache-2.0

// Package artifacts renders the tails of a pouf run's key log files, so that
// a failed guest test shows why without opening the run directory. It depends
// on nothing else in the repository, so both the integration tests of
// internal/qemu and the e2e harness can use it.
package artifacts

import (
	"bufio"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Tail names a run file worth showing on failure and how many trailing lines
// to show.
type Tail struct {
	Name  string
	Lines int
}

// Tails lists the run files shown on failure, in display order. Missing files
// are skipped.
var Tails = []Tail{
	{"assertions.jsonl", 20},
	{"provisioning.log", 80},
	{"guest-diagnostics/index.json", 80},
	{"metadata.jsonl", 20},
	{"serial.log", 60},
	{"qemu.log", 20},
}

// Logf receives one rendered tail. testing.T.Logf satisfies it.
type Logf func(format string, args ...any)

// DumpRunTails calls logf with the tails of the key files of every run
// directory under root. A run directory is any directory holding serial.log.
// Paths are shown relative to root.
func DumpRunTails(root string, logf Logf) {
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() != "serial.log" {
			return nil
		}
		run := filepath.Dir(path)
		for _, a := range Tails {
			tail, ok := FileTail(filepath.Join(run, a.Name), a.Lines)
			if ok {
				rel, _ := filepath.Rel(root, filepath.Join(run, a.Name))
				logf("--- %s (last %d lines) ---\n%s", rel, a.Lines, tail)
			}
		}
		return nil
	})
}

// RenderRunTails is DumpRunTails into a string.
func RenderRunTails(root string) string {
	var b strings.Builder
	DumpRunTails(root, func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) })
	return b.String()
}

// FileTail returns the last n lines of a file, reading at most 4 MiB from its
// end and cutting each line to 512 bytes. The bool is false if the file
// cannot be read.
func FileTail(path string, n int) (string, bool) {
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
