// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pouf/internal/e2e"
)

// scenarios writes fake scenarios, none of which starts a guest.
func scenarios(t *testing.T) (dir string, files map[string]string) {
	t.Helper()
	dir = t.TempDir()
	srcs := map[string]string{
		"pass": `log("all good")`,
		"fail": `assert_eq(1, 2, "deliberate")`,
		"skip": `require_env("POUF_E2E_TEST_SURELY_UNSET")`,
		"typo": `assert_equl(1, 1)`,
	}
	files = map[string]string{}
	for name, src := range srcs {
		p := filepath.Join(dir, name+".star")
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		files[name] = p
	}
	return dir, files
}

func invoke(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	code = runWith(ctx, args, &out, &errb, func(c *e2e.Config) {
		c.Now = func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }
	})
	return code, out.String(), errb.String()
}

func TestFlagParsing(t *testing.T) {
	_, f := scenarios(t)
	art := t.TempDir()
	code, out, _ := invoke(t, "--artifacts", art, "--keep-artifacts", "--skip-preflight", "--allow-internet", f["pass"])
	if code != 0 || !strings.Contains(out, "1 passed, 0 failed, 0 skipped") {
		t.Fatalf("code %d, out:\n%s", code, out)
	}
	if _, err := os.Stat(filepath.Join(art, "pass-20260102T030405Z", "scenario.log")); err != nil {
		t.Fatalf("--artifacts and --keep-artifacts were not honored: %v", err)
	}
	for name, args := range map[string][]string{
		"unknown flag":          {"--bogus", f["pass"]},
		"missing scenario":      {"--skip-preflight"},
		"check with preflight":  {"--check", "--preflight", f["pass"]},
		"preflight and skip":    {"--preflight", "--skip-preflight", f["pass"]},
		"artifacts needs value": {"--artifacts"},
	} {
		t.Run(name, func(t *testing.T) {
			code, _, stderr := invoke(t, args...)
			if code != e2e.ExitUsage || stderr == "" {
				t.Fatalf("code %d, stderr %q", code, stderr)
			}
		})
	}
	code, out, _ = invoke(t, "--help")
	if code != 0 || !strings.Contains(out, "--allow-internet") || !strings.Contains(out, "--keep-artifacts") {
		t.Fatalf("help: code %d\n%s", code, out)
	}
	if code, out, _ = invoke(t); code != 0 || !strings.Contains(out, "Usage") {
		t.Fatalf("no arguments should print help: %d %q", code, out)
	}
}

func TestSummaryAndExitCodes(t *testing.T) {
	_, f := scenarios(t)
	art := t.TempDir()
	code, out, stderr := invoke(t, "--artifacts", art, "--skip-preflight", f["pass"], f["skip"], f["fail"])
	if code != e2e.ExitFailed {
		t.Fatalf("a failing scenario must exit %d, got %d", e2e.ExitFailed, code)
	}
	for _, want := range []string{"PASS " + f["pass"], "SKIP " + f["skip"] + ": environment variable POUF_E2E_TEST_SURELY_UNSET is not set", "FAIL " + f["fail"] + ": assert_eq failed: got 1, want 2: deliberate", "1 passed, 1 failed, 1 skipped"} {
		if !strings.Contains(out, want) {
			t.Errorf("summary lacks %q:\n%s", want, out)
		}
	}
	if !strings.Contains(stderr, "artifacts kept in") || !strings.Contains(stderr, "Traceback") {
		t.Errorf("failure output lacks the artifact path or the call stack:\n%s", stderr)
	}
	// The failed scenario's directory is kept, the others' are removed.
	entries, _ := os.ReadDir(art)
	if len(entries) != 1 || !strings.HasPrefix(entries[0].Name(), "fail-") {
		t.Fatalf("artifact dirs: %v", entries)
	}
	if _, err := os.Stat(filepath.Join(art, entries[0].Name(), "scenario.log")); err != nil {
		t.Fatal(err)
	}
}

func TestSkipIsNeverReportedAsAPass(t *testing.T) {
	_, f := scenarios(t)
	code, out, _ := invoke(t, "--artifacts", t.TempDir(), "--skip-preflight", f["skip"])
	if code != 0 {
		t.Fatalf("a skip is not a failure: %d", code)
	}
	if !strings.Contains(out, "0 passed, 0 failed, 1 skipped") || !strings.Contains(out, "nothing was exercised") || strings.Contains(out, "PASS") {
		t.Fatalf("a skipped scenario was presented as a pass:\n%s", out)
	}
}

func TestAllPassingExitsZeroAndRemovesArtifacts(t *testing.T) {
	_, f := scenarios(t)
	art := t.TempDir()
	code, _, _ := invoke(t, "--artifacts", art, "--skip-preflight", f["pass"])
	if code != 0 {
		t.Fatalf("code %d", code)
	}
	if entries, _ := os.ReadDir(art); len(entries) != 0 {
		t.Fatalf("a passing scenario's artifacts must be removed without --keep-artifacts: %v", entries)
	}
}

func TestCheckMode(t *testing.T) {
	_, f := scenarios(t)
	code, out, stderr := invoke(t, "--check", f["pass"], f["fail"], f["skip"])
	if code != 0 || strings.Count(out, "ok   ") != 3 {
		t.Fatalf("--check resolves without running: code %d\n%s%s", code, out, stderr)
	}
	code, _, stderr = invoke(t, "--check", f["pass"], f["typo"])
	if code != e2e.ExitFailed || !strings.Contains(stderr, "FAIL "+f["typo"]) || !strings.Contains(stderr, "assert_equl") {
		t.Fatalf("code %d, stderr:\n%s", code, stderr)
	}
	// Nothing was executed: no artifact directory was created.
	art := filepath.Join(t.TempDir(), "never")
	invoke(t, "--check", "--artifacts", art, f["fail"])
	if _, err := os.Stat(art); err == nil {
		t.Fatal("--check created artifacts")
	}
}

func TestResolveErrorsAbortBeforeAnythingRuns(t *testing.T) {
	_, f := scenarios(t)
	art := t.TempDir()
	code, _, stderr := invoke(t, "--artifacts", art, "--skip-preflight", f["pass"], f["typo"])
	if code != e2e.ExitUsage || !strings.Contains(stderr, "assert_equl") {
		t.Fatalf("code %d\n%s", code, stderr)
	}
	if entries, _ := os.ReadDir(art); len(entries) != 0 {
		t.Fatalf("a scenario ran despite a resolve error: %v", entries)
	}
}

func TestPreflightGatesTheRun(t *testing.T) {
	dir := t.TempDir()
	egress := filepath.Join(dir, "egress.star")
	os.WriteFile(egress, []byte(`overlay("lab", "ec2", egress = "public")`), 0o644)
	art := t.TempDir()
	code, out, stderr := invoke(t, "--artifacts", art, egress)
	if code != e2e.ExitUsage || !strings.Contains(out+stderr, "--allow-internet") {
		t.Fatalf("code %d\n%s%s", code, out, stderr)
	}
	if entries, _ := os.ReadDir(art); len(entries) != 0 {
		t.Fatalf("a scenario ran despite a failed preflight: %v", entries)
	}
	// --preflight alone reports and exits without running.
	code, out, _ = invoke(t, "--preflight", "--allow-internet", egress)
	if code != 0 || !strings.Contains(out, "[ok  ] internet") {
		t.Fatalf("code %d\n%s", code, out)
	}
	// A scenario without external requirements has nothing to probe.
	_, f := scenarios(t)
	code, out, _ = invoke(t, "--preflight", f["pass"])
	if code != 0 || !strings.Contains(out, "no external requirements") {
		t.Fatalf("code %d\n%s", code, out)
	}
}

func TestFailureShowsRunLogTails(t *testing.T) {
	// A scenario that leaves run logs behind: the runner prints their tails.
	dir := t.TempDir()
	src := filepath.Join(dir, "logs.star")
	art := t.TempDir()
	os.WriteFile(src, []byte(`d = temp_dir()
fail("with logs")`), 0o644)
	var out, errb bytes.Buffer
	code := runWith(context.Background(), []string{"--artifacts", art, "--skip-preflight", src}, &out, &errb, func(c *e2e.Config) {
		c.Harness = func(o *e2e.Options) {
			// Plant a run directory the way a VM run would leave one.
			run := filepath.Join(o.Dir, "vms", "a", "run-1")
			os.MkdirAll(run, 0o755)
			os.WriteFile(filepath.Join(run, "serial.log"), []byte("kernel panic\n"), 0o644)
			os.WriteFile(filepath.Join(run, "provisioning.log"), []byte("ssh never came up\n"), 0o644)
		}
	})
	if code != e2e.ExitFailed {
		t.Fatalf("code %d", code)
	}
	for _, want := range []string{"vms/a/run-1/serial.log", "kernel panic", "vms/a/run-1/provisioning.log", "ssh never came up"} {
		if !strings.Contains(errb.String(), want) {
			t.Errorf("stderr lacks %q:\n%s", want, errb.String())
		}
	}
}
