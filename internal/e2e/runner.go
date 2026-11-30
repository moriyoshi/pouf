// SPDX-License-Identifier: MIT OR Apache-2.0

package e2e

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Exit codes of Main.
const (
	ExitOK        = 0
	ExitFailed    = 1 // a scenario failed, or --check found an error
	ExitUsage     = 2 // bad arguments, or a preflight requirement is missing
	ExitInterrupt = 130
)

// Outcome is how a scenario ended.
type Outcome string

// The outcomes. A skip is never counted as a pass.
const (
	Passed  Outcome = "pass"
	Failed  Outcome = "fail"
	Skipped Outcome = "skip"
)

// Result is one scenario's outcome.
type Result struct {
	Scenario string
	Outcome  Outcome
	// Reason is the skip reason or the failure message.
	Reason   string
	Dir      string // artifact directory; empty if it was removed
	Duration time.Duration
}

// Config configures Main.
type Config struct {
	Scenarios     []string
	Artifacts     string // parent of the per-scenario directories
	KeepArtifacts bool
	AllowInternet bool
	Check         bool // resolve only
	PreflightOnly bool
	SkipPreflight bool

	Stdout, Stderr io.Writer
	// Now supplies the timestamp of the artifact directory names.
	Now func() time.Time
	// Probes are the preflight probes; nil probes the real host.
	Probes *Probes
	// Harness adjusts the options of each scenario's harness (test seam).
	Harness func(*Options)
}

// Main checks, preflights and runs scenarios, prints the summary, and returns
// the process exit code.
func Main(ctx context.Context, cfg Config) int {
	if cfg.Stdout == nil {
		cfg.Stdout = io.Discard
	}
	if cfg.Stderr == nil {
		cfg.Stderr = io.Discard
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if len(cfg.Scenarios) == 0 {
		fmt.Fprintln(cfg.Stderr, "pouf-e2e: no scenario files given")
		return ExitUsage
	}
	if cfg.Check {
		return checkAll(cfg)
	}
	// Resolve every scenario before running any, so a typo in the last one
	// does not waste a long run.
	if code := checkAll(Config{Scenarios: cfg.Scenarios, Stdout: io.Discard, Stderr: cfg.Stderr}); code != ExitOK {
		return ExitUsage
	}
	if !cfg.SkipPreflight || cfg.PreflightOnly {
		code := preflightAll(cfg)
		if code != ExitOK || cfg.PreflightOnly {
			return code
		}
	}
	if cfg.Artifacts == "" {
		cfg.Artifacts = filepath.Join(".pouf", "e2e")
	}
	var results []Result
	for _, path := range cfg.Scenarios {
		if ctx.Err() != nil {
			break
		}
		results = append(results, runScenario(ctx, cfg, path))
	}
	printSummary(cfg.Stdout, results)
	if ctx.Err() != nil {
		return ExitInterrupt
	}
	for _, r := range results {
		if r.Outcome == Failed {
			return ExitFailed
		}
	}
	return ExitOK
}

func checkAll(cfg Config) int {
	code := ExitOK
	for _, path := range cfg.Scenarios {
		if err := Check(path); err != nil {
			fmt.Fprintf(cfg.Stderr, "FAIL %s: %v\n", path, err)
			code = ExitFailed
			continue
		}
		fmt.Fprintf(cfg.Stdout, "ok   %s\n", path)
	}
	return code
}

func preflightAll(cfg Config) int {
	p := DefaultProbes(runtime.GOARCH, cfg.AllowInternet)
	if cfg.Probes != nil {
		p = *cfg.Probes
		p.AllowInternet = cfg.AllowInternet
	}
	results, err := Preflight(cfg.Scenarios, p)
	if err != nil {
		fmt.Fprintf(cfg.Stderr, "pouf-e2e: preflight: %v\n", err)
		return ExitUsage
	}
	if len(results) == 0 {
		fmt.Fprintln(cfg.Stdout, "preflight: no external requirements")
	} else {
		fmt.Fprintf(cfg.Stdout, "preflight:\n%s", FormatPreflight(results))
	}
	if f := FirstFailure(results); f != nil {
		fmt.Fprintf(cfg.Stderr, "pouf-e2e: preflight failed: %s: %s\n", f.Req, f.Detail)
		return ExitUsage
	}
	return ExitOK
}

// scenarioName is the artifact-directory stem of a scenario path.
func scenarioName(path string) string {
	base := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	var b strings.Builder
	for _, r := range base {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func runScenario(ctx context.Context, cfg Config, path string) Result {
	res := Result{Scenario: path}
	dir := filepath.Join(cfg.Artifacts, scenarioName(path)+"-"+cfg.Now().UTC().Format("20060102T150405Z"))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		res.Outcome, res.Reason = Failed, err.Error()
		fmt.Fprintf(cfg.Stderr, "FAIL %s: %v\n", path, err)
		return res
	}
	abs, err := filepath.Abs(dir)
	if err == nil {
		dir = abs
	}
	logFile, err := os.Create(filepath.Join(dir, "scenario.log"))
	var out io.Writer = cfg.Stdout
	if err == nil {
		defer logFile.Close()
		out = io.MultiWriter(cfg.Stdout, logFile)
	}
	opts := Options{Dir: dir, Out: out, AllowInternet: cfg.AllowInternet}
	if cfg.Harness != nil {
		cfg.Harness(&opts)
	}
	h := New(opts)
	fmt.Fprintf(cfg.Stdout, "=== %s (artifacts: %s)\n", path, dir)
	start := time.Now()
	runErr := h.RunFile(ctx, path)
	res.Duration = time.Since(start)
	res.Dir = dir
	if reason, skipped := SkipReason(runErr); skipped {
		res.Outcome, res.Reason = Skipped, reason
	} else if runErr != nil {
		res.Outcome, res.Reason = Failed, runErr.Error()
		fmt.Fprintf(cfg.Stderr, "FAIL %s: %v\n", path, runErr)
		fmt.Fprintf(cfg.Stderr, "artifacts kept in %s\n", dir)
		if !h.TailsShown() {
			printTails(cfg.Stderr, dir)
		}
	} else {
		res.Outcome = Passed
	}
	if res.Outcome != Failed && !cfg.KeepArtifacts {
		if os.RemoveAll(dir) == nil {
			res.Dir = ""
		}
	}
	return res
}

func printTails(w io.Writer, dir string) {
	if tails := renderTails(dir); tails != "" {
		fmt.Fprintf(w, "%s", tails)
	}
}

func printSummary(w io.Writer, results []Result) {
	var pass, fail, skip int
	fmt.Fprintln(w, "\nsummary:")
	for _, r := range results {
		switch r.Outcome {
		case Passed:
			pass++
			fmt.Fprintf(w, "  PASS %s (%s)\n", r.Scenario, r.Duration.Round(time.Millisecond))
		case Skipped:
			skip++
			fmt.Fprintf(w, "  SKIP %s: %s\n", r.Scenario, r.Reason)
		default:
			fail++
			fmt.Fprintf(w, "  FAIL %s: %s\n", r.Scenario, firstLine(r.Reason))
			if r.Dir != "" {
				fmt.Fprintf(w, "       artifacts: %s\n", r.Dir)
			}
		}
	}
	fmt.Fprintf(w, "%d passed, %d failed, %d skipped\n", pass, fail, skip)
	if pass == 0 && fail == 0 && skip > 0 {
		fmt.Fprintln(w, "nothing was exercised: every scenario was skipped")
	}
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
