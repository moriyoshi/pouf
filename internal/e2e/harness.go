// SPDX-License-Identifier: MIT OR Apache-2.0

// Package e2e is a Starlark-driven end-to-end test harness for pouf. A
// scenario (e2e/scenarios/*.star) defines overlay networks and VMs, boots
// them through qemu.Run in hold mode, runs commands in the verified guests
// and asserts on the results. See docs/testing/e2e.md.
package e2e

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	starlarkjson "go.starlark.net/lib/json"
	"go.starlark.net/starlark"
	"go.starlark.net/syntax"

	"pouf/internal/e2e/artifacts"
	"pouf/internal/image"
	"pouf/internal/qemu"
	"pouf/internal/report"
	"pouf/internal/verify"
	"pouf/internal/vmcli"
)

// scenarioFileOptions are the language options of scenario files: top-level
// for/if and reassignment of globals, so scenarios can be written as scripts.
var scenarioFileOptions = &syntax.FileOptions{TopLevelControl: true, GlobalReassign: true}

// RunFunc runs one VM. It is qemu.Run in production; tests inject a fake that
// calls opts.Hold.
type RunFunc func(ctx context.Context, opts qemu.RunOptions) (*report.Report, error)

// DefaultHoldLimit bounds how long a started VM may stay held.
const DefaultHoldLimit = 30 * time.Minute

// Options configure a Harness. Only Dir is required.
type Options struct {
	// Dir is the scenario artifact directory; it must exist. VM run
	// directories, overlay traces and temp_dir() directories live below it.
	Dir string
	// Out receives scenario log output. Nil discards it.
	Out io.Writer
	// AllowInternet permits overlays and VMs with public egress. Without it
	// the harness refuses to build them, even when preflight was skipped.
	AllowInternet bool
	// HoldLimit bounds the time a VM stays held after it is ready (default
	// DefaultHoldLimit).
	HoldLimit time.Duration

	// The remaining fields are seams for tests; nil selects the production
	// implementation.
	Run      RunFunc
	Inspect  func(ctx context.Context, path string) (image.Info, error)
	Parse    vmcli.ParseFunc
	Getenv   func(string) (string, bool)
	HostIPv4 func() string
}

// Harness runs scenarios. It is single use per scenario: create one with New
// for every RunFile.
type Harness struct {
	opts Options
	out  io.Writer
	ctx  context.Context

	overlays []*overlayValue
	vms      []*vmValue
	tempN    int
	loaded   map[string]*loadEntry // load() modules by path
	// tailsShown records that the log tails of the scenario were already
	// included in an error, so the runner does not print them again.
	tailsShown bool
}

// New creates a harness.
func New(opts Options) *Harness {
	if opts.Out == nil {
		opts.Out = io.Discard
	}
	if opts.Run == nil {
		opts.Run = qemu.Run
	}
	if opts.Inspect == nil {
		opts.Inspect = image.Inspect
	}
	if opts.Parse == nil {
		opts.Parse = vmcli.StandaloneParse(nil)
	}
	if opts.Getenv == nil {
		opts.Getenv = os.LookupEnv
	}
	if opts.HostIPv4 == nil {
		opts.HostIPv4 = hostIPv4
	}
	if opts.HoldLimit <= 0 {
		opts.HoldLimit = DefaultHoldLimit
	}
	return &Harness{opts: opts, out: opts.Out}
}

// SkipError is returned by a scenario that cannot run in this environment.
type SkipError struct{ Reason string }

func (e *SkipError) Error() string { return "scenario skipped: " + e.Reason }

// SkipReason reports whether err is, or wraps, a skip.
func SkipReason(err error) (string, bool) {
	var s *SkipError
	if errors.As(err, &s) {
		return s.Reason, true
	}
	return "", false
}

// ScenarioError is a failure with the Starlark call stack that led to it.
type ScenarioError struct {
	Err       error
	Backtrace string
}

func (e *ScenarioError) Error() string {
	if e.Backtrace == "" {
		return e.Err.Error()
	}
	return e.Err.Error() + "\n" + e.Backtrace
}
func (e *ScenarioError) Unwrap() error { return e.Err }

// withStack attaches the Starlark call stack to err.
func withStack(err error) error {
	var ee *starlark.EvalError
	if errors.As(err, &ee) {
		inner := error(ee)
		if cause := ee.Unwrap(); cause != nil {
			inner = cause
		}
		return &ScenarioError{Err: inner, Backtrace: ee.Backtrace()}
	}
	return err
}

// Check parses and resolves a scenario without running it, so structural
// errors and undefined names are found up front. Modules it loads are
// checked too, and must define the names loaded from them.
func Check(path string) error { return checkFile(path, map[string]bool{}) }

// CheckSource parses and resolves source text, without following loads.
func CheckSource(name string, src []byte) error {
	names := predeclaredNames()
	_, _, err := starlark.SourceProgramOptions(scenarioFileOptions, name, src, func(n string) bool { return names[n] })
	return err
}

// predeclaredNames is the set of globals a scenario may reference. It MUST
// stay in sync with the keys of predeclared(); TestPredeclaredNamesInSync
// enforces it.
func predeclaredNames() map[string]bool {
	names := []string{
		"HOST_ARCH", "log", "sleep", "skip", "require_env", "getenv", "host_ipv4", "temp_dir", "read_file",
		"write_file", "path_exists", "file_sha256", "which", "ssh_public_key",
		"fail", "assert_eq", "assert_true", "assert_contains",
		"overlay", "vm", "start", "stop", "run", "json",
	}
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

type builtinFn func(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error)

func builtin(name string, fn builtinFn) *starlark.Builtin {
	return starlark.NewBuiltin(name, func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
		return fn(args, kwargs)
	})
}

func (h *Harness) predeclared() starlark.StringDict {
	b := func(name string, fn builtinFn) starlark.Value { return builtin(name, fn) }
	return starlark.StringDict{
		"HOST_ARCH":       starlark.String(runtime.GOARCH),
		"json":            starlarkjson.Module, // json.encode, json.decode, json.indent
		"log":             b("log", h.bLog),
		"sleep":           b("sleep", h.bSleep),
		"skip":            b("skip", h.bSkip),
		"require_env":     b("require_env", h.bRequireEnv),
		"getenv":          b("getenv", h.bGetenv),
		"host_ipv4":       b("host_ipv4", h.bHostIPv4),
		"temp_dir":        b("temp_dir", h.bTempDir),
		"read_file":       b("read_file", h.bReadFile),
		"write_file":      b("write_file", h.bWriteFile),
		"path_exists":     b("path_exists", h.bPathExists),
		"file_sha256":     b("file_sha256", h.bFileSHA256),
		"which":           b("which", h.bWhich),
		"ssh_public_key":  b("ssh_public_key", h.bSSHPublicKey),
		"fail":            b("fail", h.bFail),
		"assert_eq":       b("assert_eq", h.bAssertEq),
		"assert_true":     b("assert_true", h.bAssertTrue),
		"assert_contains": b("assert_contains", h.bAssertContains),
		"overlay":         b("overlay", h.bOverlay),
		"vm":              b("vm", h.bVM),
		"start":           b("start", h.bStart),
		"stop":            b("stop", h.bStop),
		"run":             b("run", h.bRun),
	}
}

// RunFile executes a scenario file. Every VM it started is stopped, and its
// overlays closed, before RunFile returns, whatever the outcome. A skip is
// returned as a *SkipError (see SkipReason); other errors carry the Starlark
// call stack.
func (h *Harness) RunFile(ctx context.Context, path string) error {
	if h.opts.Dir == "" {
		return errors.New("e2e: Options.Dir is required")
	}
	h.ctx = ctx
	thread := &starlark.Thread{
		Name:  path,
		Load:  h.load,
		Print: func(_ *starlark.Thread, msg string) { fmt.Fprintln(h.out, msg) },
	}
	_, err := starlark.ExecFileOptions(scenarioFileOptions, thread, path, nil, h.predeclared())
	failed := false
	if reason, skipped := SkipReason(err); skipped {
		err = &SkipError{Reason: reason}
	} else if err != nil {
		err = withStack(err)
		failed = true
	}
	if terr := h.teardown(failed); terr != nil {
		if err == nil {
			err = terr
		} else {
			err = errors.Join(err, terr)
		}
	}
	return err
}

// TailsShown reports whether an error already carries the log tails of the
// scenario's runs.
func (h *Harness) TailsShown() bool { return h.tailsShown }

func (h *Harness) logf(format string, a ...any) {
	fmt.Fprintf(h.out, format+"\n", a...)
}

// --- generic builtins -------------------------------------------------------

func (h *Harness) bLog(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var msg string
	if err := starlark.UnpackArgs("log", args, kwargs, "msg", &msg); err != nil {
		return nil, err
	}
	h.logf("• %s", msg)
	return starlark.None, nil
}

func (h *Harness) bSleep(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var seconds starlark.Value
	if err := starlark.UnpackArgs("sleep", args, kwargs, "seconds", &seconds); err != nil {
		return nil, err
	}
	f, ok := starlark.AsFloat(seconds)
	if !ok || f < 0 {
		return nil, fmt.Errorf("sleep: seconds must be a non-negative number, got %s", seconds)
	}
	select {
	case <-time.After(time.Duration(f * float64(time.Second))):
	case <-h.ctx.Done():
		return nil, h.ctx.Err()
	}
	return starlark.None, nil
}

func (h *Harness) bSkip(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var reason string
	if err := starlark.UnpackArgs("skip", args, kwargs, "reason", &reason); err != nil {
		return nil, err
	}
	return nil, &SkipError{Reason: reason}
}

func (h *Harness) bRequireEnv(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var name string
	if err := starlark.UnpackArgs("require_env", args, kwargs, "name", &name); err != nil {
		return nil, err
	}
	if v, ok := h.opts.Getenv(name); ok && v != "" {
		return starlark.String(v), nil
	}
	return nil, &SkipError{Reason: "environment variable " + name + " is not set"}
}

func (h *Harness) bGetenv(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var name, def string
	if err := starlark.UnpackArgs("getenv", args, kwargs, "name", &name, "default?", &def); err != nil {
		return nil, err
	}
	if v, ok := h.opts.Getenv(name); ok && v != "" {
		return starlark.String(v), nil
	}
	return starlark.String(def), nil
}

func (h *Harness) bHostIPv4(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if err := starlark.UnpackArgs("host_ipv4", args, kwargs); err != nil {
		return nil, err
	}
	return starlark.String(h.opts.HostIPv4()), nil
}

// hostIPv4 returns the first non-loopback, non-link-local IPv4 address, or "".
func hostIPv4() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
			return n.IP.String()
		}
	}
	return ""
}

func (h *Harness) bTempDir(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if err := starlark.UnpackArgs("temp_dir", args, kwargs); err != nil {
		return nil, err
	}
	h.tempN++
	dir := filepath.Join(h.opts.Dir, "tmp", fmt.Sprintf("%03d", h.tempN))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	return starlark.String(dir), nil
}

func (h *Harness) bReadFile(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var path string
	var def starlark.Value
	if err := starlark.UnpackArgs("read_file", args, kwargs, "path", &path, "default?", &def); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if def != nil && errors.Is(err, os.ErrNotExist) {
			return def, nil
		}
		return nil, err
	}
	return starlark.String(data), nil
}

// bWriteFile implements write_file(path, content, mode=0o644). The path must
// lie inside the scenario artifact directory (typically under temp_dir()), so
// a scenario cannot write elsewhere on the host. Returns the path.
func (h *Harness) bWriteFile(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var path, content string
	mode := 0o644
	if err := starlark.UnpackArgs("write_file", args, kwargs, "path", &path, "content", &content, "mode?", &mode); err != nil {
		return nil, err
	}
	if mode < 0 || mode > 0o777 {
		return nil, fmt.Errorf("write_file: mode %#o is not a permission mode", mode)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	root, err := filepath.Abs(h.opts.Dir)
	if err != nil {
		return nil, err
	}
	if rel, err := filepath.Rel(root, abs); err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("write_file: %s is outside the scenario directory %s; use temp_dir()", path, root)
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(abs, []byte(content), os.FileMode(mode)); err != nil {
		return nil, err
	}
	if err := os.Chmod(abs, os.FileMode(mode)); err != nil {
		return nil, err
	}
	return starlark.String(abs), nil
}

// bPathExists implements path_exists(path): whether anything (file,
// directory, socket, symlink) exists at path.
func (h *Harness) bPathExists(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var path string
	if err := starlark.UnpackArgs("path_exists", args, kwargs, "path", &path); err != nil {
		return nil, err
	}
	_, err := os.Lstat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return starlark.Bool(err == nil), nil
}

// bFileSHA256 implements file_sha256(path): the hex SHA-256 of a file, for
// example to show a firmware template was not modified by a run.
func (h *Harness) bFileSHA256(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var path string
	if err := starlark.UnpackArgs("file_sha256", args, kwargs, "path", &path); err != nil {
		return nil, err
	}
	digest, err := image.Digest(h.ctx, path)
	if err != nil {
		return nil, fmt.Errorf("file_sha256: %w", err)
	}
	return starlark.String(digest), nil
}

// bWhich implements which(name): the path of an executable on PATH, or "".
func (h *Harness) bWhich(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var name string
	if err := starlark.UnpackArgs("which", args, kwargs, "name", &name); err != nil {
		return nil, err
	}
	path, err := exec.LookPath(name)
	if err != nil {
		return starlark.String(""), nil
	}
	return starlark.String(path), nil
}

// bSSHPublicKey implements ssh_public_key(): a freshly generated ed25519
// public key in authorized_keys format. The private half is discarded; the
// key is for delivery checks (is it installed in the guest?), not logins.
func (h *Harness) bSSHPublicKey(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if err := starlark.UnpackArgs("ssh_public_key", args, kwargs); err != nil {
		return nil, err
	}
	_, key, err := verify.Key()
	if err != nil {
		return nil, err
	}
	return starlark.String(key), nil
}

func (h *Harness) bFail(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var msg string
	if err := starlark.UnpackArgs("fail", args, kwargs, "msg", &msg); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("scenario failed: %s", msg)
}

func (h *Harness) bAssertEq(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var a, b starlark.Value
	var msg string
	if err := starlark.UnpackArgs("assert_eq", args, kwargs, "got", &a, "want", &b, "msg?", &msg); err != nil {
		return nil, err
	}
	eq, err := starlark.Equal(a, b)
	if err != nil {
		return nil, err
	}
	if !eq {
		return nil, fmt.Errorf("assert_eq failed: got %s, want %s%s", a.String(), b.String(), suffix(msg))
	}
	return starlark.None, nil
}

func (h *Harness) bAssertTrue(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var v starlark.Value
	var msg string
	if err := starlark.UnpackArgs("assert_true", args, kwargs, "cond", &v, "msg?", &msg); err != nil {
		return nil, err
	}
	if !bool(v.Truth()) {
		return nil, fmt.Errorf("assert_true failed%s", suffix(msg))
	}
	return starlark.None, nil
}

func (h *Harness) bAssertContains(args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var s, sub, msg string
	if err := starlark.UnpackArgs("assert_contains", args, kwargs, "haystack", &s, "needle", &sub, "msg?", &msg); err != nil {
		return nil, err
	}
	if !strings.Contains(s, sub) {
		return nil, fmt.Errorf("assert_contains failed: %q does not contain %q%s", s, sub, suffix(msg))
	}
	return starlark.None, nil
}

func suffix(msg string) string {
	if msg == "" {
		return ""
	}
	return ": " + msg
}

// --- teardown ---------------------------------------------------------------

// teardown stops every VM still held, then closes the overlays. scenarioFailed
// makes the release an error, so each held session is recorded as failed and
// its guest diagnostics are collected. A VM that was still running although
// the scenario passed is reported: scenarios must call stop.
func (h *Harness) teardown(scenarioFailed bool) error {
	var errs []error
	var stragglers []*vmValue
	for _, v := range h.vms {
		if v.state == vmRunning {
			stragglers = append(stragglers, v)
		}
	}
	var releaseErr error
	if scenarioFailed {
		releaseErr = errors.New("the scenario failed while this session was held")
	}
	var wg sync.WaitGroup
	for _, v := range stragglers {
		v.releaseHold(releaseErr)
		wg.Add(1)
		go func() { defer wg.Done(); <-v.done }()
	}
	wg.Wait()
	for _, v := range stragglers {
		v.state = vmStopped
		if !scenarioFailed {
			h.logf("! vm %s was still running at the end of the scenario; it was stopped (call stop)", v.name)
			if err := v.verdict(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	for _, o := range h.overlays {
		if err := o.close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// tails renders the log tails of every run of the scenario.
func (h *Harness) tails() string {
	h.tailsShown = true
	return renderTails(h.opts.Dir)
}

// renderTails renders the key log tails of every run under dir.
func renderTails(dir string) string { return artifacts.RenderRunTails(dir) }
