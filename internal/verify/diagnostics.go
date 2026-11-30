// SPDX-License-Identifier: MIT OR Apache-2.0

package verify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/ssh"

	"pouf/internal/report"
)

// Limits for the failure diagnostics bundle. They are variables only so tests
// can shrink the deadlines.
var (
	diagnosticsEnabled = true
	diagCommandTimeout = 20 * time.Second
	diagBudget         = 90 * time.Second
	diagOutputCap      = 256 * 1024
	diagBundleCap      = 4 * 1024 * 1024
)

// commandRun is the outcome of one guest command.
type commandRun struct {
	stdout, stderr []byte
	truncated      bool
	err            error
	start          time.Time
	duration       time.Duration
}

// exitStatus is the remote exit status, or -1 when the command did not
// complete normally (connection loss, cancellation, deadline).
func (r commandRun) exitStatus() int {
	var exit *ssh.ExitError
	switch {
	case r.err == nil:
		return 0
	case errors.As(r.err, &exit):
		return exit.ExitStatus()
	}
	return -1
}

// runCommand executes cmd and returns when it finishes or ctx ends. A command
// that ignores cancellation is abandoned; closing the client releases it.
func runCommand(ctx context.Context, client *ssh.Client, cmd string) (run commandRun) {
	run.start = time.Now()
	defer func() { run.duration = time.Since(run.start) }()
	session, err := client.NewSession()
	if err != nil {
		run.err = err
		return run
	}
	defer session.Close()
	var stdout, stderr boundedBuffer
	session.Stdout = &stdout
	session.Stderr = &stderr
	done := make(chan error, 1)
	if err := session.Start(cmd); err != nil {
		run.err = err
		return run
	}
	go func() { done <- session.Wait() }()
	select {
	case run.err = <-done:
	case <-ctx.Done():
	}
	if ctx.Err() != nil {
		run.err = ctx.Err()
	}
	run.stdout, run.stderr = stdout.Bytes(), stderr.Bytes()
	run.truncated = stdout.Truncated() || stderr.Truncated()
	return run
}

type assertionRecord struct {
	Index      int    `json:"index"`
	Command    string `json:"command"`
	Start      string `json:"start"`
	DurationMS int64  `json:"duration_ms"`
	ExitStatus int    `json:"exit_status"`
	Error      string `json:"error,omitempty"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	Truncated  bool   `json:"truncated,omitempty"`
}

// recordAssertion appends one JSON line to assertions.jsonl. It is evidence
// only: failures to write it never affect verification.
func recordAssertion(dir string, index int, cmd string, run commandRun) {
	rec := assertionRecord{
		Index: index + 1, Command: cmd, Start: run.start.UTC().Format(time.RFC3339Nano),
		DurationMS: run.duration.Milliseconds(), ExitStatus: run.exitStatus(),
		Stdout: string(run.stdout), Stderr: string(run.stderr), Truncated: run.truncated,
	}
	if run.exitStatus() < 0 {
		rec.Error = run.err.Error()
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return
	}
	f, err := os.OpenFile(filepath.Join(dir, "assertions.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(data, '\n'))
}

type diagCommand struct{ name, cmd string }

// diagCommands uses POSIX sh and commonly installed tools only. Missing tools
// are recorded through their exit status. /run/cloud-init/instance-data.json
// is deliberately absent: it can embed user data and cannot be redacted
// reliably here. Sensitive-by-nature files (SSH keys, tokens) are never read.
var diagCommands = []diagCommand{
	{"uname", "uname -a"},
	{"os-release", "cat /etc/os-release"},
	{"cloud-init-status", "cloud-init status --long"},
	{"cloud-init-log", "tail -n 400 /var/log/cloud-init.log"},
	{"cloud-init-output-log", "tail -n 200 /var/log/cloud-init-output.log"},
	{"journal", "journalctl -b --no-pager -n 500"},
	{"dmesg", "dmesg | tail -n 300"},
	{"ip-addr", "ip -d addr"},
	{"ip-route", "ip route"},
	{"ip-neigh", "ip neigh"},
	{"resolv-conf", "cat /etc/resolv.conf"},
	{"resolvectl", "resolvectl status"},
	{"sockets", "ss -tunap"},
	{"failed-units", "systemctl --failed --no-pager"},
}

const privilegeProbe = `if [ "$(id -u)" -eq 0 ]; then echo root; elif sudo -n true 2>/dev/null; then echo sudo; else echo none; fi`

type diagEntry struct {
	Name       string `json:"name"`
	Command    string `json:"command"`
	File       string `json:"file,omitempty"`
	Privileged bool   `json:"privileged"`
	ExitStatus int    `json:"exit_status"`
	Error      string `json:"error,omitempty"`
	DurationMS int64  `json:"duration_ms"`
	Bytes      int    `json:"bytes"`
	Truncated  bool   `json:"truncated,omitempty"`
	Skipped    string `json:"skipped,omitempty"`
}

type diagIndex struct {
	Started   string      `json:"started"`
	Privilege string      `json:"privilege"` // root, sudo, none, or unknown
	Skipped   string      `json:"skipped,omitempty"`
	Commands  []diagEntry `json:"commands"`
}

// collectGuestDiagnostics writes a bounded bundle of guest state into
// <dir>/guest-diagnostics. It never alters the verification verdict: its only
// visible effect on result is one non-required informational check.
func collectGuestDiagnostics(ctx context.Context, client *ssh.Client, opts Options, result *Result) {
	if !diagnosticsEnabled || client == nil {
		return
	}
	idx := diagIndex{Started: time.Now().UTC().Format(time.RFC3339Nano), Privilege: "unknown", Commands: []diagEntry{}}
	dir := filepath.Join(opts.Directory, "guest-diagnostics")
	n, detail := 0, ""
	if err := os.Mkdir(dir, 0700); err != nil {
		detail = "guest diagnostics skipped: " + err.Error()
	} else {
		n = gatherDiagnostics(ctx, client, opts, result.HostKeyFingerprint, dir, &idx)
		detail = fmt.Sprintf("collected %d commands into guest-diagnostics/", n)
		if idx.Skipped != "" {
			detail = "guest diagnostics skipped: " + idx.Skipped
		}
		if data, err := json.MarshalIndent(idx, "", "  "); err == nil {
			_ = os.WriteFile(filepath.Join(dir, "index.json"), append(data, '\n'), 0600)
		}
	}
	result.Checks = append(result.Checks, report.Check{Name: "guest-diagnostics", Status: report.Inconclusive, Detail: detail})
}

func gatherDiagnostics(ctx context.Context, client *ssh.Client, opts Options, fingerprint, dir string, idx *diagIndex) int {
	base := ctx
	if ctx.Err() != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			idx.Skipped = "verification was cancelled"
			return 0
		}
		// The deadline expired and closed the client; reconnect with the pinned
		// host key on a context that outlives it.
		base = context.WithoutCancel(ctx)
		reopen := opts
		reopen.ExpectedHostKeyFingerprint = fingerprint
		c, _, err := connect(base, reopen)
		if err != nil {
			idx.Skipped = "verification deadline expired and SSH reconnect failed: " + err.Error()
			return 0
		}
		defer c.Close()
		client = c
	}
	bctx, cancel := context.WithTimeout(base, diagBudget)
	defer cancel()

	pctx, pcancel := context.WithTimeout(bctx, diagCommandTimeout)
	probe := runCommand(pctx, client, privilegeProbe)
	pcancel()
	if probe.err == nil {
		switch p := string(probe.stdout); p {
		case "root\n", "sudo\n", "none\n":
			idx.Privilege = p[:len(p)-1]
		}
	}
	remaining, collected := diagBundleCap, 0
	for i, c := range diagCommands {
		entry := diagEntry{Name: c.name, Command: c.cmd, Privileged: idx.Privilege == "sudo"}
		switch {
		case bctx.Err() != nil:
			entry.Skipped = "total diagnostics budget exhausted"
		case remaining <= 0:
			entry.Skipped = "bundle size cap reached"
		}
		if entry.Skipped == "" {
			cmd := c.cmd
			if entry.Privileged {
				cmd = "sudo -n sh -c " + quote(cmd)
			}
			cctx, ccancel := context.WithTimeout(bctx, diagCommandTimeout)
			run := runCommand(cctx, client, cmd)
			ccancel()
			entry.ExitStatus, entry.DurationMS = run.exitStatus(), run.duration.Milliseconds()
			if entry.ExitStatus < 0 {
				entry.Error = run.err.Error()
			}
			body := clip(run.stdout, diagOutputCap, &entry.Truncated)
			if len(run.stderr) > 0 {
				body = append(body, "\n--- stderr ---\n"...)
				body = append(body, clip(run.stderr, diagOutputCap, &entry.Truncated)...)
			}
			entry.Truncated = entry.Truncated || run.truncated
			if len(body) > remaining {
				body, entry.Truncated = body[:remaining], true
			}
			entry.File = fmt.Sprintf("%02d-%s.txt", i+1, c.name)
			if err := os.WriteFile(filepath.Join(dir, entry.File), body, 0600); err != nil {
				entry.File, entry.Error = "", err.Error()
			} else {
				entry.Bytes = len(body)
				remaining -= len(body)
				collected++
			}
		}
		idx.Commands = append(idx.Commands, entry)
	}
	return collected
}

func clip(b []byte, limit int, truncated *bool) []byte {
	if len(b) > limit {
		*truncated = true
		return append([]byte(nil), b[:limit]...)
	}
	return b
}
