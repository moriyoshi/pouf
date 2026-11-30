// SPDX-License-Identifier: MIT OR Apache-2.0

package verify

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"pouf/internal/provider"
	"pouf/internal/provider/ec2"
	"pouf/internal/report"
)

// guestHandler answers one exec request. Returning drop closes the whole
// connection without an exit status.
type guestHandler func(cmd string, stdout, stderr io.Writer) (exit uint32, drop bool)

// runGuest runs Verify against an in-process SSH server. The cloud-init probe
// is answered as complete; every other command goes to handle.
func runGuest(t *testing.T, commands []string, handle guestHandler) (Result, error, string) {
	t.Helper()
	identity, _ := ec2.NewIdentity("i-0123456789abcdef0")
	signer, _, err := Key()
	if err != nil {
		t.Fatal(err)
	}
	hostKey, _, err := Key()
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	t.Cleanup(func() { close(release); listener.Close() })
	config := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if string(key.Marshal()) != string(signer.PublicKey().Marshal()) {
			return nil, fmt.Errorf("wrong key")
		}
		return nil, nil
	}}
	config.AddHostKey(hostKey)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serveGuest(conn, config, identity, handle)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	dir := t.TempDir()
	result, verr := Verify(ctx, Options{
		User: "debian", Signer: signer, Identity: identity, InstanceID: identity.InstanceID, Directory: dir, Commands: commands,
		Dial: func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
		},
	})
	return result, verr, dir
}

func serveGuest(conn net.Conn, config *ssh.ServerConfig, identity *provider.Identity, handle guestHandler) {
	server, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		conn.Close()
		return
	}
	defer server.Close()
	go ssh.DiscardRequests(requests)
	for channel := range channels {
		ch, reqs, err := channel.Accept()
		if err != nil {
			return
		}
		go func() {
			defer ch.Close()
			for req := range reqs {
				if req.Type != "exec" {
					req.Reply(false, nil)
					continue
				}
				var exec struct{ Command string }
				if ssh.Unmarshal(req.Payload, &exec) != nil {
					return
				}
				req.Reply(true, nil)
				exit, drop := uint32(0), false
				if strings.Contains(exec.Command, "python3 -c") {
					data, _ := json.Marshal(Evidence{Complete: true, Datasource: "DataSourceEc2Local", InstanceID: identity.InstanceID, Manufacturer: identity.Manufacturer, UUID: identity.UUID})
					ch.Write(data)
				} else {
					exit, drop = handle(exec.Command, ch, ch.Stderr())
				}
				if drop {
					server.Close()
					return
				}
				ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{exit}))
				return
			}
		}()
	}
}

// diagHandler is a healthy guest: sudo works and diagnostics print a line.
func diagHandler(fail map[string]uint32) guestHandler {
	return func(cmd string, stdout, stderr io.Writer) (uint32, bool) {
		switch {
		case strings.Contains(cmd, "sudo -n true"):
			io.WriteString(stdout, "sudo\n")
		case strings.HasPrefix(cmd, "fail"):
			io.WriteString(stderr, "boom\n")
			return 3, false
		default:
			fmt.Fprintf(stdout, "output of %s\n", cmd)
		}
		for sub, code := range fail {
			if strings.Contains(cmd, sub) {
				return code, false
			}
		}
		return 0, false
	}
}

func readAssertions(t *testing.T, dir string) []assertionRecord {
	t.Helper()
	f, err := os.Open(filepath.Join(dir, "assertions.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []assertionRecord
	scanner := bufio.NewScanner(f)
	scanner.Buffer(nil, 4<<20)
	for scanner.Scan() {
		var rec assertionRecord
		if err := json.Unmarshal(scanner.Bytes(), &rec); err != nil {
			t.Fatal(err)
		}
		out = append(out, rec)
	}
	return out
}

func readIndex(t *testing.T, dir string) diagIndex {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "guest-diagnostics", "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	var idx diagIndex
	if err := json.Unmarshal(data, &idx); err != nil {
		t.Fatal(err)
	}
	return idx
}

func TestAssertionsJSONLRecordsExitStatusesAndTruncation(t *testing.T) {
	handler := func(cmd string, stdout, stderr io.Writer) (uint32, bool) {
		switch cmd {
		case "big":
			stdout.Write([]byte(strings.Repeat("x", 300*1024)))
		case "drop":
			return 0, true
		case "fail":
			io.WriteString(stdout, "out\n")
			io.WriteString(stderr, "err\n")
			return 7, false
		default:
			io.WriteString(stdout, "ok\n")
		}
		return 0, false
	}
	_, err, dir := runGuest(t, []string{"true", "big", "fail"}, handler)
	if err == nil {
		t.Fatal("expected assertion failure")
	}
	recs := readAssertions(t, dir)
	if len(recs) != 3 {
		t.Fatalf("records: %+v", recs)
	}
	if r := recs[0]; r.Index != 1 || r.Command != "true" || r.ExitStatus != 0 || r.Stdout != "ok\n" || r.Error != "" || r.Truncated {
		t.Fatalf("success record: %+v", r)
	}
	if _, err := time.Parse(time.RFC3339Nano, recs[0].Start); err != nil {
		t.Fatal(err)
	}
	if r := recs[1]; r.ExitStatus != 0 || len(r.Stdout) != 256*1024 || !r.Truncated {
		t.Fatalf("truncation record: status %d len %d truncated %t", r.ExitStatus, len(r.Stdout), r.Truncated)
	}
	if r := recs[2]; r.Index != 3 || r.ExitStatus != 7 || r.Stdout != "out\n" || r.Stderr != "err\n" || r.Error != "" {
		t.Fatalf("nonzero record: %+v", r)
	}

	_, err, dir = runGuest(t, []string{"drop"}, handler)
	if err == nil {
		t.Fatal("expected connection failure")
	}
	if r := readAssertions(t, dir)[0]; r.ExitStatus != -1 || r.Error == "" {
		t.Fatalf("connection error record: %+v", r)
	}
}

func TestFailingAssertionCollectsBoundedDiagnostics(t *testing.T) {
	saved := diagBundleCap
	defer func() { diagBundleCap = saved }()
	diagBundleCap = 300 * 1024
	base := diagHandler(map[string]uint32{"cat /etc/os-release": 127})
	handler := func(cmd string, stdout, stderr io.Writer) (uint32, bool) {
		if strings.Contains(cmd, "journalctl") {
			stdout.Write([]byte(strings.Repeat("j", 300*1024)))
			return 0, false
		}
		if strings.Contains(cmd, "cloud-init.log") {
			stdout.Write([]byte(strings.Repeat("c", 300*1024)))
			return 0, false
		}
		return base(cmd, stdout, stderr)
	}
	result, err, dir := runGuest(t, []string{"fail"}, handler)
	if err == nil {
		t.Fatal("expected failure")
	}
	idx := readIndex(t, dir)
	if idx.Privilege != "sudo" || len(idx.Commands) != len(diagCommands) {
		t.Fatalf("index: %+v", idx)
	}
	var total int
	for _, e := range idx.Commands {
		if strings.Contains(e.Command, "instance-data") {
			t.Fatalf("instance data must not be collected: %+v", e)
		}
		if e.Skipped != "" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, "guest-diagnostics", e.File))
		if err != nil || len(data) != e.Bytes || !e.Privileged {
			t.Fatalf("entry %+v: %v", e, err)
		}
		total += len(data)
		switch e.Name {
		case "cloud-init-log":
			if !e.Truncated || e.Bytes != diagOutputCap {
				t.Fatalf("output cap not applied: %+v", e)
			}
		case "journal":
			if !e.Truncated || e.Bytes >= diagOutputCap {
				t.Fatalf("bundle cap not applied: %+v", e)
			}
		case "os-release":
			if e.ExitStatus != 127 {
				t.Fatalf("exit status not recorded: %+v", e)
			}
		}
	}
	if total > diagBundleCap {
		t.Fatalf("bundle %d exceeds cap %d", total, diagBundleCap)
	}
	check := result.Checks[len(result.Checks)-1]
	if check.Name != "guest-diagnostics" || check.Required || check.Status != report.Inconclusive || !strings.HasPrefix(check.Detail, "collected ") {
		t.Fatalf("check: %+v", check)
	}
}

func TestBundleCapSkipsRemainingCommands(t *testing.T) {
	saved := diagBundleCap
	defer func() { diagBundleCap = saved }()
	diagBundleCap = 50
	_, err, dir := runGuest(t, []string{"fail"}, diagHandler(nil))
	if err == nil {
		t.Fatal("expected failure")
	}
	idx := readIndex(t, dir)
	var bytes, skipped int
	for _, e := range idx.Commands {
		bytes += e.Bytes
		if e.Skipped == "bundle size cap reached" {
			skipped++
		}
	}
	if bytes > 50 || skipped == 0 {
		t.Fatalf("bytes %d skipped %d", bytes, skipped)
	}
}

func TestSuccessfulRunCollectsNoDiagnostics(t *testing.T) {
	result, err, dir := runGuest(t, []string{"true"}, diagHandler(nil))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "guest-diagnostics")); !os.IsNotExist(err) {
		t.Fatalf("diagnostics directory exists on success: %v", err)
	}
	for _, c := range result.Checks {
		if c.Name == "guest-diagnostics" {
			t.Fatal("unexpected guest-diagnostics check")
		}
	}
}

func TestHangingDiagnosticsHitDeadlinesWithinBudget(t *testing.T) {
	savedCmd, savedBudget := diagCommandTimeout, diagBudget
	defer func() { diagCommandTimeout, diagBudget = savedCmd, savedBudget }()
	diagCommandTimeout, diagBudget = 100*time.Millisecond, 350*time.Millisecond
	base := diagHandler(nil)
	hang := make(chan struct{})
	t.Cleanup(func() { close(hang) })
	handler := func(cmd string, stdout, stderr io.Writer) (uint32, bool) {
		if strings.HasPrefix(cmd, "sudo -n sh -c") || !strings.HasPrefix(cmd, "fail") && !strings.Contains(cmd, "sudo -n true") {
			<-hang
		}
		return base(cmd, stdout, stderr)
	}
	start := time.Now()
	_, err, dir := runGuest(t, []string{"fail"}, handler)
	if err == nil {
		t.Fatal("expected failure")
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("diagnostics took %s", elapsed)
	}
	idx := readIndex(t, dir)
	var timedOut, skipped int
	for _, e := range idx.Commands {
		if e.ExitStatus == -1 && strings.Contains(e.Error, "deadline") {
			timedOut++
		}
		if e.Skipped == "total diagnostics budget exhausted" {
			skipped++
		}
	}
	if timedOut == 0 || skipped == 0 || len(idx.Commands) != len(diagCommands) {
		t.Fatalf("timed out %d skipped %d of %d", timedOut, skipped, len(idx.Commands))
	}
}

func TestDiagnosticsDoNotChangeVerdict(t *testing.T) {
	saved := diagnosticsEnabled
	defer func() { diagnosticsEnabled = saved }()
	required := func(r Result) []report.Check {
		var out []report.Check
		for _, c := range r.Checks {
			if c.Required {
				out = append(out, c)
			}
		}
		return out
	}
	diagnosticsEnabled = true
	with, withErr, dir := runGuest(t, []string{"true", "fail"}, diagHandler(nil))
	if _, err := os.Stat(filepath.Join(dir, "guest-diagnostics", "index.json")); err != nil {
		t.Fatal(err)
	}
	diagnosticsEnabled = false
	without, withoutErr, dir := runGuest(t, []string{"true", "fail"}, diagHandler(nil))
	if _, err := os.Stat(filepath.Join(dir, "guest-diagnostics")); !os.IsNotExist(err) {
		t.Fatal("diagnostics collected while disabled")
	}
	if withErr == nil || withoutErr == nil || withErr.Error() != withoutErr.Error() {
		t.Fatalf("errors differ: %v vs %v", withErr, withoutErr)
	}
	a, b := required(with), required(without)
	if fmt.Sprint(a) != fmt.Sprint(b) {
		t.Fatalf("required checks differ:\n%v\n%v", a, b)
	}
}
