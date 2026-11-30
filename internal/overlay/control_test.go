// SPDX-License-Identifier: MIT OR Apache-2.0

package overlay

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestControlServerStatusDownAndClaim(t *testing.T) {
	ctx := context.Background()
	base := filepath.Join(t.TempDir(), "clusters")
	downs := make(chan struct{}, 2)
	cfg := ControlConfig{
		Dir: NetworkDir(base, "lab"), Label: `cluster "lab"`,
		Status: func() any { return map[string]any{"name": "lab", "state": "up"} },
		Down:   func() { downs <- struct{}{} },
	}
	s, err := NewControlServer(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(s.SocketPath()); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket %v %v", fi, err)
	}
	if fi, err := os.Stat(cfg.Dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir %v %v", fi, err)
	}
	var st struct{ Name, State string }
	if err := QueryStatus(ctx, s.SocketPath(), &st); err != nil || st.Name != "lab" || st.State != "up" {
		t.Fatalf("status %+v %v", st, err)
	}
	var names []string
	if err := ListControl(ctx, base, func(dir string, raw json.RawMessage) { names = append(names, filepath.Base(dir)+":"+string(raw)) }); err != nil || len(names) != 1 || !strings.HasPrefix(names[0], "lab:") {
		t.Fatalf("list %q %v", names, err)
	}
	// A second server over a live one is refused.
	if _, err := NewControlServer(ctx, cfg); err == nil || !strings.Contains(err.Error(), `cluster "lab" is already running`) {
		t.Fatalf("second server: %v", err)
	}
	if err := Down(ctx, s.SocketPath()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-downs:
	case <-time.After(5 * time.Second):
		t.Fatal("Down was not called")
	}
	s.Close()
	if _, err := os.Lstat(cfg.Dir); !os.IsNotExist(err) {
		t.Fatalf("runtime directory left behind: %v", err)
	}
	if err := QueryStatus(ctx, s.SocketPath(), &st); err == nil {
		t.Fatal("status after close")
	}

	// A stale socket nobody answers on is replaced.
	if err := EnsureDir(cfg.Dir, ""); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", filepath.Join(cfg.Dir, ControlSocketName))
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	ln.Close()
	s2, err := NewControlServer(ctx, cfg)
	if err != nil {
		t.Fatalf("stale socket: %v", err)
	}
	s2.Close()
	// A non-socket is never removed.
	if err := EnsureDir(cfg.Dir, ""); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.Dir, ControlSocketName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewControlServer(ctx, cfg); err == nil || !strings.Contains(err.Error(), "not a socket") {
		t.Fatalf("regular file: %v", err)
	}
}
