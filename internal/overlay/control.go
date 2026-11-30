// SPDX-License-Identifier: MIT OR Apache-2.0

package overlay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// A control socket is the overlay daemon's way of being found, queried and
// stopped. ControlServer offers the same socket, with the same runtime
// directory rules (EnsureDir), peer check, stale-socket handling and wire
// format, to other long-running pouf processes such as `pouf cluster up`.
// It answers only the status and down requests.

// controlReply is the subset of message a status or down reply needs. Status
// stays raw so that each kind of process can report its own document.
type controlReply struct {
	OK     bool            `json:"ok,omitempty"`
	Error  string          `json:"error,omitempty"`
	Status json.RawMessage `json:"status,omitempty"`
}

// probe asks the process behind sock for its status and reports whether it
// answered.
func probe(ctx context.Context, sock string) (json.RawMessage, error) {
	c, err := dialControl(ctx, sock)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := writeJSON(c, request{Op: opStatus}); err != nil {
		return nil, err
	}
	var r controlReply
	if err := readJSON(c, &r); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if r.Error != "" {
		return nil, errors.New(r.Error)
	}
	return r.Status, nil
}

// claimSocket makes sock available for a new listener: it refuses a path
// that is not a socket or that a live process answers on, and removes a
// stale socket nobody answers on. label names the process in errors, for
// example `overlay "lab"`.
func claimSocket(ctx context.Context, sock, label string) error {
	fi, err := os.Lstat(sock)
	if err != nil {
		return nil
	}
	if fi.Mode()&fs.ModeSocket == 0 {
		return fmt.Errorf("%s exists and is not a socket", sock)
	}
	pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	_, perr := probe(pctx, sock)
	cancel()
	if perr == nil {
		return fmt.Errorf("%s is already running (%s)", label, sock)
	}
	// Only a socket nobody answers on is stale.
	if c, derr := net.DialTimeout("unix", sock, time.Second); derr == nil {
		_ = c.Close()
		return fmt.Errorf("%s: %s is in use but does not answer: %v", label, sock, perr)
	}
	return os.Remove(sock)
}

// ControlConfig configures a ControlServer.
type ControlConfig struct {
	// Dir is the process's runtime directory, created by EnsureDir below
	// Trusted. The socket is Dir/control.sock.
	Dir, Trusted string
	// Label names the process in errors, for example `cluster "lab"`.
	Label string
	// Status returns the document sent in reply to a status request; it
	// must be JSON-encodable.
	Status func() any
	// Down is called once per down request, after the reply is sent. It
	// must not block.
	Down func()
}

// ControlServer is a listening control socket.
type ControlServer struct {
	cfg  ControlConfig
	sock string
	ln   net.Listener

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
	wg     sync.WaitGroup
	once   sync.Once
}

// NewControlServer prepares cfg.Dir, refuses to start over a live process,
// replaces a stale socket and starts listening (socket mode 0600).
func NewControlServer(ctx context.Context, cfg ControlConfig) (*ControlServer, error) {
	if cfg.Status == nil || cfg.Down == nil {
		return nil, errors.New("control server requires Status and Down")
	}
	if err := EnsureDir(cfg.Dir, cfg.Trusted); err != nil {
		return nil, err
	}
	sock := filepath.Join(cfg.Dir, ControlSocketName)
	if err := claimSocket(ctx, sock, cfg.Label); err != nil {
		return nil, err
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sock, 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	s := &ControlServer{cfg: cfg, sock: sock, ln: ln, conns: map[net.Conn]struct{}{}}
	s.wg.Add(1)
	go s.accept()
	return s, nil
}

// SocketPath is the control socket.
func (s *ControlServer) SocketPath() string { return s.sock }

// Close stops listening, waits for request handlers and removes the socket
// and, if it is then empty, the runtime directory.
func (s *ControlServer) Close() {
	s.once.Do(func() {
		_ = s.ln.Close()
		s.mu.Lock()
		s.closed = true
		for c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()
		s.wg.Wait()
		_ = os.Remove(s.sock)
		_ = os.Remove(s.cfg.Dir) // only if empty
	})
}

func (s *ControlServer) accept() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = c.Close()
			return
		}
		s.conns[c] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go func() {
			defer s.wg.Done()
			defer func() {
				s.mu.Lock()
				delete(s.conns, c)
				s.mu.Unlock()
				_ = c.Close()
			}()
			s.handle(c)
		}()
	}
}

func (s *ControlServer) handle(c net.Conn) {
	if err := checkPeer(c); err != nil {
		_ = writeJSON(c, controlReply{Error: err.Error()})
		return
	}
	_ = c.SetDeadline(time.Now().Add(handshakeTimeout))
	var req request
	if err := readJSON(c, &req); err != nil {
		_ = writeJSON(c, controlReply{Error: err.Error()})
		return
	}
	switch req.Op {
	case opStatus:
		data, err := json.Marshal(s.cfg.Status())
		if err != nil {
			_ = writeJSON(c, controlReply{Error: err.Error()})
			return
		}
		_ = writeJSON(c, controlReply{OK: true, Status: data})
	case opDown:
		_ = writeJSON(c, controlReply{OK: true})
		s.cfg.Down()
	default:
		_ = writeJSON(c, controlReply{Error: fmt.Sprintf("unknown op %q", req.Op)})
	}
}

// QueryStatus asks the process behind sock for its status document and
// decodes it into v.
func QueryStatus(ctx context.Context, sock string, v any) error {
	raw, err := probe(ctx, sock)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return errors.New("control socket sent no status")
	}
	return json.Unmarshal(raw, v)
}

// ListControl queries the control socket of every directory under base and
// calls add with each answering socket's raw status. Directories with no
// answering process are skipped and left alone.
func ListControl(ctx context.Context, base string, add func(dir string, status json.RawMessage)) error {
	entries, err := os.ReadDir(base)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pctx, cancel := context.WithTimeout(ctx, time.Second)
		raw, err := probe(pctx, filepath.Join(base, e.Name(), ControlSocketName))
		cancel()
		if err == nil {
			add(filepath.Join(base, e.Name()), raw)
		}
	}
	return nil
}
