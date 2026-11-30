// SPDX-License-Identifier: MIT OR Apache-2.0

package overlay

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"pouf/internal/network"
)

// Config configures a daemon.
type Config struct {
	Name     string
	Provider string // "ec2", "gce", "azure" or "none"
	MTU      uint16 // 0 means the default
	// Base holds one directory per network. Trusted is its already-trusted
	// ancestor; see EnsureDir. Use DefaultBase for both.
	Base, Trusted string
	// Egress enables policy-controlled egress for every guest on the
	// overlay; nil denies it. The caller owns Egress.Trace and closes it
	// after the server stops.
	Egress *network.EgressConfig
}

// Server is a running overlay daemon.
type Server struct {
	cfg    Config
	dir    string
	sock   string
	fabric *network.Fabric
	ln     net.Listener

	ctx    context.Context
	cancel context.CancelFunc

	mu       sync.Mutex
	sessions map[string]*session
	conns    map[net.Conn]struct{}
	closed   bool

	wg         sync.WaitGroup // connection handlers
	acceptDone chan struct{}
	done       chan struct{}
	closeOnce  sync.Once
}

// Ping asks the daemon behind a control socket for its status.
func Ping(ctx context.Context, sock string) (*Status, error) {
	c, err := dialControl(ctx, sock)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	m, err := roundTrip(ctx, c, request{Op: opStatus}, 5*time.Second)
	if err != nil {
		return nil, err
	}
	if m.Status == nil {
		return nil, errors.New("overlay daemon sent no status")
	}
	return m.Status, nil
}

// NewServer prepares the runtime directory, refuses to start over a live
// daemon, replaces a stale socket, creates the fabric and starts listening.
func NewServer(ctx context.Context, cfg Config) (*Server, error) {
	switch cfg.Provider {
	case "ec2", "gce", "azure", "none":
	default:
		return nil, fmt.Errorf("provider %q must be ec2, gce, azure or none", cfg.Provider)
	}
	if err := validName(cfg.Name); err != nil {
		return nil, err
	}
	dir := NetworkDir(cfg.Base, cfg.Name)
	if err := EnsureDir(dir, cfg.Trusted); err != nil {
		return nil, err
	}
	sock := filepath.Join(dir, ControlSocketName)
	if fi, err := os.Lstat(sock); err == nil {
		if fi.Mode()&fs.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", sock)
		}
		pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		_, perr := Ping(pctx, sock)
		cancel()
		if perr == nil {
			return nil, fmt.Errorf("overlay %q is already running (%s)", cfg.Name, sock)
		}
		// Only a socket nobody answers on is stale.
		if c, derr := net.DialTimeout("unix", sock, time.Second); derr == nil {
			_ = c.Close()
			return nil, fmt.Errorf("overlay %q: %s is in use but does not answer: %v", cfg.Name, sock, perr)
		}
		if err := os.Remove(sock); err != nil {
			return nil, err
		}
	}
	provider := normProvider(cfg.Provider)
	fctx, cancel := context.WithCancel(ctx)
	fab, err := network.NewFabric(fctx, network.FabricConfig{
		Name: cfg.Name, Provider: provider, MTU: cfg.MTU,
		Metadata: provider != "", WireServer: provider == "azure", HostPlugin: provider == "azure",
		Egress: cfg.Egress,
	})
	if err != nil {
		cancel()
		return nil, err
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		fab.Close()
		cancel()
		return nil, err
	}
	_ = os.Chmod(sock, 0o600)
	s := &Server{
		cfg: cfg, dir: dir, sock: sock, fabric: fab, ln: ln, ctx: fctx, cancel: cancel,
		sessions: map[string]*session{}, conns: map[net.Conn]struct{}{},
		acceptDone: make(chan struct{}), done: make(chan struct{}),
	}
	go s.acceptLoop()
	context.AfterFunc(fctx, s.Close)
	return s, nil
}

func validName(name string) error {
	if !validOverlayName(name) {
		return fmt.Errorf("overlay name %q must be a lowercase DNS label", name)
	}
	return nil
}

// SocketPath is the control socket.
func (s *Server) SocketPath() string { return s.sock }

// Done is closed once the daemon has fully stopped.
func (s *Server) Done() <-chan struct{} { return s.done }

// Wait blocks until the daemon stops.
func (s *Server) Wait() { <-s.done }

// Close stops the daemon: it detaches every port, closes the fabric and
// removes the socket and per-run artifacts.
func (s *Server) Close() {
	s.closeOnce.Do(func() {
		s.cancel()
		_ = s.ln.Close()
		<-s.acceptDone
		s.mu.Lock()
		s.closed = true
		for c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()
		s.wg.Wait()
		s.fabric.Close()
		_ = os.Remove(s.sock)
		if ports, _ := filepath.Glob(filepath.Join(s.dir, "p*.sock")); ports != nil {
			for _, p := range ports {
				_ = os.Remove(p)
			}
		}
		_ = os.Remove(s.dir) // only if empty
		close(s.done)
	})
}

func (s *Server) track(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.conns[c] = struct{}{}
	return true
}

func (s *Server) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
}

func (s *Server) acceptLoop() {
	defer close(s.acceptDone)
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
			defer s.untrack(c)
			defer c.Close()
			s.handle(c)
		}()
	}
}

func (s *Server) handle(c net.Conn) {
	if err := checkPeer(c); err != nil {
		_ = writeJSON(c, message{Error: err.Error()})
		return
	}
	_ = c.SetReadDeadline(time.Now().Add(handshakeTimeout))
	var req request
	if err := readJSON(c, &req); err != nil {
		_ = writeJSON(c, message{Error: err.Error()})
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	switch req.Op {
	case opStatus:
		_ = writeJSON(c, message{OK: true, Status: s.status()})
	case opDown:
		_ = writeJSON(c, message{OK: true})
		go s.Close()
	case opSession:
		s.serveSession(c, req)
	case opSnapshot, opSSH, opWait:
		sess := s.lookup(req.Session)
		if sess == nil {
			_ = writeJSON(c, message{Error: "unknown session"})
			return
		}
		switch req.Op {
		case opSnapshot:
			snap := sess.att.Snapshot()
			_ = writeJSON(c, message{OK: true, Snapshot: &snap})
		case opSSH:
			s.serveSSH(c, sess)
		case opWait:
			s.serveWait(c, sess)
		}
	default:
		_ = writeJSON(c, message{Error: fmt.Sprintf("unknown op %q", req.Op)})
	}
}

func (s *Server) status() *Status {
	cfg := s.fabric.Config()
	p := s.cfg.Provider
	snap := s.fabric.Snapshot()
	return &Status{Name: s.cfg.Name, Provider: p, MTU: cfg.MTU, PID: os.Getpid(), Socket: s.sock, Egress: snap.Egress, Fabric: snap}
}

func (s *Server) lookup(id string) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions[id]
}

// session is one run's lease: an attachment bound to a control connection.
type session struct {
	id      string
	att     *network.Attachment
	ctx     context.Context
	cancel  context.CancelFunc
	out     chan message
	started atomic.Bool
	offered [3]atomic.Bool // metadata, WireServer, host plugin
}

// proxy returns the attachment handler for one service. Until the run sends
// start it answers 503; a service the run does not offer answers 404.
func (sess *session) proxy(idx int, service string, rp *httputil.ReverseProxy) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !sess.started.Load() {
			http.Error(w, "instance services are starting", http.StatusServiceUnavailable)
			return
		}
		if !sess.offered[idx].Load() {
			http.NotFound(w, r)
			return
		}
		r.Header.Set(serviceHeader, service)
		rp.ServeHTTP(w, r)
	})
}

func (s *Server) serveSession(c net.Conn, req request) {
	cfg := s.fabric.Config()
	if normProvider(req.Provider) != cfg.Provider {
		_ = writeJSON(c, message{Error: fmt.Sprintf("overlay %q serves provider %q, not %q", cfg.Name, s.cfg.Provider, req.Provider)})
		return
	}
	if req.MTU != 0 && req.MTU != cfg.MTU {
		_ = writeJSON(c, message{Error: fmt.Sprintf("overlay %q has MTU %d, not %d", cfg.Name, cfg.MTU, req.MTU)})
		return
	}
	if !filepath.IsAbs(req.ServicesSocket) {
		_ = writeJSON(c, message{Error: "services socket must be an absolute path"})
		return
	}
	id := newID()
	ctx, cancel := context.WithCancel(s.ctx)
	sess := &session{id: id, ctx: ctx, cancel: cancel, out: make(chan message, 64)}
	defer cancel()

	servicesSock := req.ServicesSocket
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", servicesSock)
		},
		MaxIdleConnsPerHost: 4,
	}
	defer transport.CloseIdleConnections()
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			// Out.Host keeps the guest's Host header.
			pr.Out.URL = &url.URL{Scheme: "http", Host: "pouf-services", Path: pr.In.URL.Path, RawPath: pr.In.URL.RawPath, RawQuery: pr.In.URL.RawQuery}
			pr.Out.Header.Set(serviceHeader, pr.In.Header.Get(serviceHeader))
		},
		Transport: transport,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "instance services unavailable", http.StatusBadGateway)
		},
	}
	ac := network.AttachConfig{
		Name:       req.Instance,
		SocketPath: filepath.Join(s.dir, "p"+id[:8]+".sock"),
	}
	if cfg.Metadata {
		ac.Metadata = sess.proxy(0, "metadata", rp)
	}
	if cfg.WireServer {
		ac.WireServer = sess.proxy(1, "wire", rp)
	}
	if cfg.HostPlugin {
		ac.HostPlugin = sess.proxy(2, "host", rp)
	}
	if req.ObserveARP {
		ac.ObserveARP = func(ev network.ARPEvent) {
			select {
			case sess.out <- message{Event: eventARP, ARP: &ev}:
			default:
			}
		}
	}
	att, err := s.fabric.Attach(ac)
	if err != nil {
		_ = writeJSON(c, message{Error: err.Error()})
		return
	}
	sess.att = att
	s.mu.Lock()
	s.sessions[id] = sess
	s.mu.Unlock()
	// Detach when the stream ends for any reason, or the daemon stops.
	defer func() {
		cancel()
		s.mu.Lock()
		delete(s.sessions, id)
		s.mu.Unlock()
		att.Close()
		_ = os.Remove(ac.SocketPath)
	}()
	snap := att.Snapshot()
	if err := writeJSON(c, message{OK: true, Session: id, IP: att.IP(), MAC: att.MAC(), Port: ac.SocketPath, Snapshot: &snap}); err != nil {
		return
	}

	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	wg.Add(2)
	go func() { // writer
		defer wg.Done()
		for {
			select {
			case m := <-sess.out:
				if writeJSON(c, m) != nil {
					_ = c.Close()
					return
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() { // forward attachment failures
		defer wg.Done()
		select {
		case err := <-att.Errors():
			select {
			case sess.out <- message{Event: eventError, Error: err.Error()}:
			case <-ctx.Done():
			}
		case <-ctx.Done():
		}
	}()
	for {
		var r request
		if err := readJSON(c, &r); err != nil {
			return
		}
		if r.Op == opStart {
			sess.offered[0].Store(r.Metadata)
			sess.offered[1].Store(r.WireServer)
			sess.offered[2].Store(r.HostPlugin)
			sess.started.Store(true)
			select {
			case sess.out <- message{Event: eventStarted}:
			case <-ctx.Done():
				return
			}
		}
	}
}

func (s *Server) serveSSH(c net.Conn, sess *session) {
	ctx, cancel := context.WithTimeout(sess.ctx, 15*time.Second)
	guest, err := sess.att.DialGuestSSH(ctx)
	cancel()
	if err != nil {
		_ = writeJSON(c, message{Error: err.Error()})
		return
	}
	if err := writeJSON(c, message{OK: true}); err != nil {
		_ = guest.Close()
		return
	}
	stop := context.AfterFunc(sess.ctx, func() { _ = guest.Close(); _ = c.Close() })
	defer stop()
	splice(c, guest)
}

func (s *Server) serveWait(c net.Conn, sess *session) {
	ctx, cancel := context.WithCancel(sess.ctx)
	defer cancel()
	go func() { // the client hanging up cancels the wait
		var b [1]byte
		_, _ = c.Read(b[:])
		cancel()
	}()
	if err := sess.att.WaitGuest(ctx); err != nil {
		_ = writeJSON(c, message{Error: err.Error()})
		return
	}
	_ = writeJSON(c, message{OK: true})
}
