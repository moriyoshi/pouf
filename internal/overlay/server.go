// SPDX-License-Identifier: MIT OR Apache-2.0

package overlay

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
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
	// Subnet is the overlay subnet; the zero value keeps the default
	// 10.0.2.0/24 addressing. See network.FabricConfig.Subnet.
	Subnet netip.Prefix
	// Base holds one directory per network. Trusted is its already-trusted
	// ancestor; see EnsureDir. Use DefaultBase for both.
	Base, Trusted string
	// Egress enables policy-controlled egress for every guest on the
	// overlay; nil denies it. The caller owns Egress.Trace and closes it
	// after the server stops.
	Egress *network.EgressConfig

	// Fabric, when set, is served instead of a new fabric; MTU, Subnet and
	// Egress are then ignored. The caller owns it: Close detaches the
	// daemon's sessions but leaves the fabric open, and the caller closes
	// it only after Close returns. Provider must match the fabric's.
	Fabric *network.Fabric
	// Cluster names the `pouf cluster up` that owns Fabric. Status reports
	// it, and a down request is refused with a hint to stop the cluster.
	Cluster string
	// Reserved lists instance names only the fabric's owner attaches, such
	// as a cluster's own instances; a session for one is refused.
	Reserved []string
}

// Server is a running overlay daemon.
type Server struct {
	cfg    Config
	dir    string
	sock   string
	fabric *network.Fabric
	owned  bool // the server created fabric and closes it
	ln     net.Listener
	// reserved holds Config.Reserved.
	reserved map[string]bool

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
// daemon, replaces a stale socket, creates the fabric (unless cfg.Fabric
// is set) and starts listening.
func NewServer(ctx context.Context, cfg Config) (*Server, error) {
	switch cfg.Provider {
	case "ec2", "gce", "azure", "none":
	default:
		return nil, fmt.Errorf("provider %q must be ec2, gce, azure or none", cfg.Provider)
	}
	if err := validName(cfg.Name); err != nil {
		return nil, err
	}
	provider := normProvider(cfg.Provider)
	if cfg.Fabric != nil {
		if fc := cfg.Fabric.Config(); fc.Name != cfg.Name || fc.Provider != provider {
			return nil, fmt.Errorf("overlay %q (%s) cannot serve fabric %q (provider %q)", cfg.Name, cfg.Provider, fc.Name, fc.Provider)
		}
	}
	dir := NetworkDir(cfg.Base, cfg.Name)
	if err := EnsureDir(dir, cfg.Trusted); err != nil {
		return nil, err
	}
	sock := filepath.Join(dir, ControlSocketName)
	if err := claimSocket(ctx, sock, fmt.Sprintf("overlay %q", cfg.Name)); err != nil {
		return nil, err
	}
	fctx, cancel := context.WithCancel(ctx)
	fab, owned := cfg.Fabric, false
	if fab == nil {
		var err error
		fab, err = network.NewFabric(fctx, network.FabricConfig{
			Name: cfg.Name, Provider: provider, MTU: cfg.MTU, Subnet: cfg.Subnet,
			Metadata: provider != "", WireServer: provider == "azure", HostPlugin: provider == "azure",
			Egress: cfg.Egress,
		})
		if err != nil {
			cancel()
			return nil, err
		}
		owned = true
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		if owned {
			fab.Close()
		}
		cancel()
		return nil, err
	}
	_ = os.Chmod(sock, 0o600)
	s := &Server{
		cfg: cfg, dir: dir, sock: sock, fabric: fab, owned: owned, ln: ln, ctx: fctx, cancel: cancel,
		reserved: map[string]bool{}, sessions: map[string]*session{}, conns: map[net.Conn]struct{}{},
		acceptDone: make(chan struct{}), done: make(chan struct{}),
	}
	for _, n := range cfg.Reserved {
		s.reserved[n] = true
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

// Snapshot is the fabric snapshot: subnet, gateway, leases and counters.
func (s *Server) Snapshot() network.FabricSnapshot { return s.fabric.Snapshot() }

// SocketPath is the control socket.
func (s *Server) SocketPath() string { return s.sock }

// Done is closed once the daemon has fully stopped.
func (s *Server) Done() <-chan struct{} { return s.done }

// Wait blocks until the daemon stops.
func (s *Server) Wait() { <-s.done }

// Close stops the daemon: it detaches every port, closes the fabric (unless
// the caller supplied it) and removes the socket and per-run artifacts.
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
		if s.owned {
			s.fabric.Close()
		}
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
		if s.cfg.Cluster != "" {
			_ = writeJSON(c, message{Error: fmt.Sprintf("owned by cluster %q; stop it with: pouf cluster down %s", s.cfg.Cluster, s.cfg.Cluster)})
			return
		}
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
	return &Status{Name: s.cfg.Name, Provider: p, MTU: cfg.MTU, PID: os.Getpid(), Socket: s.sock, Egress: snap.Egress, Cluster: s.cfg.Cluster, Fabric: snap}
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
	if s.reserved[req.Instance] {
		owner := fmt.Sprintf("overlay %q", s.cfg.Name)
		if s.cfg.Cluster != "" {
			owner = fmt.Sprintf("cluster %q", s.cfg.Cluster)
		}
		_ = writeJSON(c, message{Error: fmt.Sprintf("instance name %q is reserved by %s; choose another --instance-name", req.Instance, owner)})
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
