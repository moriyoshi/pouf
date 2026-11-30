// SPDX-License-Identifier: MIT OR Apache-2.0

package overlay

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"pouf/internal/network"
	"pouf/internal/qemu"
)

var validOverlayName = qemu.ValidOverlayName

// servicesSocketName is created next to the run's network socket.
const servicesSocketName = "overlay-services.sock"

func dialControl(ctx context.Context, sock string) (net.Conn, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	c, err := d.DialContext(ctx, "unix", sock)
	if err != nil {
		return nil, err
	}
	if err := checkPeer(c); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// roundTrip sends one request and reads one reply. timeout 0 waits for ctx
// alone. The connection is left with no deadline on success.
func roundTrip(ctx context.Context, c net.Conn, req request, timeout time.Duration) (message, error) {
	var m message
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if timeout > 0 {
		_ = c.SetDeadline(time.Now().Add(timeout))
	}
	err := writeJSON(c, req)
	if err == nil {
		err = readJSON(c, &m)
	}
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return m, err
	}
	if !stop() && ctx.Err() != nil {
		return m, ctx.Err()
	}
	_ = c.SetDeadline(time.Time{})
	if m.Error != "" {
		return m, errors.New(m.Error)
	}
	return m, nil
}

// Down asks the daemon behind a control socket to stop.
func Down(ctx context.Context, sock string) error {
	c, err := dialControl(ctx, sock)
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = roundTrip(ctx, c, request{Op: opDown}, 5*time.Second)
	return err
}

// List returns the status of every live daemon under base. Directories with
// no answering daemon are skipped and left alone.
func List(ctx context.Context, base string) ([]Status, error) {
	entries, err := os.ReadDir(base)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []Status
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pctx, cancel := context.WithTimeout(ctx, time.Second)
		st, err := Ping(pctx, filepath.Join(base, e.Name(), ControlSocketName))
		cancel()
		if err == nil {
			out = append(out, *st)
		}
	}
	return out, nil
}

// Attacher joins runs to one daemon. It implements qemu.NetworkAttacher.
type Attacher struct{ sock string }

var _ qemu.NetworkAttacher = (*Attacher)(nil)

// NewAttacher connects to the daemon whose control socket is sock, failing if
// none answers.
func NewAttacher(ctx context.Context, sock string) (*Attacher, error) {
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := Ping(pctx, sock); err != nil {
		return nil, fmt.Errorf("no overlay daemon at %s: %w", sock, err)
	}
	return &Attacher{sock: sock}, nil
}

// Reserve opens the run's session. The session connection is the lease.
func (a *Attacher) Reserve(ctx context.Context, r qemu.NetworkReservation) (qemu.NetworkLease, error) {
	if r.SocketPath == "" {
		return nil, errors.New("overlay reservation needs a socket path")
	}
	c, err := dialControl(ctx, a.sock)
	if err != nil {
		return nil, err
	}
	servicesSock := filepath.Join(filepath.Dir(r.SocketPath), servicesSocketName)
	if !filepath.IsAbs(servicesSock) {
		if servicesSock, err = filepath.Abs(servicesSock); err != nil {
			_ = c.Close()
			return nil, err
		}
	}
	m, err := roundTrip(ctx, c, request{
		Op: opSession, Instance: r.InstanceName, Provider: r.Provider, MTU: r.MTU,
		ServicesSocket: servicesSock, ObserveARP: r.ObserveARP != nil,
	}, 10*time.Second)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	l := &lease{
		res: r, sock: a.sock, servicesSock: servicesSock, session: c, id: m.Session, ip: m.IP, mac: m.MAC, port: m.Port,
		errs: make(chan error, 1), startedCh: make(chan struct{}), readerDone: make(chan struct{}),
		closing: make(chan struct{}),
	}
	if m.Snapshot != nil {
		l.last = *m.Snapshot
		l.subnet, l.gateway = m.Snapshot.Subnet, m.Snapshot.Gateway
	}
	if l.subnet == "" || l.gateway == "" {
		_ = c.Close()
		return nil, errors.New("overlay daemon sent no subnet and gateway with the lease")
	}
	if r.SSH {
		l.ssh, err = net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", r.SSHPort))
		if err != nil {
			_ = c.Close()
			return nil, fmt.Errorf("SSH forwarding: %w", err)
		}
		l.last.SSHAddress = l.ssh.Addr().String()
	}
	go l.readEvents()
	return l, nil
}

// lease is both the reserved lease and, once started, the guest network.
type lease struct {
	res          qemu.NetworkReservation
	sock         string
	servicesSock string
	session      net.Conn
	id, ip, mac  string
	port         string
	// subnet and gateway are fixed when the lease is made.
	subnet, gateway string
	errs            chan error
	startedCh       chan struct{}
	readerDone      chan struct{}
	closing         chan struct{}

	mu       sync.Mutex
	last     network.Snapshot
	state    int // 0 reserved, 1 started, 2 closed
	ssh      net.Listener
	qemuLn   net.Listener
	services *http.Server
	svcLn    net.Listener
	conns    map[net.Conn]struct{}
	wg       sync.WaitGroup
	once     sync.Once
}

func (l *lease) IP() string  { return l.ip }
func (l *lease) MAC() string { return l.mac }

// Subnet and Gateway come from the snapshot the daemon sent with the lease.
func (l *lease) Subnet() string  { return l.subnet }
func (l *lease) Gateway() string { return l.gateway }

func (l *lease) fail(err error) {
	select {
	case <-l.closing:
		return
	default:
	}
	select {
	case l.errs <- err:
	default:
	}
}

// readEvents consumes the session stream until the daemon or the run ends it.
func (l *lease) readEvents() {
	defer close(l.readerDone)
	var once sync.Once
	for {
		var m message
		if err := readJSON(l.session, &m); err != nil {
			select {
			case <-l.closing:
			default:
				l.fail(fmt.Errorf("overlay daemon closed the session: %w", err))
			}
			once.Do(func() { close(l.startedCh) })
			return
		}
		switch m.Event {
		case eventStarted:
			once.Do(func() { close(l.startedCh) })
		case eventError:
			l.fail(errors.New(m.Error))
		case eventARP:
			if m.ARP != nil && l.res.ObserveARP != nil {
				l.res.ObserveARP(*m.ARP)
			}
		}
	}
}

func (l *lease) Start(ctx context.Context, h qemu.NetworkHandlers) (qemu.GuestNetwork, error) {
	l.mu.Lock()
	if l.state != 0 {
		l.mu.Unlock()
		return nil, errors.New("overlay lease already started or released")
	}
	l.state = 1
	l.mu.Unlock()
	if err := l.start(ctx, h); err != nil {
		l.shutdown()
		return nil, err
	}
	return l, nil
}

func (l *lease) start(ctx context.Context, h qemu.NetworkHandlers) error {
	// Services endpoint for the daemon's reverse proxy.
	_ = os.Remove(l.servicesSock)
	svc, err := net.Listen("unix", l.servicesSock)
	if err != nil {
		return fmt.Errorf("overlay services socket: %w", err)
	}
	_ = os.Chmod(l.servicesSock, 0o600)
	l.svcLn = svc
	l.services = &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var handler http.Handler
			switch r.Header.Get(serviceHeader) {
			case "metadata":
				handler = h.Metadata
			case "wire":
				handler = h.WireServer
			case "host":
				handler = h.HostPlugin
			}
			if handler == nil {
				http.NotFound(w, r)
				return
			}
			r.Header.Del(serviceHeader)
			handler.ServeHTTP(w, r)
		}),
	}
	l.wg.Add(1)
	go func() { defer l.wg.Done(); _ = l.services.Serve(svc) }()

	// QEMU's frame socket; exactly one connection is relayed.
	ln, err := net.Listen("unix", l.res.SocketPath)
	if err != nil {
		return fmt.Errorf("network socket: %w", err)
	}
	l.qemuLn = ln
	l.wg.Add(1)
	go l.acceptQEMU(ln)

	if l.ssh != nil {
		l.wg.Add(1)
		go l.serveSSH()
	}

	stop := context.AfterFunc(ctx, func() { _ = l.session.SetWriteDeadline(time.Unix(1, 0)) })
	err = writeJSON(l.session, request{Op: opStart, Metadata: h.Metadata != nil, WireServer: h.WireServer != nil, HostPlugin: h.HostPlugin != nil})
	stopped := !stop()
	_ = l.session.SetWriteDeadline(time.Time{})
	if err != nil {
		return fmt.Errorf("overlay start: %w", err)
	}
	if stopped && ctx.Err() != nil {
		return ctx.Err()
	}
	select {
	case <-l.startedCh:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-l.errs:
		return err
	default:
	}
	return nil
}

func (l *lease) track(c net.Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.state == 2 {
		return false
	}
	if l.conns == nil {
		l.conns = map[net.Conn]struct{}{}
	}
	l.conns[c] = struct{}{}
	return true
}

func (l *lease) untrack(c net.Conn) {
	l.mu.Lock()
	delete(l.conns, c)
	l.mu.Unlock()
}

func (l *lease) acceptQEMU(ln net.Listener) {
	defer l.wg.Done()
	q, err := ln.Accept()
	if err != nil {
		l.fail(fmt.Errorf("network socket: %w", err))
		return
	}
	_ = ln.Close() // exactly one QEMU connection
	if !l.track(q) {
		_ = q.Close()
		return
	}
	defer l.untrack(q)
	d, err := net.DialTimeout("unix", l.port, 5*time.Second)
	if err != nil {
		_ = q.Close()
		l.fail(fmt.Errorf("overlay frame socket: %w", err))
		return
	}
	if !l.track(d) {
		_ = d.Close()
		_ = q.Close()
		return
	}
	defer l.untrack(d)
	relay(q, d, l.res.Capture)
}

func (l *lease) serveSSH() {
	defer l.wg.Done()
	for {
		c, err := l.ssh.Accept()
		if err != nil {
			l.fail(err)
			return
		}
		if !l.track(c) {
			_ = c.Close()
			return
		}
		l.wg.Add(1)
		go func() {
			defer l.wg.Done()
			defer l.untrack(c)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			g, err := l.DialGuestSSH(ctx)
			cancel()
			if err != nil {
				_ = c.Close()
				return
			}
			if !l.track(g) {
				_ = g.Close()
				_ = c.Close()
				return
			}
			defer l.untrack(g)
			splice(c, g)
		}()
	}
}

func (l *lease) Errors() <-chan error { return l.errs }

// Snapshot asks the daemon for the attachment's counters. If the daemon is
// gone it returns the last answer.
func (l *lease) Snapshot() network.Snapshot {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if c, err := dialControl(ctx, l.sock); err == nil {
		m, err := roundTrip(ctx, c, request{Op: opSnapshot, Session: l.id}, 2*time.Second)
		_ = c.Close()
		if err == nil && m.Snapshot != nil {
			l.mu.Lock()
			ssh := l.last.SSHAddress
			l.last = *m.Snapshot
			l.last.SSHAddress = ssh
			l.mu.Unlock()
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.last
	if l.res.Capture != nil {
		// The capture sits on the run's side of the relay, so its counters are local.
		c := l.res.Capture.Stats()
		s.CaptureFrames, s.CaptureBytes, s.CaptureDropped, s.CaptureError = c.Frames, c.Bytes, c.Dropped, c.Error
	}
	return s
}

// DialGuestSSH has the daemon dial the guest's port 22 and splices the
// connection back to the caller.
func (l *lease) DialGuestSSH(ctx context.Context) (net.Conn, error) {
	c, err := dialControl(ctx, l.sock)
	if err != nil {
		return nil, err
	}
	if _, err := roundTrip(ctx, c, request{Op: opSSH, Session: l.id}, 20*time.Second); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

// WaitGuest has the daemon probe the guest until it answers or ctx ends.
func (l *lease) WaitGuest(ctx context.Context) error {
	if ctx == nil {
		return errors.New("guest probe needs a context")
	}
	c, err := dialControl(ctx, l.sock)
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = roundTrip(ctx, c, request{Op: opWait, Session: l.id}, 0)
	return err
}

// Release frees a lease whose Start failed or was never called.
func (l *lease) Release() {
	l.mu.Lock()
	state := l.state
	l.mu.Unlock()
	if state == 0 {
		l.shutdown()
	}
}

// Close ends the session, which detaches the port, and stops every relay.
func (l *lease) Close() {
	l.mu.Lock()
	started := l.state == 1
	l.mu.Unlock()
	if started {
		l.Snapshot() // remember the final counters
	}
	l.shutdown()
}

func (l *lease) shutdown() {
	l.once.Do(func() {
		close(l.closing)
		l.mu.Lock()
		l.state = 2
		conns := l.conns
		l.conns = nil
		l.mu.Unlock()
		_ = l.session.Close()
		for c := range conns {
			_ = c.Close()
		}
		if l.ssh != nil {
			_ = l.ssh.Close()
		}
		if l.qemuLn != nil {
			_ = l.qemuLn.Close()
		}
		if l.services != nil {
			_ = l.services.Close()
		}
		if l.svcLn != nil {
			_ = l.svcLn.Close()
		}
		l.wg.Wait()
		<-l.readerDone
		_ = os.Remove(l.servicesSock)
	})
}
