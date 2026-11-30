// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"sync"
	"sync/atomic"

	"pouf/internal/network"
)

// GuestNetwork is the per-guest network surface the runner uses. Both the
// one-guest *network.Network and an overlay attachment provide it.
type GuestNetwork interface {
	IP() string
	MAC() string
	Snapshot() network.Snapshot
	Errors() <-chan error
	DialGuestSSH(ctx context.Context) (net.Conn, error)
	WaitGuest(ctx context.Context) error
	Close()
}

// NetworkReservation is what the runner supplies when it joins an overlay,
// before it builds the provider services that need the lease.
type NetworkReservation struct {
	Overlay      string
	InstanceName string
	Provider     string // Config.Metadata: "ec2", "gce", "azure" or "none"
	MTU          uint16
	// SocketPath is where this run's QEMU connects with -netdev stream. The
	// attacher must listen on it (or relay from it) by the time Start returns.
	SocketPath string
	SSH        bool
	SSHPort    int
	ObserveARP func(network.ARPEvent)
	// Capture, if non-nil, records the guest's Ethernet frames. The runner
	// owns the file behind it and closes it after the guest network.
	Capture *network.PcapWriter
}

// NetworkHandlers are the run's provider services for its own guest. A nil
// handler means the service is not offered to this instance.
type NetworkHandlers struct {
	Metadata, WireServer, HostPlugin http.Handler
}

// NetworkAttacher joins runs to an overlay. Reserve claims a lease; the lease's
// Start attaches the guest once the run has built its services.
type NetworkAttacher interface {
	Reserve(ctx context.Context, r NetworkReservation) (NetworkLease, error)
}

// NetworkLease is a reserved overlay identity. Release frees a lease whose
// Start failed or was never called; it is a no-op after a successful Start,
// whose GuestNetwork.Close detaches the guest instead.
type NetworkLease interface {
	IP() string
	MAC() string
	Start(ctx context.Context, h NetworkHandlers) (GuestNetwork, error)
	Release()
}

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidOverlayName reports whether s is usable as an overlay or instance name.
func ValidOverlayName(s string) bool { return dnsLabel.MatchString(s) }

// FabricAttacher attaches runs to an in-process fabric. Every run on the
// fabric must use its provider and MTU.
func FabricAttacher(f *network.Fabric) NetworkAttacher { return fabricAttacher{f} }

type fabricAttacher struct{ f *network.Fabric }

func (a fabricAttacher) Reserve(_ context.Context, r NetworkReservation) (NetworkLease, error) {
	cfg := a.f.Config()
	provider := r.Provider
	if provider == "none" {
		provider = ""
	}
	if provider != cfg.Provider {
		return nil, fmt.Errorf("overlay %q serves provider %q, not %q", cfg.Name, cfg.Provider, r.Provider)
	}
	if r.MTU != 0 && r.MTU != cfg.MTU {
		return nil, fmt.Errorf("overlay %q has MTU %d, not %d", cfg.Name, cfg.MTU, r.MTU)
	}
	l := &fabricLease{}
	ac := network.AttachConfig{Name: r.InstanceName, SocketPath: r.SocketPath, SSH: r.SSH, SSHPort: r.SSHPort, ObserveARP: r.ObserveARP, Capture: r.Capture}
	// The attachment exists before the run's services do, so its handlers
	// delegate to services installed by Start; until then they answer 503.
	if cfg.Metadata {
		ac.Metadata = &l.metadata
	}
	if cfg.WireServer {
		ac.WireServer = &l.wire
	}
	if cfg.HostPlugin {
		ac.HostPlugin = &l.hostPlugin
	}
	att, err := a.f.Attach(ac)
	if err != nil {
		return nil, err
	}
	l.att = att
	return l, nil
}

type fabricLease struct {
	att                        *network.Attachment
	metadata, wire, hostPlugin lateHandler
	once                       sync.Once
	started                    atomic.Bool
}

func (l *fabricLease) IP() string  { return l.att.IP() }
func (l *fabricLease) MAC() string { return l.att.MAC() }

func (l *fabricLease) Start(_ context.Context, h NetworkHandlers) (GuestNetwork, error) {
	if !l.started.CompareAndSwap(false, true) {
		return nil, errors.New("overlay lease already started")
	}
	l.metadata.set(h.Metadata)
	l.wire.set(h.WireServer)
	l.hostPlugin.set(h.HostPlugin)
	return l.att, nil
}

func (l *fabricLease) Release() {
	if !l.started.Load() {
		l.once.Do(l.att.Close)
	}
}

// lateHandler forwards to a handler installed after the attachment exists.
// Before installation it answers 503; an installed nil handler answers 404.
type lateHandler struct {
	h         atomic.Pointer[http.Handler]
	installed atomic.Bool
}

func (l *lateHandler) set(h http.Handler) {
	if h != nil {
		l.h.Store(&h)
	}
	l.installed.Store(true)
}

func (l *lateHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h := l.h.Load(); h != nil {
		(*h).ServeHTTP(w, r)
		return
	}
	if !l.installed.Load() {
		http.Error(w, "instance services are starting", http.StatusServiceUnavailable)
		return
	}
	http.NotFound(w, r)
}
