// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package qemu

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"

	"pouf/internal/gce/gvnic"
	"pouf/internal/gce/gvnicvfio"
	"pouf/internal/vfiouser"
)

// The gVNIC serve functions are variables so tests can observe the MAC an
// endpoint hands the device model without a vfio-user guest.
var (
	serveGVNICNetworkObserved = gvnicvfio.ServeNetworkObserved
	serveGVNICNetworkMediated = gvnicvfio.ServeNetworkMediated
)

type gvnicVFIOEndpoint struct {
	cancel     context.CancelFunc
	listener   *net.UnixListener
	done       chan struct{}
	errors     chan error
	closeExtra func()
}

// mac is the guest NIC MAC (Config.nicMAC) the device descriptor reports to
// the guest driver: the overlay lease, or the fixed one-guest GuestMAC.
func startGVNICVFIO(ctx context.Context, dir string, mac [6]byte, cpus int, onTX func(uint32)) (*gvnicVFIOEndpoint, error) {
	return startGVNIC(ctx, dir, mac, cpus, onTX, nil, nil)
}
func startGVNICMediated(ctx context.Context, dir string, mac [6]byte, cpus int, stopGuest func()) (*gvnicVFIOEndpoint, error) {
	if stopGuest == nil {
		return nil, errors.New("mediated gVNIC requires guest process supervision")
	}
	return startGVNIC(ctx, dir, mac, cpus, nil, stopGuest, nil)
}

// Either endpoint closes the shared writer on shutdown; a write interrupted
// by that closure stops and reaps the same guest before releasing its lease.
func startGVNICMediatedShared(ctx context.Context, dir string, mac [6]byte, cpus int, disk *ebsVFIOEndpoint, stopGuest func()) (*gvnicVFIOEndpoint, error) {
	if disk == nil || disk.mediatedWriter == nil || stopGuest == nil {
		return nil, errors.New("shared mediated gVNIC requires an active NVMe qtest writer and process supervision")
	}
	return startGVNIC(ctx, dir, mac, cpus, nil, stopGuest, disk.mediatedWriter)
}
func startGVNIC(ctx context.Context, dir string, mac [6]byte, cpus int, onTX func(uint32), stopGuest func(), sharedWriter *vfiouser.QTestMemoryWriter) (*gvnicVFIOEndpoint, error) {
	if cpus < 1 {
		return nil, errors.New("gVNIC vfio-user requires at least one CPU")
	}
	vectors := uint32(2*min(cpus, gvnic.MaxQueuePairs) + 1)
	ctx, cancel := context.WithCancel(ctx)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "gvnic-vfio.sock"), Net: "unix"})
	if err != nil {
		cancel()
		return nil, err
	}
	e := &gvnicVFIOEndpoint{cancel: cancel, listener: listener, done: make(chan struct{}), errors: make(chan error, 1)}
	writer := sharedWriter
	if stopGuest != nil && writer == nil {
		qtListener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "gvnic-qtest.sock"), Net: "unix"})
		if err != nil {
			cancel()
			listener.Close()
			return nil, err
		}
		client, proxy := net.Pipe()
		writer, err = vfiouser.NewQTestMemoryWriter(client)
		if err != nil {
			client.Close()
			proxy.Close()
			qtListener.Close()
			listener.Close()
			cancel()
			return nil, err
		}
		proxyDone := make(chan struct{})
		go func() {
			defer close(proxyDone)
			defer proxy.Close()
			qt, err := qtListener.AcceptUnix()
			if err != nil {
				return
			}
			defer qt.Close()
			up := make(chan struct{})
			go func() { _, _ = io.Copy(qt, proxy); _ = qt.Close(); close(up) }()
			_, _ = io.Copy(proxy, qt)
			_ = proxy.Close()
			<-up
		}()
		e.closeExtra = func() { _ = qtListener.Close(); _ = writer.Close(); _ = proxy.Close(); <-proxyDone }
	}

	go func() {
		defer close(e.done)
		conn, err := listener.AcceptUnix()
		if err == nil {
			var peer *vfiouser.Peer
			peer, err = vfiouser.NewPeer(conn)
			if err != nil {
				_ = conn.Close()
			} else {
				var stream net.Conn
				stream, err = (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(dir, "network.sock"))
				if err != nil {
					_ = peer.Close()
				} else {
					if stopGuest != nil {
						err = serveGVNICNetworkMediated(ctx, peer, mac, stream, vectors, gvnicvfio.MediatedOptions{Writer: writer, Translate: func(a uint64, _ int) (uint64, error) { return a, nil }, StopGuest: stopGuest})
					} else {
						err = serveGVNICNetworkObserved(ctx, peer, mac, stream, vectors, onTX)
					}
				}
			}
		}
		if ctx.Err() == nil {
			if err == nil {
				err = fmt.Errorf("gVNIC %w", errVFIOUserDisconnected)
			}
			e.errors <- fmt.Errorf("gVNIC vfio-user endpoint: %w", err)
		}
	}()
	return e, nil
}
func (e *gvnicVFIOEndpoint) Errors() <-chan error { return e.errors }
func (e *gvnicVFIOEndpoint) Close() {
	e.cancel()
	_ = e.listener.Close()
	if e.closeExtra != nil {
		e.closeExtra()
	}
	<-e.done
}
