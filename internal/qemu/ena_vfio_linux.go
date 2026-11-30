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

	"pouf/internal/nitro/ena"
	"pouf/internal/nitro/enavfio"
	"pouf/internal/vfiouser"
)

// The ENA serve functions are variables so tests can observe the MAC an
// endpoint hands the device model without a vfio-user guest.
var (
	serveENANetwork         = enavfio.ServeNetwork
	serveENANetworkMediated = enavfio.ServeNetworkMediated
)

type enaVFIOEndpoint struct {
	cancel     context.CancelFunc
	listener   *net.UnixListener
	done       chan struct{}
	errors     chan error
	closeExtra func()
}

// mac is the guest NIC MAC (Config.nicMAC) the device reports to the guest
// driver: the overlay lease, or the fixed one-guest GuestMAC.
func startENAVFIO(ctx context.Context, dir string, mac [6]byte) (*enaVFIOEndpoint, error) {
	return startENA(ctx, dir, mac, nil, nil)
}
func startENAMediated(ctx context.Context, dir string, mac [6]byte, stopGuest func()) (*enaVFIOEndpoint, error) {
	if stopGuest == nil {
		return nil, errors.New("mediated ENA requires process supervision")
	}
	return startENA(ctx, dir, mac, stopGuest, nil)
}
func startENAMediatedShared(ctx context.Context, dir string, mac [6]byte, disk *ebsVFIOEndpoint, stopGuest func()) (*enaVFIOEndpoint, error) {
	if disk == nil || disk.mediatedWriter == nil || stopGuest == nil {
		return nil, errors.New("shared mediated ENA requires an active EBS qtest writer and process supervision")
	}
	return startENA(ctx, dir, mac, stopGuest, disk.mediatedWriter)
}
func startENA(ctx context.Context, dir string, mac [6]byte, stopGuest func(), sharedWriter *vfiouser.QTestMemoryWriter) (*enaVFIOEndpoint, error) {
	ctx, cancel := context.WithCancel(ctx)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "ena-vfio.sock"), Net: "unix"})
	if err != nil {
		cancel()
		return nil, err
	}
	e := &enaVFIOEndpoint{cancel: cancel, listener: listener, done: make(chan struct{}), errors: make(chan error, 1)}
	writer := sharedWriter
	if stopGuest != nil && writer == nil {
		qtListener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "ena-qtest.sock"), Net: "unix"})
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
						err = serveENANetworkMediated(ctx, peer, mac, stream, ena.MaxQueuePairs+1, enavfio.MediatedOptions{Writer: writer, Translate: func(a uint64, _ int) (uint64, error) { return a, nil }, StopGuest: stopGuest})
					} else {
						err = serveENANetwork(ctx, peer, mac, stream, ena.MaxQueuePairs+1)
					}
				}
			}
		}
		if ctx.Err() == nil {
			if err == nil {
				err = fmt.Errorf("ENA %w", errVFIOUserDisconnected)
			}
			e.errors <- fmt.Errorf("ENA vfio-user endpoint: %w", err)
		}
	}()
	return e, nil
}
func (e *enaVFIOEndpoint) Errors() <-chan error { return e.errors }
func (e *enaVFIOEndpoint) Close() {
	e.cancel()
	_ = e.listener.Close()
	if e.closeExtra != nil {
		e.closeExtra()
	}
	<-e.done
}
