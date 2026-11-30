// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package qemu

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"pouf/internal/gce/gvnicvfio"
	"pouf/internal/nitro/enavfio"
	"pouf/internal/vfiouser"
)

// captureServedMAC replaces the vfio-user NIC serve functions for one test
// and reports the MAC each endpoint hands its device model.
func captureServedMAC(t *testing.T) <-chan [6]byte {
	t.Helper()
	served := make(chan [6]byte, 1)
	report := func(peer *vfiouser.Peer, mac [6]byte, conn net.Conn) error {
		_ = peer.Close()
		_ = conn.Close()
		served <- mac
		return nil
	}
	ena, enaMediated := serveENANetwork, serveENANetworkMediated
	gvnicObserved, gvnicMediated := serveGVNICNetworkObserved, serveGVNICNetworkMediated
	t.Cleanup(func() {
		serveENANetwork, serveENANetworkMediated = ena, enaMediated
		serveGVNICNetworkObserved, serveGVNICNetworkMediated = gvnicObserved, gvnicMediated
	})
	serveENANetwork = func(_ context.Context, peer *vfiouser.Peer, mac [6]byte, conn net.Conn, _ uint32) error {
		return report(peer, mac, conn)
	}
	serveENANetworkMediated = func(_ context.Context, peer *vfiouser.Peer, mac [6]byte, conn net.Conn, _ uint32, _ enavfio.MediatedOptions) error {
		return report(peer, mac, conn)
	}
	serveGVNICNetworkObserved = func(_ context.Context, peer *vfiouser.Peer, mac [6]byte, conn net.Conn, _ uint32, _ func(uint32)) error {
		return report(peer, mac, conn)
	}
	serveGVNICNetworkMediated = func(_ context.Context, peer *vfiouser.Peer, mac [6]byte, conn net.Conn, _ uint32, _ gvnicvfio.MediatedOptions) error {
		return report(peer, mac, conn)
	}
	return served
}

func TestVFIOUserNICEndpointMAC(t *testing.T) {
	lease, err := nicHardwareAddr(overlayLeaseMAC)
	if err != nil {
		t.Fatal(err)
	}
	type closer interface{ Close() }
	stop := func() {}
	for _, tc := range []struct {
		name, socket string
		start        func(t *testing.T, ctx context.Context, dir string, mac [6]byte) (closer, error)
	}{
		{"ena", "ena-vfio.sock", func(t *testing.T, ctx context.Context, dir string, mac [6]byte) (closer, error) {
			return startENAVFIO(ctx, dir, mac)
		}},
		{"ena-mediated", "ena-vfio.sock", func(t *testing.T, ctx context.Context, dir string, mac [6]byte) (closer, error) {
			return startENAMediated(ctx, dir, mac, stop)
		}},
		{"ena-shared", "ena-vfio.sock", func(t *testing.T, ctx context.Context, dir string, mac [6]byte) (closer, error) {
			disk, err := startEBSMediated(ctx, dir, sparseDisk(t, dir), "vol-0123456789abcdef0", stop)
			if err != nil {
				return nil, err
			}
			t.Cleanup(disk.Close)
			return startENAMediatedShared(ctx, dir, mac, disk, stop)
		}},
		{"gvnic", "gvnic-vfio.sock", func(t *testing.T, ctx context.Context, dir string, mac [6]byte) (closer, error) {
			return startGVNICVFIO(ctx, dir, mac, 2, nil)
		}},
		{"gvnic-mediated", "gvnic-vfio.sock", func(t *testing.T, ctx context.Context, dir string, mac [6]byte) (closer, error) {
			return startGVNICMediated(ctx, dir, mac, 2, stop)
		}},
		{"gvnic-shared", "gvnic-vfio.sock", func(t *testing.T, ctx context.Context, dir string, mac [6]byte) (closer, error) {
			disk, err := startGCENVMeMediated(ctx, dir, sparseDisk(t, dir), "boot-disk", stop)
			if err != nil {
				return nil, err
			}
			t.Cleanup(disk.Close)
			return startGVNICMediatedShared(ctx, dir, mac, 2, disk, stop)
		}},
	} {
		for _, want := range []struct {
			name string
			mac  [6]byte
		}{{"one-guest", oneGuestNICAddr}, {"lease", lease}} {
			t.Run(tc.name+"/"+want.name, func(t *testing.T) {
				served := captureServedMAC(t)
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				dir := t.TempDir()
				network, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, "network.sock"), Net: "unix"})
				if err != nil {
					t.Fatal(err)
				}
				defer network.Close()
				go func() {
					if conn, err := network.Accept(); err == nil {
						defer conn.Close()
						<-ctx.Done()
					}
				}()
				endpoint, err := tc.start(t, ctx, dir, want.mac)
				if err != nil {
					t.Fatal(err)
				}
				defer endpoint.Close()
				conn, err := (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(dir, tc.socket))
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				select {
				case got := <-served:
					if got != want.mac {
						t.Fatalf("device model MAC % x, want % x", got, want.mac)
					}
				case <-ctx.Done():
					t.Fatal("endpoint never served the device model")
				}
			})
		}
	}
}

func sparseDisk(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "disk.raw")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := f.Truncate(1 << 20); err != nil {
		t.Fatal(err)
	}
	return path
}
