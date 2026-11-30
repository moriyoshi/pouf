// SPDX-License-Identifier: MIT OR Apache-2.0

package overlay

import (
	"context"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pouf/internal/network"
)

// A server over a caller's fabric, as `pouf cluster up` runs it: other runs
// join it like a daemon, the owner's names stay the owner's, down is
// refused, and Close detaches the joined runs but leaves the fabric open.
func TestServerOverCallerFabric(t *testing.T) {
	ctx := context.Background()
	fab, err := network.NewFabric(ctx, network.FabricConfig{Name: "lab", Provider: "ec2", Metadata: true})
	if err != nil {
		t.Fatal(err)
	}
	defer fab.Close()
	for _, n := range []string{"a", "b"} {
		if _, err := fab.Reserve(n, netip.Addr{}); err != nil {
			t.Fatal(err)
		}
	}
	base := filepath.Join(t.TempDir(), "n")
	if _, err := NewServer(ctx, Config{Name: "lab", Provider: "gce", Base: base, Fabric: fab}); err == nil {
		t.Fatal("served a fabric of another provider")
	}
	s, err := NewServer(ctx, Config{Name: "lab", Provider: "ec2", Base: base, Fabric: fab, Cluster: "lab", Reserved: []string{"a", "b"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	if st := status(t, s); st.Cluster != "lab" || st.Provider != "ec2" {
		t.Fatalf("status: %+v", st)
	}
	a := attacher(t, s)
	// The joined run takes the next lease after the owner's reservations.
	l, err := a.Reserve(ctx, reservation(t, "extra", "ec2"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Release()
	if l.IP() != "10.0.2.17" {
		t.Fatalf("extra got %s, want 10.0.2.17", l.IP())
	}
	if st := status(t, s); strings.Join(st.Instances(), ",") != "extra" {
		t.Fatalf("instances: %v", st.Instances())
	}
	for _, tc := range []struct{ name, want string }{
		{"a", `instance name "a" is reserved by cluster "lab"`},
		{"extra", "already in use"},
	} {
		if l2, err := a.Reserve(ctx, reservation(t, tc.name, "ec2")); err == nil || !strings.Contains(err.Error(), tc.want) {
			if l2 != nil {
				l2.Release()
			}
			t.Errorf("join as %s: %v, want %q", tc.name, err, tc.want)
		}
	}
	if err := Down(ctx, s.SocketPath()); err == nil || !strings.Contains(err.Error(), "pouf cluster down lab") {
		t.Fatalf("down: %v", err)
	}
	select {
	case <-s.Done():
		t.Fatal("down stopped a cluster's overlay")
	default:
	}

	s.Close()
	select {
	case err := <-l.(*lease).Errors():
		if err == nil || !strings.Contains(err.Error(), "closed the session") {
			t.Fatalf("joined run's error: %v", err)
		}
	case <-time.After(liveness):
		t.Fatal("joined run saw no error after the overlay stopped")
	}
	// The fabric is the owner's: it is still open, and the joined run's
	// port is detached.
	if _, err := fab.Reserve("c", netip.Addr{}); err != nil {
		t.Fatalf("fabric closed with the server: %v", err)
	}
	for _, at := range fab.Snapshot().Attachments {
		if at.Name == "extra" && at.Attached {
			t.Fatal("extra still attached")
		}
	}
	if _, err := Ping(ctx, s.SocketPath()); err == nil {
		t.Fatal("socket still answers")
	}
}
