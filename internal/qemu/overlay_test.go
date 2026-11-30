// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"pouf/internal/network"
)

func TestOverlayConfig(t *testing.T) {
	base := Config{Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1, Network: "overlay:lab", InstanceName: "web-1"}
	cfg, err := base.Normalize()
	if err != nil || cfg.Network != "overlay" || cfg.Overlay != "lab" || cfg.InstanceName != "web-1" || cfg.Metadata != "ec2" {
		t.Fatalf("overlay config: %+v %v", cfg, err)
	}
	if !cfg.privateNetwork() {
		t.Fatal("overlay is not a private network")
	}
	cfg.guestMAC = "52:54:00:12:34:57"
	if args := strings.Join(cfg.Args("disk.qcow2", ""), " "); !strings.Contains(args, "virtio-net-pci,netdev=pouf-net,mac=52:54:00:12:34:57") {
		t.Fatalf("NIC does not use the lease MAC: %s", args)
	}
	verified := base
	verified.VerifyProvisioning, verified.SSHUser = true, "debian"
	if _, err := verified.Normalize(); err != nil {
		t.Fatalf("provisioning verification on an overlay: %v", err)
	}
	for name, change := range map[string]func(*Config){
		"no instance name":   func(c *Config) { c.InstanceName = "" },
		"reserved name":      func(c *Config) { c.InstanceName = "gateway" },
		"uppercase instance": func(c *Config) { c.InstanceName = "Web" },
		"bad overlay name":   func(c *Config) { c.Network = "overlay:-lab" },
		"empty overlay":      func(c *Config) { c.Network = "overlay:" },
		"ena vfio":           func(c *Config) { c.NetworkDevice = "ena-vfio" },
		"gvnic vfio":         func(c *Config) { c.NetworkDevice = "gvnic-vfio" },
		"azure tcg plugin":   func(c *Config) { c.AzureARM64TCGPlugin = "/tmp/plugin.so" },
		"name without overlay": func(c *Config) {
			c.Network = "isolated"
		},
	} {
		c := base
		change(&c)
		if _, err := c.Normalize(); err == nil {
			t.Errorf("%s: accepted %+v", name, c)
		}
	}
	// The vfio-user NICs and the TCG plugin take the lease MAC but remain
	// rejected until an overlay guest run validates them.
	for _, change := range []func(*Config){
		func(c *Config) { c.NetworkDevice = "ena-vfio" },
		func(c *Config) { c.NetworkDevice = "gvnic-vfio" },
		func(c *Config) { c.AzureARM64TCGPlugin = "/tmp/plugin.so" },
	} {
		c := base
		change(&c)
		if _, err := c.Normalize(); err == nil || !strings.Contains(err.Error(), "no overlay guest run has validated them") {
			t.Errorf("unvalidated overlay NIC path: %v", err)
		}
	}
	plain, err := (Config{Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1}).Normalize()
	if err != nil || plain.nicMAC() != network.GuestMAC {
		t.Fatalf("one-guest NIC MAC: %q %v", plain.nicMAC(), err)
	}
}

func TestFabricAttacherLeaseLifecycle(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f, err := network.NewFabric(ctx, network.FabricConfig{Name: "lab", Provider: "ec2", Metadata: true})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	attacher := FabricAttacher(f)
	dir := t.TempDir()
	reserve := func(name, provider string, mtu uint16) (NetworkLease, error) {
		return attacher.Reserve(ctx, NetworkReservation{Overlay: "lab", InstanceName: name, Provider: provider, MTU: mtu, SocketPath: filepath.Join(dir, name+".sock")})
	}
	if _, err := reserve("x", "gce", 0); err == nil {
		t.Fatal("accepted a provider other than the fabric's")
	}
	if _, err := reserve("x", "ec2", 9001); err == nil {
		t.Fatal("accepted a different MTU")
	}
	a, err := reserve("a", "ec2", network.MTU)
	if err != nil {
		t.Fatal(err)
	}
	b, err := reserve("b", "ec2", 0)
	if err != nil {
		t.Fatal(err)
	}
	if a.IP() != network.GuestIP || b.IP() == a.IP() || b.MAC() == a.MAC() {
		t.Fatalf("leases: %s/%s %s/%s", a.IP(), a.MAC(), b.IP(), b.MAC())
	}
	// A released, never-started lease detaches; its name stays taken.
	b.Release()
	if snap := f.Snapshot(); len(snap.Attachments) != 2 || snap.Attachments[1].Attached {
		t.Fatalf("released lease still attached: %+v", snap)
	}
	served := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "a") })
	guest, err := a.Start(ctx, NetworkHandlers{Metadata: served})
	if err != nil {
		t.Fatal(err)
	}
	defer guest.Close()
	if _, err := a.Start(ctx, NetworkHandlers{}); err == nil {
		t.Fatal("started a lease twice")
	}
	a.Release() // no-op after Start
	if snap := guest.Snapshot(); snap.Mode != "overlay" || snap.Overlay != "lab" || snap.InstanceName != "a" || snap.GuestIP != a.IP() {
		t.Fatalf("attachment snapshot: %+v", snap)
	}
}

func TestLateHandler(t *testing.T) {
	var h lateHandler
	status := func() int {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
		return rec.Code
	}
	if got := status(); got != http.StatusServiceUnavailable {
		t.Fatalf("before install: %d", got)
	}
	h.set(nil)
	if got := status(); got != http.StatusNotFound {
		t.Fatalf("installed nil: %d", got)
	}
	var late lateHandler
	late.set(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) }))
	rec := httptest.NewRecorder()
	late.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != http.StatusTeapot {
		t.Fatalf("installed handler: %d", rec.Code)
	}
}
