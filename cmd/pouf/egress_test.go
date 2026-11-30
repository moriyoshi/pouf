// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"pouf/internal/network"
	"pouf/internal/overlay"
)

func TestEgressFlagsReachQEMUConfig(t *testing.T) {
	inv, err := parseCheck(t, "--expect-serial", "x", "--egress", "public", "--egress-allow", "10.1.0.0/16", "--egress-allow", "192.168.5.0/24", "--egress-dns", "1.1.1.1", "--egress-dns", "9.9.9.9:5353")
	if err != nil {
		t.Fatal(err)
	}
	cfg := inv.Opts.Config
	if cfg.Egress != "public" || !reflect.DeepEqual(cfg.EgressAllow, []string{"10.1.0.0/16", "192.168.5.0/24"}) || !reflect.DeepEqual(cfg.EgressDNS, []string{"1.1.1.1", "9.9.9.9:5353"}) {
		t.Fatalf("egress config %+v", cfg)
	}
	// The default is hermetic.
	inv, err = parseCheck(t, "--expect-serial", "x")
	if err != nil || inv.Opts.Config.Egress != "" || inv.Opts.Config.EgressEnabled() {
		t.Fatalf("default egress: %v %+v", err, inv.Opts.Config)
	}
}

func TestEgressFlagRejections(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"bad mode", []string{"--egress", "open"}, "--egress must be denied or public"},
		{"allow without public", []string{"--egress-allow", "10.1.0.0/16"}, "require --egress public"},
		{"dns without public", []string{"--egress-dns", "1.1.1.1"}, "require --egress public"},
		{"none network", []string{"--egress", "public", "--network", "none"}, "--network none"},
		{"bad cidr", []string{"--egress", "public", "--egress-allow", "nope"}, "must be a CIDR"},
		{"overlay run", []string{"--egress", "public", "--network", "overlay:lab", "--instance-name", "a"}, "egress is set by the overlay"},
	} {
		_, err := parseCheck(t, append([]string{"--expect-serial", "x"}, tc.args...)...)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
}

func TestClusterSpecEgressBuildsFabricConfig(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	extra := `,"egress":"public","egress_allow":["10.1.0.0/16"],"egress_dns":["1.1.1.1:5353"]`
	spec, err := parseClusterSpec(specJSON(dir, extra, twoInstances))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg, f, err := clusterFabricConfig(spec, "ec2")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	eg := cfg.Egress
	if eg == nil || eg.Label() != "public+allow:10.1.0.0/16" || len(eg.DNS) != 1 || eg.DNS[0].String() != "1.1.1.1:5353" || eg.Trace != f {
		t.Fatalf("egress %+v", eg)
	}
	if fi, err := os.Stat(filepath.Join(dir, "egress.jsonl")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("trace file %v %v", fi, err)
	}
	if cfg.Name != "cluster" || cfg.Provider != "ec2" || !cfg.Metadata {
		t.Fatalf("fabric config %+v", cfg)
	}

	// Denied (the default) builds no engine and no file.
	spec2, err := parseClusterSpec(specJSON(filepath.Join(t.TempDir(), "o2"), "", twoInstances))
	if err != nil {
		t.Fatal(err)
	}
	cfg, f2, err := clusterFabricConfig(spec2, "ec2")
	if err != nil || cfg.Egress != nil || f2 != nil {
		t.Fatalf("denied: %+v %v %v", cfg, f2, err)
	}
}

func TestClusterSpecEgressFormatsAndRejections(t *testing.T) {
	for name, doc := range map[string]string{
		"s.toml": "provider = \"ec2\"\nreport_dir = \"%s\"\negress = \"public\"\negress_allow = [\"10.1.0.0/16\"]\negress_dns = [\"1.1.1.1\"]\n[[instances]]\nname = \"a\"\n",
		"s.yaml": "provider: ec2\nreport_dir: \"%s\"\negress: public\negress_allow: [\"10.1.0.0/16\"]\negress_dns: [\"1.1.1.1\"]\ninstances:\n  - name: a\n",
	} {
		spec, err := parseClusterSpecFile(name, []byte(strings.Replace(doc, "%s", filepath.Join(t.TempDir(), "o"), 1)))
		if err != nil || spec.Egress != "public" || !reflect.DeepEqual(spec.EgressAllow, []string{"10.1.0.0/16"}) || !reflect.DeepEqual(spec.EgressDNS, []string{"1.1.1.1"}) {
			t.Errorf("%s: %v %+v", name, err, spec)
		}
	}
	dir := filepath.Join(t.TempDir(), "out")
	for _, tc := range []struct{ extra, want string }{
		{`,"egress":"open"`, "--egress must be denied or public"},
		{`,"egress_allow":["10.1.0.0/16"]`, "require --egress public"},
		{`,"egress":"public","egress_allow":["169.254.0.0/16"]`, "never-allowed"},
	} {
		if _, err := parseClusterSpec(specJSON(dir, tc.extra, twoInstances)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.extra, err, tc.want)
		}
	}
}

func TestClusterInstanceEgressRejected(t *testing.T) {
	for _, args := range []string{"--egress public --expect-serial x a.img", "--egress-allow 10.1.0.0/16 --expect-serial x a.img"} {
		err := prepare(t, "ec2", args)
		if err == nil || !strings.Contains(err.Error(), "egress is set by the overlay") || !strings.Contains(err.Error(), `instance "a"`) {
			t.Errorf("%s: %v", args, err)
		}
	}
}

func TestOverlayReportCarriesEgress(t *testing.T) {
	spec := &clusterSpec{Overlay: "lab", Provider: "ec2"}
	snap := network.FabricSnapshot{Provider: "ec2", Egress: "public+allow:10.1.0.0/16", EgressTraceDropped: 3}
	rep, _ := composeOverlayReport(spec, snap, nil)
	data, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Fabric struct {
			Egress  string `json:"egress"`
			Dropped uint64 `json:"egress_trace_dropped"`
		}
	}
	if err := json.Unmarshal(data, &doc); err != nil || doc.Fabric.Egress != "public+allow:10.1.0.0/16" || doc.Fabric.Dropped != 3 {
		t.Fatalf("%v %s", err, data)
	}
}

func TestNetworkUpEgressInStatusAndLs(t *testing.T) {
	base := useNetworkBase(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stderr := newLockedBuffer()
	done := make(chan error, 1)
	go func() {
		done <- networkCommand(ctx, []string{"up", "--name", "lab", "--provider", "ec2", "--egress", "public", "--egress-allow", "10.1.0.0/16", "--egress-dns", "127.0.0.1:5353"}, new(bytes.Buffer), stderr)
	}()
	sock := filepath.Join(base, "lab", overlay.ControlSocketName)
	deadline := time.Now().Add(15 * time.Second)
	for !strings.Contains(stderr.String(), sock) {
		select {
		case err := <-done:
			t.Fatalf("up returned early: %v %s", err, stderr.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("daemon did not start: %q", stderr.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
	st, err := overlay.Ping(ctx, sock)
	if err != nil {
		t.Fatal(err)
	}
	const label = "public+allow:10.1.0.0/16"
	if st.Egress != label || st.Fabric.Egress != label {
		t.Fatalf("status egress %q / %q", st.Egress, st.Fabric.Egress)
	}
	var out bytes.Buffer
	if err := networkCommand(ctx, []string{"ls"}, &out, io.Discard); err != nil || !strings.Contains(out.String(), "EGRESS") || !strings.Contains(out.String(), label) {
		t.Fatalf("ls: %v %q", err, out.String())
	}
	if fi, err := os.Stat(filepath.Join(base, "lab", "egress.jsonl")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("trace file: %v %v", fi, err)
	}
	if !strings.Contains(stderr.String(), "egress.jsonl") {
		t.Errorf("startup message lacks the trace: %q", stderr.String())
	}
	if err := networkCommand(ctx, []string{"down", "lab"}, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestNetworkUpEgressTraceFileAndDenied(t *testing.T) {
	base := useNetworkBase(t)
	trace := filepath.Join(t.TempDir(), "custom.jsonl")
	ctx, cancel := context.WithCancel(context.Background())
	stderr := newLockedBuffer()
	done := make(chan error, 1)
	go func() {
		done <- networkCommand(ctx, []string{"up", "--name", "t", "--provider", "none", "--egress", "public", "--egress-trace", trace}, new(bytes.Buffer), stderr)
	}()
	sock := filepath.Join(base, "t", overlay.ControlSocketName)
	deadline := time.Now().Add(15 * time.Second)
	for !strings.Contains(stderr.String(), sock) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := os.Stat(trace); err != nil {
		t.Errorf("--egress-trace file: %v", err)
	}
	cancel()
	<-done

	for _, args := range [][]string{
		{"up", "--name", "d", "--provider", "none", "--egress", "open"},
		{"up", "--name", "d", "--provider", "none", "--egress-allow", "10.1.0.0/16"},
		{"up", "--name", "d", "--provider", "none", "--egress-trace", trace},
		{"up", "--name", "d", "--provider", "none", "--egress", "public", "--egress-allow", "127.0.0.0/8"},
	} {
		if err := networkCommand(context.Background(), args, io.Discard, io.Discard); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
	// A denied overlay reports "denied".
	if got := egressLabel(""); got != "denied" {
		t.Errorf("empty label shows %q", got)
	}
}
