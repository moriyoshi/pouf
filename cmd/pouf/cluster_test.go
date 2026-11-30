// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"pouf/internal/network"
	"pouf/internal/report"
)

func specJSON(dir, extra string, instances string) []byte {
	return []byte(fmt.Sprintf(`{"provider":"ec2","report_dir":%q%s,"instances":%s}`, dir, extra, instances))
}

const twoInstances = `[{"name":"a","args":["--expect-serial","login:","a.img"]},{"name":"b","args":["--expect-serial","login:","b.img"]}]`

func TestParseClusterSpecValid(t *testing.T) {
	spec, err := parseClusterSpec(specJSON(filepath.Join(t.TempDir(), "out"), "", twoInstances))
	if err != nil {
		t.Fatal(err)
	}
	if spec.Overlay != "cluster" || len(spec.Instances) != 2 {
		t.Fatalf("unexpected spec %+v", spec)
	}
	// An existing empty directory is acceptable.
	if _, err := parseClusterSpec(specJSON(t.TempDir(), `,"overlay":"lab","mtu":1500`, twoInstances)); err != nil {
		t.Fatal(err)
	}
}

func TestParseClusterSpecRejects(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	nonEmpty := t.TempDir()
	if err := os.WriteFile(filepath.Join(nonEmpty, "x"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	var many []string
	for i := 0; i < 65; i++ {
		many = append(many, fmt.Sprintf(`{"name":"n%d","args":[]}`, i))
	}
	tests := []struct {
		name string
		spec []byte
		want string
	}{
		{"unknown field", specJSON(dir, `,"bogus":1`, twoInstances), "unknown field"},
		{"duplicate", specJSON(dir, "", `[{"name":"a"},{"name":"a"}]`), "duplicate"},
		{"invalid name", specJSON(dir, "", `[{"name":"A_b"}]`), "DNS label"},
		{"reserved gateway", specJSON(dir, "", `[{"name":"gateway"}]`), "reserved"},
		{"reserved guest", specJSON(dir, "", `[{"name":"guest"}]`), "reserved"},
		{"reserved metadata", specJSON(dir, "", `[{"name":"metadata"}]`), "reserved"},
		{"too many", specJSON(dir, "", "["+strings.Join(many, ",")+"]"), "65 instances"},
		{"none", specJSON(dir, "", `[]`), "0 instances"},
		{"bad provider", []byte(`{"provider":"aws","report_dir":"x","instances":[{"name":"a"}]}`), "provider"},
		{"bad overlay", specJSON(dir, `,"overlay":"Bad_Name"`, twoInstances), "overlay name"},
		{"missing report_dir", []byte(`{"provider":"ec2","instances":[{"name":"a"}]}`), "report_dir"},
		{"non-empty report_dir", specJSON(nonEmpty, "", twoInstances), "not empty"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseClusterSpec(tc.spec)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func prepare(t *testing.T, provider, args string) error {
	t.Helper()
	spec := &clusterSpec{Overlay: "lab", Provider: provider, ReportDir: t.TempDir()}
	var list []string
	if args != "" {
		list = append([]string{"--arch", "amd64", "--boot", "bios"}, strings.Fields(args)...)
	}
	spec.Instances = []clusterInstance{{Name: "a", Args: list}}
	invs, err := prepareInstances(spec, io.Discard)
	if err == nil {
		c := invs[0].Opts.Config
		if c.Network != "overlay" || c.Overlay != "lab" || c.InstanceName != "a" || invs[0].Opts.OutputRoot != filepath.Join(spec.ReportDir, "a") {
			t.Fatalf("unexpected config %+v", c)
		}
	}
	return err
}

func TestPrepareInstances(t *testing.T) {
	if err := prepare(t, "ec2", "--expect-serial login: a.img"); err != nil {
		t.Fatal(err)
	}
	if err := prepare(t, "none", "--metadata none --expect-serial login: a.img"); err != nil {
		t.Fatal(err)
	}
	tests := []struct{ name, provider, args, want string }{
		{"network override", "ec2", "--network isolated --expect-serial x a.img", "--network"},
		{"other overlay", "ec2", "--network overlay:other --expect-serial x a.img", "--network"},
		{"instance-name override", "ec2", "--instance-name b --expect-serial x a.img", "--instance-name"},
		{"output override", "ec2", "--output /elsewhere --expect-serial x a.img", "--output"},
		{"metadata mismatch", "gce", "--expect-serial x a.img", "does not match cluster provider"},
		{"none mismatch", "none", "--expect-serial x a.img", "does not match cluster provider"},
		{"parse error", "ec2", "--expect-serial x", "usage"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := prepare(t, tc.provider, tc.args)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func TestComposeOverlayReport(t *testing.T) {
	spec := &clusterSpec{Overlay: "lab", Provider: "ec2"}
	snap := network.FabricSnapshot{Provider: "ec2", Subnet: "10.0.0.0/24"}
	mk := func(status report.Status, ip string) *report.Report {
		r := &report.Report{Status: status, Directory: "/runs/" + ip}
		r.Network.GuestIP, r.Network.GuestMAC = ip, "02:00:00:00:00:01"
		return r
	}
	rep, err := composeOverlayReport(spec, snap, []instanceResult{
		{Name: "a", Report: mk(report.Passed, "10.0.0.10")},
		{Name: "b", Report: mk(report.Passed, "10.0.0.11")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Overlay != "lab" || rep.Provider != "ec2" || rep.Fabric.Subnet != "10.0.0.0/24" || len(rep.Instances) != 2 {
		t.Fatalf("unexpected report %+v", rep)
	}
	if got := rep.Instances[1]; got.Name != "b" || got.IP != "10.0.0.11" || got.MAC == "" || got.Status != report.Passed || got.Directory != "/runs/10.0.0.11" || got.Error != "" {
		t.Fatalf("unexpected row %+v", got)
	}

	cases := []struct {
		name string
		res  instanceResult
	}{
		{"failed", instanceResult{Name: "b", Report: mk(report.Failed, "10.0.0.11")}},
		{"inconclusive", instanceResult{Name: "b", Report: mk(report.Inconclusive, "10.0.0.11")}},
		{"passed with error", instanceResult{Name: "b", Report: mk(report.Passed, "10.0.0.11"), Err: errors.New("boom")}},
		{"no report", instanceResult{Name: "b", Err: errors.New("image missing")}},
		{"no report no error", instanceResult{Name: "b"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := composeOverlayReport(spec, snap, []instanceResult{{Name: "a", Report: mk(report.Passed, "10.0.0.10")}, tc.res})
			if err == nil || !strings.Contains(err.Error(), "[b]") {
				t.Fatalf("verdict %v, want failure naming b", err)
			}
			if rep.Instances[0].Status != report.Passed {
				t.Fatal("instance a must keep its own verdict")
			}
			if tc.res.Err != nil && rep.Instances[1].Error != tc.res.Err.Error() {
				t.Fatalf("error not recorded: %+v", rep.Instances[1])
			}
			if tc.res.Report == nil && rep.Instances[1].Status == report.Passed {
				t.Fatal("instance without report must not be passed")
			}
		})
	}
}

func TestPrefixWriter(t *testing.T) {
	var sb strings.Builder
	var mu sync.Mutex
	w := &prefixWriter{mu: &mu, dst: &sb, prefix: "[a] "}
	fmt.Fprint(w, "one\ntw")
	fmt.Fprint(w, "o\nthree")
	w.flush()
	if got, want := sb.String(), "[a] one\n[a] two\n[a] three\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
