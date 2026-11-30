// SPDX-License-Identifier: MIT OR Apache-2.0

package repro

import (
	"slices"
	"strings"
	"testing"
	"time"

	"pouf/internal/report"
)

// The same vectors as internal/qemu's: every runner derives identical IDs.
func TestDeriveInstanceIDGoldenVectors(t *testing.T) {
	const seed = "0123456789abcdef"
	for _, tc := range []struct{ provider, kind, want string }{
		{"ec2", KindInstanceID, "i-fdb81f22d64e5fa5e"},
		{"gce", KindInstanceID, "18291048398983989168"},
		{"azure", KindInstanceID, "cd593f1f-b307-4477-bb4e-e9143c8892fb"},
		{"azure", KindReprovisionedInstanceID, "b73acbfa-38e1-48f9-a924-76ae9aac6bdb"},
	} {
		got, err := DeriveInstanceID(seed, tc.provider, tc.kind, "")
		if err != nil || got != tc.want {
			t.Errorf("%s/%s: got %q %v, want %q", tc.provider, tc.kind, got, err, tc.want)
		}
	}
}

func TestPinsNormalize(t *testing.T) {
	p, err := Pins{Seed: "s", InstanceID: "cd593f1f-b307-4477-bb4e-e9143c8892fb", Clock: "2030-01-01T09:00:00+09:00", ImageSHA256: strings.Repeat("AB", 32)}.Normalize("azure")
	if err != nil {
		t.Fatal(err)
	}
	if p.Clock != "2030-01-01T00:00:00Z" || p.ImageSHA256 != strings.Repeat("ab", 32) || p.Seed != "s" {
		t.Fatalf("%+v", p)
	}
	if got, ok := p.ClockTime(); !ok || !got.Equal(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("clock %v %v", got, ok)
	}
	if _, ok := (Pins{}).ClockTime(); ok {
		t.Fatal("unpinned clock reported")
	}
	for _, tc := range []struct {
		p    Pins
		want string
	}{
		{Pins{Seed: "a\nb"}, "--seed"},
		{Pins{InstanceID: "CD593F1F-B307-4477-BB4E-E9143C8892FB"}, "Azure --instance-id"},
		{Pins{InstanceID: "i-0123abcd"}, "Azure --instance-id"},
		{Pins{Clock: "2030-01-01T00:00:00.5Z"}, "whole seconds"},
		{Pins{Clock: "tomorrow"}, "RFC 3339"},
		{Pins{ImageSHA256: "abc"}, "--image-sha256"},
	} {
		if _, err := tc.p.Normalize("azure"); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: %v, want %q", tc.p, err, tc.want)
		}
	}
}

func TestQEMURTCArgs(t *testing.T) {
	got := QEMURTCArgs(time.Date(2030, 1, 2, 3, 4, 5, 0, time.FixedZone("x", 3600)))
	if !slices.Equal(got, []string{"-rtc", "base=2030-01-02T02:04:05"}) {
		t.Fatalf("%q", got)
	}
}

func TestCheckImageDigest(t *testing.T) {
	want := strings.Repeat("ab", 32)
	if c, err := CheckImageDigest("", "x", "p"); c != nil || err != nil {
		t.Fatalf("unpinned: %+v %v", c, err)
	}
	if c, err := CheckImageDigest(want, want, "p"); err != nil || c.Name != ImageDigestCheck || !c.Required || c.Status != report.Passed {
		t.Fatalf("match: %+v %v", c, err)
	}
	for _, actual := range []string{"", strings.Repeat("cd", 32)} {
		if c, err := CheckImageDigest(want, actual, "p"); err == nil || c.Status != report.Failed || !c.Required {
			t.Fatalf("%q: %+v %v", actual, c, err)
		}
	}
}

func TestInvocation(t *testing.T) {
	if inv := Invocation("s", false, "n"); inv.Seed != "s" || inv.SeedSource != SeedSourceFlag || inv.Reproduce != "n" {
		t.Fatalf("%+v", inv)
	}
	if inv := Invocation("s", true, "n"); inv.SeedSource != SeedSourceRandom {
		t.Fatalf("%+v", inv)
	}
}
