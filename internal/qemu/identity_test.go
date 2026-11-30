// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"pouf/internal/image"
	"pouf/internal/provider/azure"
	"pouf/internal/provider/ec2"
	"pouf/internal/provider/gce"
	"pouf/internal/report"
)

// The vectors were computed independently of this package from the
// documented derivation: HMAC-SHA256(key=seed, "pouf-identity-v1\0" provider
// "\0" kind "\0" name), formatted per provider.
func TestDeriveInstanceIDGoldenVectors(t *testing.T) {
	const seed = "0123456789abcdef"
	for _, tc := range []struct{ provider, kind, name, want string }{
		{"ec2", KindInstanceID, "", "i-fdb81f22d64e5fa5e"},
		{"gce", KindInstanceID, "", "18291048398983989168"},
		{"azure", KindInstanceID, "", "cd593f1f-b307-4477-bb4e-e9143c8892fb"},
		{"ec2", KindInstanceID, "web", "i-8bca652d60e811fa7"},
		{"gce", KindInstanceID, "web", "547095936029224823"},
		{"azure", KindInstanceID, "web", "75bcdc04-afc1-4e44-85a9-f291bce72051"},
		{"ec2", KindReprovisionedInstanceID, "", "i-97a527d408408de2a"},
		{"gce", KindReprovisionedInstanceID, "", "11383654665493622707"},
		{"azure", KindReprovisionedInstanceID, "", "b73acbfa-38e1-48f9-a924-76ae9aac6bdb"},
	} {
		got, err := DeriveInstanceID(seed, tc.provider, tc.kind, tc.name)
		if err != nil || got != tc.want {
			t.Errorf("%s/%s/%q: got %q %v, want %q", tc.provider, tc.kind, tc.name, got, err, tc.want)
		}
		// Stable across calls, and always a valid explicit ID for the provider.
		again, _ := DeriveInstanceID(seed, tc.provider, tc.kind, tc.name)
		if again != got {
			t.Errorf("%s: derivation is not stable: %q then %q", tc.provider, got, again)
		}
		if err := ValidateInstanceID(tc.provider, got); err != nil {
			t.Errorf("%s: derived ID %q is not a valid explicit ID: %v", tc.provider, got, err)
		}
	}
}

func TestDeriveInstanceIDSeparatesInputs(t *testing.T) {
	seen := map[string]string{}
	for _, seed := range []string{"a", "b", "00ff", "00FF"} {
		for _, name := range []string{"", "web", "db"} {
			for _, kind := range []string{KindInstanceID, KindReprovisionedInstanceID} {
				id, err := DeriveInstanceID(seed, "ec2", kind, name)
				if err != nil {
					t.Fatal(err)
				}
				key := seed + "/" + name + "/" + kind
				if prev, dup := seen[id]; dup {
					t.Fatalf("%s and %s derive the same ID %s", prev, key, id)
				}
				seen[id] = key
			}
		}
	}
	if _, err := DeriveInstanceID("seed", "generic", KindInstanceID, ""); err == nil {
		t.Fatal("a provider without instance IDs must be rejected")
	}
	if _, err := DeriveInstanceID("", "ec2", KindInstanceID, ""); err == nil {
		t.Fatal("an empty seed must be rejected")
	}
}

func TestNewSeedIsRandomHex(t *testing.T) {
	a, err := NewSeed()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewSeed()
	if len(a) != 64 || strings.Trim(a, "0123456789abcdef") != "" || a == b || ValidateSeed(a) != nil {
		t.Fatalf("seeds %q %q", a, b)
	}
}

func TestValidateInstanceID(t *testing.T) {
	for _, tc := range []struct {
		provider, id string
		ok           bool
	}{
		{"ec2", "i-0123abcd", true},
		{"ec2", "i-0123456789abcdef0", true},
		{"ec2", "i-0123456789abc", false},
		{"ec2", "i-0123456789ABCDEF0", false},
		{"ec2", "0123456789abcdef0", false},
		{"gce", "1", true},
		{"gce", "18446744073709551615", true},
		{"gce", "0", false},
		{"gce", "01", false},
		{"gce", "18446744073709551616", false},
		{"gce", "-1", false},
		{"azure", "cd593f1f-b307-4477-bb4e-e9143c8892fb", true},
		{"azure", "CD593F1F-B307-4477-BB4E-E9143C8892FB", false},
		{"azure", "cd593f1fb3074477bb4ee9143c8892fb", false},
		{"", "i-0123abcd", false},
		{"generic", "i-0123abcd", false},
	} {
		if err := ValidateInstanceID(tc.provider, tc.id); (err == nil) != tc.ok {
			t.Errorf("%s %q: %v", tc.provider, tc.id, err)
		}
	}
}

func reproducibleBase() Config {
	return Config{Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1, Network: "none"}
}

func TestNormalizeReproducibilityOptions(t *testing.T) {
	ok := func(c Config) Config {
		t.Helper()
		n, err := c.Normalize()
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	bad := func(c Config, want string) {
		t.Helper()
		if _, err := c.Normalize(); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%+v: error %v, want %q", c, err, want)
		}
	}
	c := reproducibleBase()
	c.Clock = "2026-11-30T09:00:00+09:00"
	if n := ok(c); n.Clock != "2026-11-30T00:00:00Z" {
		t.Fatalf("clock not converted to UTC: %q", n.Clock)
	}
	for _, v := range []string{"2026-11-30", "2026-11-30 00:00:00Z", "2026-11-30T00:00:00", "2026-11-30T00:00:00.5Z", "1969-12-31T23:59:59Z", "tomorrow"} {
		c := reproducibleBase()
		c.Clock = v
		bad(c, "--clock")
	}

	c = reproducibleBase()
	c.ImageSHA256 = strings.Repeat("AB", 32)
	if n := ok(c); n.ImageSHA256 != strings.Repeat("ab", 32) {
		t.Fatalf("digest not lowercased: %q", n.ImageSHA256)
	}
	for _, v := range []string{"abc", strings.Repeat("g", 64), strings.Repeat("a", 65)} {
		c := reproducibleBase()
		c.ImageSHA256 = v
		bad(c, "--image-sha256")
	}

	for _, v := range []string{"line\nbreak", "nul\x00", strings.Repeat("s", MaxSeedBytes+1), "\xff"} {
		c := reproducibleBase()
		c.Seed = v
		bad(c, "--seed")
	}
	c = reproducibleBase()
	c.Seed = "any text, even with spaces"
	ok(c)

	c = reproducibleBase()
	c.InstanceID = "i-0123abcd"
	bad(c, "--instance-id requires")
	c.Profile = "ec2"
	if n := ok(c); n.InstanceID != "i-0123abcd" {
		t.Fatalf("instance ID %q", n.InstanceID)
	}
	c.Profile = "gce"
	bad(c, "GCE --instance-id")
	c.InstanceID = "42"
	ok(c)
	c.Profile = "azure"
	bad(c, "Azure --instance-id")
}

func TestClockAddsRTCBaseOnly(t *testing.T) {
	dir := t.TempDir()
	code, vars := filepath.Join(dir, "code.fd"), filepath.Join(dir, "vars.fd")
	for _, path := range []string{code, vars} {
		if err := os.WriteFile(path, []byte("firmware"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, arch := range []string{"amd64", "arm64"} {
		c := reproducibleBase()
		c.Arch, c.Boot, c.FirmwareCode, c.FirmwareVars = arch, "uefi", code, vars
		plain, err := c.Normalize()
		if err != nil {
			t.Fatal(err)
		}
		before := plain.Args("overlay.qcow2", "vars.fd")
		if slices.Contains(before, "-rtc") {
			t.Fatalf("%s: -rtc without --clock: %q", arch, before)
		}
		c.Clock = "2026-11-30T00:00:00Z"
		pinned, err := c.Normalize()
		if err != nil {
			t.Fatal(err)
		}
		after := pinned.Args("overlay.qcow2", "vars.fd")
		i := slices.Index(after, "-rtc")
		if i < 0 || i+1 >= len(after) || after[i+1] != "base=2026-11-30T00:00:00" {
			t.Fatalf("%s: -rtc base missing: %q", arch, after)
		}
		if rest := slices.Delete(slices.Clone(after), i, i+2); !slices.Equal(rest, before) {
			t.Fatalf("%s: --clock changed other arguments:\n%q\n%q", arch, before, rest)
		}
	}
}

// The Azure ARM64 TCG runner rewrites the generic frontend; the RTC base
// must survive the rewrite.
func TestClockSurvivesAzureARM64TCGArgs(t *testing.T) {
	c := Config{Arch: "arm64", Boot: "uefi", Accel: "tcg", MemoryMiB: 512, CPUs: 1, Profile: "azure", Metadata: "azure", Clock: "2030-01-02T03:04:05Z"}
	c.Network, c.NetworkDevice, c.RootDevice = "isolated", "virtio", "virtio"
	args, err := azureARM64TCGArgs(c.Args("overlay.qcow2", "vars.fd"), "/plugin.so", "/root.raw", "/installer.raw", c.nicMAC())
	if err != nil {
		t.Fatal(err)
	}
	if i := slices.Index(args, "-rtc"); i < 0 || args[i+1] != "base=2030-01-02T03:04:05" {
		t.Fatalf("-rtc lost: %q", args)
	}
}

func TestResolveIdentityPrecedence(t *testing.T) {
	const seed = "0123456789abcdef"
	resolve := func(cfg Config, kind string, preset string) *report.Report {
		t.Helper()
		cfg.Seed = seed
		cfg, err := cfg.Normalize()
		if err != nil {
			t.Fatal(err)
		}
		r := &report.Report{}
		var m ec2.Config
		var g gce.Config
		var a azure.Config
		switch cfg.identityProvider() {
		case "ec2":
			m.InstanceID = preset
		case "gce":
			g.InstanceID = preset
		case "azure":
			a.VMID = preset
		}
		if err := resolveIdentity(cfg, kind, r, &m, &g, &a); err != nil {
			t.Fatal(err)
		}
		return r
	}
	c := reproducibleBase()
	c.Profile = "ec2"
	r := resolve(c, "", "")
	if r.InstanceID != "i-fdb81f22d64e5fa5e" || r.IdentitySource != IdentitySourceSeed || r.MachineIdentity == nil || r.MachineIdentity.InstanceID != r.InstanceID {
		t.Fatalf("seed: %+v", r)
	}
	if r := resolve(c, KindReprovisionedInstanceID, ""); r.InstanceID != "i-97a527d408408de2a" {
		t.Fatalf("reprovisioned kind: %q", r.InstanceID)
	}
	if r := resolve(c, "", "i-00000000000000001"); r.InstanceID != "i-00000000000000001" || r.IdentitySource != IdentitySourceExplicit {
		t.Fatalf("caller preset: %+v", r)
	}
	c.InstanceID = "i-0123abcd"
	if r := resolve(c, "", "i-00000000000000001"); r.InstanceID != "i-0123abcd" || r.IdentitySource != IdentitySourceExplicit || r.MachineIdentity.InstanceID != "i-0123abcd" {
		t.Fatalf("explicit must beat preset and seed: %+v", r)
	}

	g := reproducibleBase()
	g.Profile = "gce"
	if r := resolve(g, "", ""); r.InstanceID != "18291048398983989168" || r.MachineIdentity == nil {
		t.Fatalf("gce: %+v", r)
	}
	a := reproducibleBase()
	a.Profile = "azure"
	if r := resolve(a, "", ""); r.InstanceID != "cd593f1f-b307-4477-bb4e-e9143c8892fb" || r.MachineIdentity == nil || r.MachineIdentity.UUID != r.InstanceID {
		t.Fatalf("azure: %+v", r)
	}
	// Metadata without a machine profile gets an instance ID but no SMBIOS identity.
	m := Config{Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1, Profile: "generic", Metadata: "ec2"}
	if r := resolve(m, "", ""); r.InstanceID != "i-fdb81f22d64e5fa5e" || r.MachineIdentity != nil {
		t.Fatalf("generic profile: %+v", r)
	}
	if r := resolve(reproducibleBase(), "", ""); r.InstanceID != "" || r.IdentitySource != "" {
		t.Fatalf("no provider: %+v", r)
	}
}

func TestCheckImageDigest(t *testing.T) {
	want := strings.Repeat("ab", 32)
	for _, tc := range []struct {
		pinned, actual string
		status         report.Status
	}{
		{"", "anything", ""},
		{want, want, report.Passed},
		{want, strings.Repeat("cd", 32), report.Failed},
		{want, "", report.Failed},
	} {
		r := &report.Report{}
		err := checkImageDigest(Config{ImageSHA256: tc.pinned}, image.Info{Path: "disk.raw", SHA256: tc.actual}, r)
		if (err == nil) != (tc.status != report.Failed) {
			t.Fatalf("%+v: %v", tc, err)
		}
		if tc.status == "" {
			if len(r.Checks) != 0 {
				t.Fatalf("unpinned digest must add no check: %+v", r.Checks)
			}
			continue
		}
		if len(r.Checks) != 1 || r.Checks[0].Name != "image-digest" || !r.Checks[0].Required || r.Checks[0].Status != tc.status {
			t.Fatalf("%+v: checks %+v", tc, r.Checks)
		}
	}
}

func TestReproducibleInvocationDoesNotAlias(t *testing.T) {
	shared := &report.Invocation{Options: map[string]any{"memory": int64(2048)}}
	got := reproducibleInvocation(shared, Config{Seed: "s1"})
	if got == shared || shared.Seed != "" || got.Seed != "s1" || got.SeedSource != SeedSourceFlag || got.Options["memory"] != int64(2048) || got.Reproduce == "" {
		t.Fatalf("invocation %+v (shared %+v)", got, shared)
	}
	if got := reproducibleInvocation(nil, Config{Seed: "s2", seedRandom: true}); got.Seed != "s2" || got.SeedSource != SeedSourceRandom {
		t.Fatalf("random seed %+v", got)
	}
}

// The second instance of a reprovisioning run gets its own derived ID, even
// when the first was pinned, and the pinned digest does not apply to the
// captured image.
func TestReprovisioningDerivesAFreshIdentity(t *testing.T) {
	parent := &report.Report{Directory: t.TempDir()}
	var children []RunOptions
	run := func(_ context.Context, opts RunOptions) (*report.Report, error) {
		children = append(children, opts)
		return &report.Report{Status: report.Failed, Directory: filepath.Join(parent.Directory, "child")}, nil
	}
	cfg := Config{VerifyReprovisioning: true, VerifyProvisioning: true, Seed: "s", InstanceID: "i-0123abcd", ImageSHA256: strings.Repeat("ab", 32)}
	_ = reprovision(context.Background(), RunOptions{}, cfg, parent, run, nil)
	if len(children) != 1 {
		t.Fatalf("children %d", len(children))
	}
	first := children[0]
	if first.Config.Seed != "s" || first.Config.InstanceID != "i-0123abcd" || first.Config.ImageSHA256 == "" || first.identityKind != "" {
		t.Fatalf("first instance %+v", first.Config)
	}

	children = nil
	passing := func(_ context.Context, opts RunOptions) (*report.Report, error) {
		children = append(children, opts)
		return &report.Report{Status: report.Passed, Directory: filepath.Join(parent.Directory, "child")}, nil
	}
	flatten := func(context.Context, string, string) (image.Info, error) { return image.Info{Path: "captured"}, nil }
	_ = reprovision(context.Background(), RunOptions{}, cfg, parent, passing, flatten)
	if len(children) != 2 {
		t.Fatalf("children %d", len(children))
	}
	second := children[1]
	if second.Config.Seed != "s" || second.Config.InstanceID != "" || second.Config.ImageSHA256 != "" || second.identityKind != KindReprovisionedInstanceID {
		t.Fatalf("second instance %+v kind %q", second.Config, second.identityKind)
	}
}
