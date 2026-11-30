// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"time"

	"pouf/internal/image"
	"pouf/internal/provider/azure"
	"pouf/internal/provider/ec2"
	"pouf/internal/provider/gce"
	"pouf/internal/report"
	"pouf/internal/repro"
)

// Reproducible runs pin what pouf would otherwise randomize. Every instance
// identity follows from one seed: the --seed value, or a random one recorded
// in the report. See "Reproducibility" in docs/usage/configuration.md.

// Identity kinds. The second instance of a reprovisioning run must differ
// from the first, so it derives from its own kind.
const (
	KindInstanceID              = repro.KindInstanceID
	KindReprovisionedInstanceID = repro.KindReprovisionedInstanceID
)

// Provenance values recorded in the report.
const (
	SeedSourceFlag         = repro.SeedSourceFlag
	SeedSourceRandom       = repro.SeedSourceRandom
	IdentitySourceExplicit = repro.IdentitySourceExplicit
	IdentitySourceSeed     = repro.IdentitySourceSeed
)

// MaxSeedBytes bounds --seed.
const MaxSeedBytes = repro.MaxSeedBytes

// ValidateSeed is repro.ValidateSeed.
func ValidateSeed(seed string) error { return repro.ValidateSeed(seed) }

// NewSeed is repro.NewSeed.
func NewSeed() (string, error) { return repro.NewSeed() }

// DeriveInstanceID is repro.DeriveInstanceID.
func DeriveInstanceID(seed, provider, kind, name string) (string, error) {
	return repro.DeriveInstanceID(seed, provider, kind, name)
}

// ValidateInstanceID is repro.ValidateInstanceID.
func ValidateInstanceID(provider, id string) error { return repro.ValidateInstanceID(provider, id) }

// identityProvider is the provider whose instance ID the run synthesizes, or
// "" when it synthesizes none. A profile and metadata provider other than
// generic/none always match (Normalize).
func (c Config) identityProvider() string {
	for _, p := range []string{c.Metadata, c.Profile} {
		if p == "ec2" || p == "gce" || p == "azure" {
			return p
		}
	}
	return ""
}

// ParseClock is repro.ParseClock.
func ParseClock(value string) (time.Time, error) { return repro.ParseClock(value) }

// normalizeReproducibility validates and canonicalizes the seed, explicit
// instance ID, clock and expected image digest.
func (c Config) normalizeReproducibility() (Config, error) {
	p, err := repro.Pins{Seed: c.Seed, InstanceID: c.InstanceID, Clock: c.Clock, ImageSHA256: c.ImageSHA256}.Normalize(c.identityProvider())
	if err != nil {
		return c, err
	}
	c.Seed, c.InstanceID, c.Clock, c.ImageSHA256 = p.Seed, p.InstanceID, p.Clock, p.ImageSHA256
	return c, nil
}

// rtcArgs is -rtc for a pinned clock, nothing otherwise. The clock was
// validated by Normalize.
func (c Config) rtcArgs() []string {
	t, ok := repro.Pins{Clock: c.Clock}.ClockTime()
	if !ok {
		return nil
	}
	return repro.QEMURTCArgs(t)
}

// resolveIdentity chooses the instance ID of the run's provider and records
// it, its source and the SMBIOS identity derived from it in r. An explicit
// Config.InstanceID wins, then an ID the caller preset in the provider
// metadata, then the seed derivation for kind ("" means KindInstanceID).
func resolveIdentity(cfg Config, kind string, r *report.Report, metadata *ec2.Config, gceMetadata *gce.Config, azureMetadata *azure.Config) error {
	provider := cfg.identityProvider()
	var preset *string
	switch provider {
	case "ec2":
		preset = &metadata.InstanceID
	case "gce":
		preset = &gceMetadata.InstanceID
	case "azure":
		preset = &azureMetadata.VMID
	default:
		return nil
	}
	if kind == "" {
		kind = KindInstanceID
	}
	source := IdentitySourceExplicit
	switch {
	case cfg.InstanceID != "":
		*preset = cfg.InstanceID
	case *preset != "":
	default:
		id, err := DeriveInstanceID(cfg.Seed, provider, kind, cfg.InstanceName)
		if err != nil {
			return err
		}
		*preset, source = id, IdentitySourceSeed
	}
	r.InstanceID, r.IdentitySource = *preset, source
	if cfg.Profile != provider {
		return nil
	}
	var err error
	switch provider {
	case "ec2":
		r.MachineIdentity, err = ec2.NewIdentity(*preset)
	case "gce":
		r.MachineIdentity, err = gce.NewIdentity(*preset)
	case "azure":
		r.MachineIdentity, err = azure.NewIdentity(*preset)
	}
	return err
}

// checkImageDigest enforces --image-sha256 against the digest computed when
// the source image was inspected. It records a required image-digest check
// only when a digest is pinned.
func checkImageDigest(cfg Config, info image.Info, r *report.Report) error {
	check, err := repro.CheckImageDigest(cfg.ImageSHA256, info.SHA256, info.Path)
	if check != nil {
		r.Checks = append(r.Checks, *check)
	}
	return err
}

// reproduceNote is the report's reminder of what reproduces a run.
const reproduceNote = "Repeat with the options above, --seed set to the recorded seed, and an image whose SHA-256 is image.sha256 (--image-sha256 enforces it) to obtain the same instance and SMBIOS identities; --clock pins the guest RTC start. Managed SSH keys, IMDS tokens, boot IDs, timing and guest-side randomness are not pinned."

// reproducibleInvocation copies inv (which may be nil or shared by the
// instances of a reprovisioning run) and records the seed that the run's
// identities follow from.
func reproducibleInvocation(inv *report.Invocation, cfg Config) *report.Invocation {
	out := &report.Invocation{}
	if inv != nil {
		*out = *inv
	}
	out.Seed, out.SeedSource, out.Reproduce = cfg.Seed, SeedSourceFlag, reproduceNote
	if cfg.seedRandom {
		out.SeedSource = SeedSourceRandom
	}
	return out
}
