// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"pouf/internal/image"
	"pouf/internal/provider/azure"
	"pouf/internal/provider/ec2"
	"pouf/internal/provider/gce"
	"pouf/internal/report"
)

// Reproducible runs pin what pouf would otherwise randomize. Every instance
// identity follows from one seed: the --seed value, or a random one recorded
// in the report. See "Reproducibility" in docs/CONFIG.md.

// identityDomain separates this derivation from any other use of the seed.
// Changing the derivation requires a new version string.
const identityDomain = "pouf-identity-v1"

// Identity kinds. The second instance of a reprovisioning run must differ
// from the first, so it derives from its own kind.
const (
	KindInstanceID              = "instance-id"
	KindReprovisionedInstanceID = "reprovisioned-instance-id"
)

// Provenance values recorded in the report.
const (
	SeedSourceFlag         = "flag"
	SeedSourceRandom       = "random"
	IdentitySourceExplicit = "explicit"
	IdentitySourceSeed     = "seed"
)

// MaxSeedBytes bounds --seed.
const MaxSeedBytes = 256

// ValidateSeed accepts 1 to MaxSeedBytes bytes of UTF-8 text without control
// characters. The seed is used byte-for-byte as an HMAC key; it is never
// hex-decoded, so "00ff" and "00FF" are different seeds.
func ValidateSeed(seed string) error {
	if seed == "" || len(seed) > MaxSeedBytes || !utf8.ValidString(seed) {
		return fmt.Errorf("--seed must be 1 to %d bytes of UTF-8 text", MaxSeedBytes)
	}
	for _, r := range seed {
		if unicode.IsControl(r) {
			return errors.New("--seed must not contain control characters")
		}
	}
	return nil
}

// NewSeed returns a random seed: 32 bytes as 64 lowercase hexadecimal digits.
// Passing it back as --seed reproduces the identities it derived.
func NewSeed() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// identityMAC is HMAC-SHA256(key=seed, "pouf-identity-v1\0" provider "\0"
// kind "\0" name).
func identityMAC(seed, provider, kind, name string) []byte {
	mac := hmac.New(sha256.New, []byte(seed))
	mac.Write([]byte(identityDomain + "\x00" + provider + "\x00" + kind + "\x00" + name))
	return mac.Sum(nil)
}

// DeriveInstanceID derives a provider instance ID from seed. name is the
// instance name (empty for a one-guest run); kind is KindInstanceID or
// KindReprovisionedInstanceID. Formats: EC2 "i-" and the first 17 lowercase
// hexadecimal digits of the MAC; GCE the first 8 MAC bytes as a big-endian
// decimal uint64 (1 if they are all zero); Azure the first 16 MAC bytes as a
// lowercase RFC 4122 version 4 UUID.
func DeriveInstanceID(seed, provider, kind, name string) (string, error) {
	if err := ValidateSeed(seed); err != nil {
		return "", err
	}
	sum := identityMAC(seed, provider, kind, name)
	switch provider {
	case "ec2":
		return "i-" + hex.EncodeToString(sum[:9])[:17], nil
	case "gce":
		n := binary.BigEndian.Uint64(sum[:8])
		if n == 0 {
			n = 1
		}
		return strconv.FormatUint(n, 10), nil
	case "azure":
		id := sum[:16]
		id[6] = (id[6] & 0x0f) | 0x40
		id[8] = (id[8] & 0x3f) | 0x80
		raw := hex.EncodeToString(id)
		return raw[:8] + "-" + raw[8:12] + "-" + raw[12:16] + "-" + raw[16:20] + "-" + raw[20:], nil
	}
	return "", fmt.Errorf("instance IDs require an EC2, GCE or Azure provider, not %q", provider)
}

var explicitEC2ID = regexp.MustCompile(`^i-(?:[0-9a-f]{8}|[0-9a-f]{17})$`)

// ValidateInstanceID checks an explicit --instance-id for provider: EC2 "i-"
// and 8 or 17 lowercase hexadecimal digits, GCE a canonical nonzero decimal
// uint64, Azure a canonical lowercase UUID.
func ValidateInstanceID(provider, id string) error {
	switch provider {
	case "ec2":
		if !explicitEC2ID.MatchString(id) {
			return errors.New("EC2 --instance-id must be i- followed by 8 or 17 lowercase hexadecimal digits")
		}
	case "gce":
		if _, err := gce.ParseID(id); err != nil {
			return fmt.Errorf("GCE --instance-id: %w", err)
		}
	case "azure":
		if _, err := azure.NewIdentity(id); err != nil {
			return errors.New("Azure --instance-id must be a canonical lowercase UUID")
		}
	default:
		return errors.New("--instance-id requires an EC2, GCE or Azure profile or metadata provider")
	}
	return nil
}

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

// clockLayout is the -rtc base datetime format in QEMU's documented
// command-line usage ("2006-06-17T16:01:21"); QEMU treats it as UTC.
const clockLayout = "2006-01-02T15:04:05"

// ParseClock parses --clock: an RFC 3339 time with whole seconds, converted
// to UTC, between 1970 and 9999.
func ParseClock(value string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("--clock must be an RFC 3339 time such as 2026-11-30T00:00:00Z: %w", err)
	}
	if t.Nanosecond() != 0 {
		return time.Time{}, errors.New("--clock must have whole seconds")
	}
	t = t.UTC()
	if t.Year() < 1970 || t.Year() > 9999 {
		return time.Time{}, errors.New("--clock must be between 1970 and 9999 in UTC")
	}
	return t, nil
}

// normalizeReproducibility validates and canonicalizes the seed, explicit
// instance ID, clock and expected image digest.
func (c Config) normalizeReproducibility() (Config, error) {
	if c.Seed != "" {
		if err := ValidateSeed(c.Seed); err != nil {
			return c, err
		}
	}
	if c.InstanceID != "" {
		if err := ValidateInstanceID(c.identityProvider(), c.InstanceID); err != nil {
			return c, err
		}
	}
	if c.Clock != "" {
		t, err := ParseClock(c.Clock)
		if err != nil {
			return c, err
		}
		c.Clock = t.Format(time.RFC3339)
	}
	if c.ImageSHA256 != "" {
		digest := strings.ToLower(c.ImageSHA256)
		if len(digest) != sha256.Size*2 {
			return c, errors.New("--image-sha256 must be 64 hexadecimal digits")
		}
		if _, err := hex.DecodeString(digest); err != nil {
			return c, errors.New("--image-sha256 must be 64 hexadecimal digits")
		}
		c.ImageSHA256 = digest
	}
	return c, nil
}

// rtcArgs is -rtc for a pinned clock, nothing otherwise. The clock was
// validated by Normalize.
func (c Config) rtcArgs() []string {
	if c.Clock == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339, c.Clock)
	if err != nil {
		return nil
	}
	return []string{"-rtc", "base=" + t.UTC().Format(clockLayout)}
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
	if cfg.ImageSHA256 == "" {
		return nil
	}
	switch info.SHA256 {
	case cfg.ImageSHA256:
		r.Add("image-digest", report.Passed, true, "Source SHA-256 matches --image-sha256.")
		return nil
	case "":
		r.Add("image-digest", report.Failed, true, "The source digest is unknown, so --image-sha256 cannot be confirmed; the guest was not started.")
		return errors.New("source image digest unknown; cannot confirm --image-sha256")
	}
	r.Add("image-digest", report.Failed, true, fmt.Sprintf("Source SHA-256 %s does not match --image-sha256 %s; the guest was not started.", info.SHA256, cfg.ImageSHA256))
	return fmt.Errorf("source image %s has SHA-256 %s, not the --image-sha256 %s", info.Path, info.SHA256, cfg.ImageSHA256)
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
