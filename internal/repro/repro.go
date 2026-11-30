// SPDX-License-Identifier: MIT OR Apache-2.0

// Package repro holds what every runner shares for reproducible runs: the
// identity seed, the instance ID derivation, the pinned clock and the pinned
// source image digest. See "Reproducibility" in docs/usage/configuration.md.
package repro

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

	"pouf/internal/provider/azure"
	"pouf/internal/provider/gce"
	"pouf/internal/report"
)

// identityDomain separates this derivation from any other use of the seed.
// Changing the derivation requires a new version string.
const identityDomain = "pouf-identity-v1"

// Identity kinds. The second instance of a reprovisioning run must differ
// from the first, so it derives from its own kind.
const (
	KindInstanceID              = "instance-id"
	KindReprovisionedInstanceID = "reprovisioned-instance-id"
)

// Provenance values recorded in reports.
const (
	SeedSourceFlag         = "flag"
	SeedSourceRandom       = "random"
	IdentitySourceExplicit = "explicit"
	IdentitySourceSeed     = "seed"
)

// MaxSeedBytes bounds --seed.
const MaxSeedBytes = 256

// ImageDigestCheck is the name of the required report check that enforces
// --image-sha256.
const ImageDigestCheck = "image-digest"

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

// rtcLayout is the -rtc base datetime format in QEMU's documented
// command-line usage ("2006-06-17T16:01:21"); QEMU treats it as UTC.
const rtcLayout = "2006-01-02T15:04:05"

// QEMURTCArgs is QEMU's -rtc option that starts the emulated RTC at t.
func QEMURTCArgs(t time.Time) []string {
	return []string{"-rtc", "base=" + t.UTC().Format(rtcLayout)}
}

// Pins are the reproducibility options of one run. The zero value pins
// nothing.
type Pins struct {
	Seed        string // --seed; empty draws a random seed
	InstanceID  string // --instance-id; overrides Seed for the first instance
	Clock       string // --clock; RFC 3339 UTC after Normalize
	ImageSHA256 string // --image-sha256; lowercase after Normalize
}

// Normalize validates and canonicalizes p. provider selects the explicit
// instance ID format; it may be empty when no instance ID is set.
func (p Pins) Normalize(provider string) (Pins, error) {
	if p.Seed != "" {
		if err := ValidateSeed(p.Seed); err != nil {
			return p, err
		}
	}
	if p.InstanceID != "" {
		if err := ValidateInstanceID(provider, p.InstanceID); err != nil {
			return p, err
		}
	}
	if p.Clock != "" {
		t, err := ParseClock(p.Clock)
		if err != nil {
			return p, err
		}
		p.Clock = t.Format(time.RFC3339)
	}
	if p.ImageSHA256 != "" {
		digest := strings.ToLower(p.ImageSHA256)
		if len(digest) != sha256.Size*2 {
			return p, errors.New("--image-sha256 must be 64 hexadecimal digits")
		}
		if _, err := hex.DecodeString(digest); err != nil {
			return p, errors.New("--image-sha256 must be 64 hexadecimal digits")
		}
		p.ImageSHA256 = digest
	}
	return p, nil
}

// ClockTime is the normalized Clock as a time, and false when no clock is
// pinned or Clock was not normalized.
func (p Pins) ClockTime() (time.Time, bool) {
	if p.Clock == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, p.Clock)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// CheckImageDigest compares the pinned digest (lowercase, from Normalize)
// with the digest computed when the source image at path was inspected. It
// returns no check when nothing is pinned, and an error with a failed
// required check when the digests differ or the actual digest is unknown.
func CheckImageDigest(pinned, actual, path string) (*report.Check, error) {
	if pinned == "" {
		return nil, nil
	}
	check := &report.Check{Name: ImageDigestCheck, Required: true}
	switch actual {
	case pinned:
		check.Status, check.Detail = report.Passed, "Source SHA-256 matches --image-sha256."
		return check, nil
	case "":
		check.Status, check.Detail = report.Failed, "The source digest is unknown, so --image-sha256 cannot be confirmed; the guest was not started."
		return check, errors.New("source image digest unknown; cannot confirm --image-sha256")
	}
	check.Status, check.Detail = report.Failed, fmt.Sprintf("Source SHA-256 %s does not match --image-sha256 %s; the guest was not started.", actual, pinned)
	return check, fmt.Errorf("source image %s has SHA-256 %s, not the --image-sha256 %s", path, actual, pinned)
}

// Invocation records the seed that a run's identities follow from, with
// note as its reproduce text.
func Invocation(seed string, random bool, note string) *report.Invocation {
	inv := &report.Invocation{Seed: seed, SeedSource: SeedSourceFlag, Reproduce: note}
	if random {
		inv.SeedSource = SeedSourceRandom
	}
	return inv
}
