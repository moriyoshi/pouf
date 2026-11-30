// SPDX-License-Identifier: MIT OR Apache-2.0

package msvmx64

import (
	"time"

	"pouf/internal/image"
	"pouf/internal/repro"
)

// reproduceNote is the result's reminder of what reproduces a run.
const reproduceNote = "Repeat with the same options, --seed set to the recorded seed, and an image whose SHA-256 is source_sha256 (--image-sha256 enforces it) to obtain the same Azure VM ID, SMBIOS serial and BIOS GUID; --clock pins the start of QEMU's emulated RTC only. Managed SSH keys, firmware entropy, boot IDs, timing and guest-side randomness are not pinned."

// reproducible validates and canonicalizes the reproducibility options and
// draws a random seed when none is set. Reprovisioning children inherit the
// seed and its provenance through their Config, so it is idempotent.
func (c Config) reproducible() (Config, error) {
	p, err := repro.Pins{Seed: c.Seed, InstanceID: c.InstanceID, Clock: c.Clock, ImageSHA256: c.ImageSHA256}.Normalize("azure")
	if err != nil {
		return c, err
	}
	c.Seed, c.InstanceID, c.Clock, c.ImageSHA256 = p.Seed, p.InstanceID, p.Clock, p.ImageSHA256
	if c.Seed == "" {
		if c.Seed, err = repro.NewSeed(); err != nil {
			return c, err
		}
		c.seedRandom = true
	}
	return c, nil
}

// vmID is the Azure VM ID and its identity source: an explicit --instance-id,
// or pouf run's Azure derivation from the seed (instance name "").
func (c Config) vmID() (string, string, error) {
	if c.InstanceID != "" {
		return c.InstanceID, repro.IdentitySourceExplicit, nil
	}
	kind := c.identityKind
	if kind == "" {
		kind = repro.KindInstanceID
	}
	id, err := repro.DeriveInstanceID(c.Seed, "azure", kind, "")
	return id, repro.IdentitySourceSeed, err
}

// checkSourceDigest enforces --image-sha256 on an inspected user-supplied
// source and records the required image-digest check. Runner-created disks
// are never checked.
func (c Config) checkSourceDigest(info image.Info, result *Result) error {
	if c.runnerRawImage {
		return nil
	}
	check, err := repro.CheckImageDigest(c.ImageSHA256, info.SHA256, info.Path)
	if check != nil {
		result.Checks = append(result.Checks, *check)
	}
	return err
}

// rtcArgs is -rtc base= for a pinned clock and nothing otherwise, so the
// QEMU command line is unchanged without --clock. A later boot of a
// guest-reboot sequence continues from the pinned time by the whole seconds
// elapsed since the first launch.
func (c Config) rtcArgs(now time.Time) []string {
	t, ok := repro.Pins{Clock: c.Clock}.ClockTime()
	if !ok {
		return nil
	}
	if !c.clockOrigin.IsZero() && now.After(c.clockOrigin) {
		t = t.Add(now.Sub(c.clockOrigin).Truncate(time.Second))
	}
	return repro.QEMURTCArgs(t)
}
