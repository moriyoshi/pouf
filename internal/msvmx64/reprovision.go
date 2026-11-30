// SPDX-License-Identifier: MIT OR Apache-2.0

package msvmx64

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"pouf/internal/image"
	"pouf/internal/report"
	"pouf/internal/repro"
	"pouf/internal/verify"
)

// ReprovisioningResult records both disposable VM instances. The first disk is
// captured only after authenticated provisioning and verified guest shutdown.
type ReprovisioningResult struct {
	Initial       *Result `json:"initial,omitempty"`
	Reprovisioned *Result `json:"reprovisioned,omitempty"`
}

func reprovision(ctx context.Context, c Config, run func(context.Context, Config) (Result, error)) (result Result, err error) {
	result.Scope, result.Experimental = "azure-x64-tcg-reprovisioning", true
	if ctx == nil || !c.ProvisioningMedia {
		return result, errors.New("Azure reprovisioning requires a context and provisioning media")
	}
	if len(c.ReprovisionUserData) > 65536 {
		return result, errors.New("Azure reprovisioning custom data exceeds 64 KiB")
	}
	original, err := inspectSource(ctx, c)
	if err != nil {
		return result, err
	}
	if err = c.checkSourceDigest(original, &result); err != nil {
		return result, err
	}
	// The pinned digest applies to the source only, checked once here.
	digestChecks := result.Checks
	c.ImageSHA256 = ""
	dir, err := os.MkdirTemp("", "pouf-msvm-reprovision-")
	if err != nil {
		return result, err
	}
	defer func() {
		check, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		digest, digestErr := image.Digest(check, original.Path)
		result.SourceSHA256 = original.SHA256
		result.SourceUnchanged = digestErr == nil && strings.EqualFold(digest, original.SHA256)
		if digestErr == nil && !result.SourceUnchanged {
			digestErr = errors.New("source image changed during reprovisioning")
		}
		err = errors.Join(err, digestErr, os.RemoveAll(dir))
	}()
	state := &ReprovisioningResult{}
	result.Reprovisioning = state
	firstKey, _, err := verify.Key()
	if err != nil {
		return result, err
	}
	secondKey, _, err := verify.Key()
	if err != nil {
		return result, err
	}
	first := c
	first.Image = original.Path
	first.VerifyReprovisioning = false
	first.ReprovisionUserData, first.ReprovisionCommands = nil, nil
	first.VerifyProvisioning, first.VerifyShutdown = true, true
	first.rebootSigner = firstKey
	first.captureShutdownPath = filepath.Join(dir, "captured.raw")
	initial, firstErr := run(ctx, first)
	state.Initial = &initial
	if firstErr != nil {
		return result, fmt.Errorf("initial Azure instance: %w", firstErr)
	}
	if !initial.SourceUnchanged || !initial.shutdownSnapshotReady || !initial.GuestPoweredOff || !initial.ShutdownAcknowledged || initial.Provisioning == nil || !initial.Provisioning.Verified || initial.Provisioning.Evidence == nil {
		return result, errors.New("initial Azure instance did not verify and shut down with a captured disk")
	}
	a := initial.Provisioning.Evidence
	if initial.VMID == "" || a.InstanceID != initial.VMID || !strings.EqualFold(a.UUID, initial.VMID) || a.BootID == "" {
		return result, errors.New("initial Azure instance did not establish its VM, machine and boot identities")
	}
	second := c
	second.Image = first.captureShutdownPath
	second.runnerRawImage = true
	second.VerifyReprovisioning = false
	second.ReprovisionUserData, second.ReprovisionCommands = nil, nil
	second.VerifyProvisioning = true
	// The fresh instance always derives its own VM ID from the seed, even
	// when --instance-id pinned the first.
	second.InstanceID, second.identityKind = "", repro.KindReprovisionedInstanceID
	second.rebootSigner, second.previousSigner, second.previousVMID = secondKey, firstKey, initial.VMID
	second.AssertCommands = append(append([]string(nil), c.AssertCommands...), c.ReprovisionCommands...)
	if c.ReprovisionUserData != nil {
		second.UserData = append([]byte(nil), c.ReprovisionUserData...)
	}
	reprovisioned, secondErr := run(ctx, second)
	state.Reprovisioned = &reprovisioned
	result = reprovisioned
	result.Scope = "azure-x64-tcg-reprovisioning"
	result.Reprovisioning = state
	result.Checks = append(append([]report.Check(nil), digestChecks...), reprovisioned.Checks...)
	if secondErr != nil {
		return result, fmt.Errorf("reprovisioned Azure instance: %w", secondErr)
	}
	if !reprovisioned.SourceUnchanged || reprovisioned.Provisioning == nil || !reprovisioned.Provisioning.Verified || reprovisioned.Provisioning.Evidence == nil {
		return result, errors.New("reprovisioned Azure instance did not complete authenticated provisioning")
	}
	b := reprovisioned.Provisioning.Evidence
	if reprovisioned.VMID == "" || initial.VMID == reprovisioned.VMID || b.InstanceID != reprovisioned.VMID || !strings.EqualFold(b.UUID, reprovisioned.VMID) || b.BootID == "" || a.BootID == b.BootID || strings.EqualFold(a.UUID, b.UUID) {
		return result, errors.New("reprovisioned Azure instance did not acquire distinct VM, machine and boot identities")
	}
	return result, nil
}
