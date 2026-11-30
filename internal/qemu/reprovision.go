// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"pouf/internal/image"
	"pouf/internal/report"
	"pouf/internal/verify"
)

// Reprovisioning uses two separate VM processes. The first must power off
// naturally before its active disk is captured. No cache or filesystem repair is
// performed. Each child owns its own network, managed key, and EFI variables.
func executeReprovisioning(ctx context.Context, opts RunOptions, cfg Config, r *report.Report) error {
	flatten := image.Flatten
	if cfg.RootDevice == "nitro-ebs-vfio" || cfg.RootDevice == "gce-nvme-vfio" {
		flatten = image.FlattenRaw
	}
	return reprovision(ctx, opts, cfg, r, Run, flatten)
}

func reprovision(ctx context.Context, opts RunOptions, cfg Config, r *report.Report,
	run func(context.Context, RunOptions) (*report.Report, error),
	flatten func(context.Context, string, string) (image.Info, error),
) error {
	first := opts
	first.Config = cfg
	first.Config.VerifyReprovisioning = false
	first.ReprovisionUserData = nil
	first.ReprovisionCommands = nil
	first.OutputRoot = r.Directory
	first.poweroffAfterVerify = true
	var err error
	first.managedSigner, _, err = verify.Key()
	if err != nil {
		r.Add("initial-key", report.Inconclusive, true, err.Error())
		return err
	}
	initial, err := run(ctx, first)
	recordInstance(r, "initial", initial, err)
	if err != nil || initial == nil || initial.Status != report.Passed {
		return errors.Join(err, errors.New("initial instance did not pass and power off"))
	}
	source := "overlay.qcow2"
	if cfg.RootDevice == "nitro-ebs-vfio" || cfg.RootDevice == "gce-nvme-vfio" {
		source = "root.raw"
	}
	snapshot, err := flatten(ctx, filepath.Join(initial.Directory, source), filepath.Join(r.Directory, "cached-image.qcow2"))
	if err != nil {
		r.Add("cached-image", report.Inconclusive, true, err.Error())
		return err
	}
	r.CachedImage = &snapshot
	r.Add("cached-image", report.Passed, true, "Stopped guest disk captured as a self-contained qcow2 image with provisioning caches preserved.")

	second := opts
	second.Config = first.Config
	second.ReprovisionUserData = nil
	second.ReprovisionCommands = nil
	second.OutputRoot = r.Directory
	second.Image = snapshot
	// Force a fresh identity even when a caller supplied the first instance
	// ID: the second instance derives its own from the shared seed. The
	// pinned source digest applied to the first instance's image, not to
	// the captured one.
	second.Metadata.InstanceID = ""
	second.GCEMetadata.InstanceID = ""
	second.Config.InstanceID = ""
	second.Config.ImageSHA256 = ""
	second.identityKind = KindReprovisionedInstanceID
	if opts.ReprovisionUserData != nil {
		if cfg.Profile == "gce" {
			second.GCEMetadata.UserData = opts.ReprovisionUserData
		} else {
			second.Metadata.UserData = opts.ReprovisionUserData
		}
	}
	second.AssertCommands = append(append([]string(nil), opts.AssertCommands...), opts.ReprovisionCommands...)
	second.managedSigner, _, err = verify.Key()
	if err != nil {
		r.Add("reprovision-key", report.Inconclusive, true, err.Error())
		return err
	}
	second.previousSigner = first.managedSigner
	second.previousInstanceID = initial.InstanceID
	reprovisioned, err := run(ctx, second)
	recordInstance(r, "reprovisioned", reprovisioned, err)
	if err != nil || reprovisioned == nil || reprovisioned.Status != report.Passed {
		return errors.Join(err, errors.New("cached image did not pass reprovisioning"))
	}
	if initial.MachineIdentity == nil || reprovisioned.MachineIdentity == nil ||
		initial.InstanceID == "" || initial.InstanceID == reprovisioned.InstanceID ||
		initial.MachineIdentity.UUID == reprovisioned.MachineIdentity.UUID {
		r.Add("fresh-instance", report.Failed, true, "Reprovisioning did not establish a distinct instance and machine identity.")
		return errors.New("reprovisioned instance identity did not change")
	}
	if len(initial.Boots) != 1 || len(reprovisioned.Boots) != 1 ||
		initial.Boots[0].BootID == "" || initial.Boots[0].BootID == reprovisioned.Boots[0].BootID {
		r.Add("fresh-instance", report.Failed, true, "Reprovisioning did not establish a distinct authenticated kernel boot ID.")
		return errors.New("reprovisioned boot identity did not change")
	}
	r.Add("fresh-instance", report.Passed, true, "New instance ID, SMBIOS UUID, kernel boot ID, and independently generated metadata SSH key verified.")
	return nil
}

func recordInstance(parent *report.Report, name string, child *report.Report, err error) {
	status := report.Inconclusive
	detail := "No child report was created."
	if child != nil {
		relative, _ := filepath.Rel(parent.Directory, filepath.Join(child.Directory, "report.json"))
		parent.Instances = append(parent.Instances, report.Instance{Name: name, InstanceID: child.InstanceID, Report: relative})
		status = child.Status
		detail = fmt.Sprintf("See %s for checks, launch configuration, and evidence.", relative)
	}
	if err != nil {
		detail += " " + err.Error()
		// An operational failure must never become a passing aggregate even if
		// the child completed its checks before an artifact-save error.
		if status == report.Passed {
			status = report.Inconclusive
		}
	}
	parent.Add(name+"-instance", status, true, detail)
}
