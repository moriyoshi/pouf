// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"pouf/internal/image"
	"pouf/internal/provider/ec2"
	"pouf/internal/provider/gce"
	"pouf/internal/report"
)

func TestReprovisioningStagesAndFailures(t *testing.T) {
	for _, mode := range []string{"success", "initial-failure", "capture-failure", "second-failure", "save-failure", "same-identity", "same-boot"} {
		t.Run(mode, func(t *testing.T) {
			parent := &report.Report{Directory: t.TempDir()}
			initialID := "i-00000000000000001"
			var firstKey ssh.Signer
			calls, captures := 0, 0
			run := func(_ context.Context, opts RunOptions) (*report.Report, error) {
				calls++
				if opts.Config.VerifyReprovisioning || opts.ReprovisionUserData != nil || len(opts.ReprovisionCommands) != 0 {
					t.Fatal("child would recursively invoke reprovisioning")
				}
				id, boot := initialID, "00000000-0000-4000-8000-000000000001"
				if calls == 1 {
					firstKey = opts.managedSigner
					if !opts.poweroffAfterVerify || firstKey == nil || string(opts.Metadata.UserData) != "first" || len(opts.AssertCommands) != 1 {
						t.Fatal("initial instance configuration lost")
					}
				} else {
					id, boot = "i-00000000000000002", "00000000-0000-4000-8000-000000000002"
					if opts.poweroffAfterVerify || opts.Image.Path != "captured" || opts.Metadata.InstanceID != "" || string(opts.Metadata.UserData) != "second" ||
						len(opts.AssertCommands) != 2 || opts.previousSigner != firstKey || opts.previousInstanceID != initialID ||
						string(opts.managedSigner.PublicKey().Marshal()) == string(firstKey.PublicKey().Marshal()) {
						t.Fatal("second instance identity, disk, key, or assertion configuration incorrect")
					}
					if mode == "same-identity" {
						id = initialID
					}
					if mode == "same-boot" {
						boot = "00000000-0000-4000-8000-000000000001"
					}
				}
				identity, _ := ec2.NewIdentity(id)
				r := &report.Report{Status: report.Passed, Directory: filepath.Join(parent.Directory, id), InstanceID: id, MachineIdentity: identity, Boots: []report.Boot{{BootID: boot}}}
				if mode == "initial-failure" && calls == 1 || mode == "second-failure" && calls == 2 {
					r.Status = report.Failed
					return r, errors.New("guest failed")
				}
				if mode == "save-failure" && calls == 2 {
					return r, errors.New("cannot save report")
				}
				return r, nil
			}
			flatten := func(_ context.Context, source, dest string) (image.Info, error) {
				captures++
				if calls != 1 || !strings.HasSuffix(source, "overlay.qcow2") || filepath.Dir(dest) != parent.Directory {
					t.Fatal("capture order or paths incorrect")
				}
				if mode == "capture-failure" {
					return image.Info{}, errors.New("capture failed")
				}
				return image.Info{Path: "captured"}, nil
			}
			cfg := Config{VerifyReprovisioning: true, VerifyProvisioning: true}
			opts := RunOptions{Metadata: ec2.Config{InstanceID: initialID, UserData: []byte("first")}, AssertCommands: []string{"common"}, ReprovisionCommands: []string{"second only"}, ReprovisionUserData: []byte("second")}
			err := reprovision(context.Background(), opts, cfg, parent, run, flatten)
			if (err == nil) != (mode == "success") {
				t.Fatalf("mode=%s err=%v", mode, err)
			}
			parent.Complete()
			want := report.Failed
			switch mode {
			case "success":
				want = report.Passed
			case "capture-failure", "save-failure":
				want = report.Inconclusive
			}
			if parent.Status != want {
				t.Fatalf("status=%s want=%s checks=%+v", parent.Status, want, parent.Checks)
			}
			if mode == "initial-failure" && (calls != 1 || captures != 0) {
				t.Fatal("continued after initial failure")
			}
			if mode == "capture-failure" && calls != 1 {
				t.Fatal("launched from failed capture")
			}
		})
	}
}

func TestReprovisioningConfiguration(t *testing.T) {
	cfg := Config{Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 128, CPUs: 1, VerifyReprovisioning: true, SSHUser: "debian"}
	normalized, err := cfg.Normalize()
	if err != nil || !normalized.VerifyProvisioning {
		t.Fatalf("normalization: %+v %v", normalized, err)
	}
	cfg.VerifyReboot = true
	if _, err := cfg.Normalize(); err == nil {
		t.Fatal("combined independent scenarios accepted")
	}
	cfg.VerifyReboot = false
	cfg.SSHUser = ""
	if _, err := cfg.Normalize(); err == nil {
		t.Fatal("missing account accepted")
	}
}

func TestReprovisioningCapturesActiveIndependentNVMeDisk(t *testing.T) {
	parent := &report.Report{Directory: t.TempDir()}
	calls := 0
	run := func(_ context.Context, opts RunOptions) (*report.Report, error) {
		calls++
		id, boot := "i-00000000000000001", "00000000-0000-4000-8000-000000000001"
		if calls == 2 {
			id, boot = "i-00000000000000002", "00000000-0000-4000-8000-000000000002"
			if opts.Image.Path != "captured" {
				t.Fatalf("second instance did not use captured disk: %+v", opts.Image)
			}
		}
		identity, err := ec2.NewIdentity(id)
		if err != nil {
			t.Fatal(err)
		}
		return &report.Report{Status: report.Passed, Directory: filepath.Join(parent.Directory, id), InstanceID: id, MachineIdentity: identity, Boots: []report.Boot{{BootID: boot}}}, nil
	}
	flatten := func(_ context.Context, source, dest string) (image.Info, error) {
		if calls != 1 || source != filepath.Join(parent.Directory, "i-00000000000000001", "root.raw") || dest != filepath.Join(parent.Directory, "cached-image.qcow2") {
			t.Fatalf("wrong snapshot source or order: %q -> %q after %d runs", source, dest, calls)
		}
		return image.Info{Path: "captured"}, nil
	}
	if err := reprovision(context.Background(), RunOptions{}, Config{Profile: "ec2", RootDevice: "nitro-ebs-vfio"}, parent, run, flatten); err != nil || calls != 2 {
		t.Fatalf("EBS reprovisioning: calls=%d err=%v", calls, err)
	}
	parent = &report.Report{Directory: t.TempDir()}
	calls = 0
	if err := reprovision(context.Background(), RunOptions{}, Config{Profile: "gce", RootDevice: "gce-nvme-vfio"}, parent, run, flatten); err != nil || calls != 2 {
		t.Fatalf("GCE NVMe reprovisioning: calls=%d err=%v", calls, err)
	}
}

func TestGCEReprovisioningRoutesIdentityAndUserData(t *testing.T) {
	parent := &report.Report{Directory: t.TempDir()}
	const initialID = "1234567890123456789"
	var firstKey ssh.Signer
	calls := 0
	run := func(_ context.Context, opts RunOptions) (*report.Report, error) {
		calls++
		id, boot := initialID, "00000000-0000-4000-8000-000000000001"
		if calls == 1 {
			firstKey = opts.managedSigner
			if !opts.poweroffAfterVerify || firstKey == nil || opts.GCEMetadata.InstanceID != initialID || string(opts.GCEMetadata.UserData) != "first" {
				t.Fatal("initial GCE instance configuration lost")
			}
		} else {
			id, boot = "9876543210987654321", "00000000-0000-4000-8000-000000000002"
			if opts.poweroffAfterVerify || opts.Image.Path != "captured" || opts.GCEMetadata.InstanceID != "" || string(opts.GCEMetadata.UserData) != "second" || opts.previousSigner != firstKey || opts.previousInstanceID != initialID || len(opts.AssertCommands) != 2 {
				t.Fatal("second GCE instance identity, disk, key, data, or assertions incorrect")
			}
		}
		identity, err := gce.NewIdentity(id)
		if err != nil {
			t.Fatal(err)
		}
		return &report.Report{Status: report.Passed, Directory: filepath.Join(parent.Directory, id), InstanceID: id, MachineIdentity: identity, Boots: []report.Boot{{BootID: boot}}}, nil
	}
	flatten := func(_ context.Context, _, _ string) (image.Info, error) { return image.Info{Path: "captured"}, nil }
	cfg := Config{Profile: "gce", VerifyReprovisioning: true, VerifyProvisioning: true}
	opts := RunOptions{GCEMetadata: gce.Config{InstanceID: initialID, UserData: []byte("first")}, ReprovisionUserData: []byte("second"), AssertCommands: []string{"common"}, ReprovisionCommands: []string{"second"}}
	if err := reprovision(context.Background(), opts, cfg, parent, run, flatten); err != nil || calls != 2 {
		t.Fatalf("GCE reprovisioning: calls=%d err=%v", calls, err)
	}
}
