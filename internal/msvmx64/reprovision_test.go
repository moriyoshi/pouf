// SPDX-License-Identifier: MIT OR Apache-2.0

package msvmx64

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"pouf/internal/verify"
)

func TestReprovisionRequiresFreshVerifiedInstances(t *testing.T) {
	for _, tc := range []struct {
		name    string
		failure string
	}{
		{"success", ""},
		{"combined-lifecycle", ""},
		{"initial-failure", "initial-failure"},
		{"no-capture", "no-capture"},
		{"no-shutdown-ack", "no-shutdown-ack"},
		{"bad-initial-identity", "bad-initial-identity"},
		{"same-instance", "same-instance"},
		{"same-machine", "same-machine"},
		{"same-boot", "same-boot"},
		{"second-failure", "second-failure"},
		{"second-unverified", "second-unverified"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			imagePath := filepath.Join(t.TempDir(), "source.raw")
			if err := os.WriteFile(imagePath, make([]byte, 4096), 0600); err != nil {
				t.Fatal(err)
			}
			cfg := Config{Image: imagePath, ProvisioningMedia: true, VerifyReprovisioning: true,
				UserData: []byte("first"), ReprovisionUserData: []byte("second"),
				AssertCommands: []string{"first-check"}, ReprovisionCommands: []string{"second-check"}}
			if tc.name == "combined-lifecycle" {
				cfg.AllowGuestReboot, cfg.IndependentWorker, cfg.ResourceDiskMiB = true, true, 256
			}
			var calls int
			var captured, key string
			runner := func(_ context.Context, c Config) (Result, error) {
				calls++
				if c.VerifyReprovisioning || !c.VerifyProvisioning || c.rebootSigner == nil || c.ReprovisionUserData != nil || len(c.ReprovisionCommands) != 0 {
					t.Fatalf("incorrect instance config: %+v", c)
				}
				if c.AllowGuestReboot != cfg.AllowGuestReboot || c.IndependentWorker != cfg.IndependentWorker || c.ResourceDiskMiB != cfg.ResourceDiskMiB {
					t.Fatalf("instance lost lifecycle settings: %+v", c)
				}
				if calls == 1 {
					if !c.VerifyShutdown || c.captureShutdownPath == "" || string(c.UserData) != "first" || len(c.AssertCommands) != 1 || c.previousSigner != nil || c.runnerRawImage {
						t.Fatalf("incorrect initial instance config: %+v", c)
					}
					key = ssh.FingerprintSHA256(c.rebootSigner.PublicKey())
					captured = c.captureShutdownPath
					if err := os.WriteFile(captured, []byte("captured"), 0600); err != nil {
						t.Fatal(err)
					}
					if tc.failure == "initial-failure" {
						return Result{}, errors.New("first failed")
					}
					initialUUID := "vm-one"
					if tc.failure == "bad-initial-identity" {
						initialUUID = "different"
					}
					return Result{VMID: "vm-one", SourceUnchanged: true, shutdownSnapshotReady: tc.failure != "no-capture", GuestPoweredOff: true, ShutdownAcknowledged: tc.failure != "no-shutdown-ack",
						Provisioning: &ProvisioningResult{Verified: true, Evidence: &verify.Evidence{InstanceID: "vm-one", UUID: initialUUID, BootID: "boot-one"}}}, nil
				}
				if calls != 2 || c.Image != captured || !c.runnerRawImage || c.captureShutdownPath != "" || c.VerifyShutdown || string(c.UserData) != "second" || len(c.AssertCommands) != 2 || c.AssertCommands[1] != "second-check" || c.previousSigner == nil || c.previousVMID != "vm-one" || ssh.FingerprintSHA256(c.previousSigner.PublicKey()) != key || ssh.FingerprintSHA256(c.rebootSigner.PublicKey()) == key {
					t.Fatalf("incorrect fresh instance config: %+v", c)
				}
				if data, err := os.ReadFile(c.Image); err != nil || string(data) != "captured" {
					t.Fatalf("captured image: %q: %v", data, err)
				}
				if tc.failure == "second-failure" {
					return Result{}, errors.New("second failed")
				}
				vm, uuid, boot := "vm-two", "vm-two", "boot-two"
				if tc.failure == "same-instance" {
					vm = "vm-one"
					uuid = "vm-one"
				}
				if tc.failure == "same-machine" {
					uuid = "VM-ONE"
				}
				if tc.failure == "same-boot" {
					boot = "boot-one"
				}
				return Result{VMID: vm, SourceUnchanged: true, Provisioning: &ProvisioningResult{Verified: tc.failure != "second-unverified", Evidence: &verify.Evidence{InstanceID: vm, UUID: uuid, BootID: boot}}}, nil
			}
			result, err := reprovision(context.Background(), cfg, runner)
			if (err == nil) != (tc.failure == "") || !result.SourceUnchanged || result.Reprovisioning == nil {
				t.Fatalf("unexpected reprovisioning result: %+v: %v", result, err)
			}
			if tc.failure == "initial-failure" || tc.failure == "no-capture" || tc.failure == "no-shutdown-ack" || tc.failure == "bad-initial-identity" {
				if calls != 1 || result.Reprovisioning.Reprovisioned != nil {
					t.Fatalf("second instance started after failed capture")
				}
			} else if calls != 2 || result.Reprovisioning.Reprovisioned == nil {
				t.Fatalf("missing second instance")
			}
			if _, statErr := os.Stat(captured); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("captured image was not removed: %v", statErr)
			}
			if tc.failure == "same-machine" && !strings.Contains(err.Error(), "distinct") {
				t.Fatalf("wrong identity error: %v", err)
			}
		})
	}
}

// The captured disk is a runner-owned raw file. A qcow2 header that the
// first guest wrote over its own disk must not change the next instance's
// format or capacity, while a user-supplied input keeps format probing.
func TestInspectSourceTreatsRunnerDisksAsRaw(t *testing.T) {
	if _, err := exec.LookPath("qemu-img"); err != nil {
		t.Skip("qemu-img not installed")
	}
	ctx := context.Background()
	dir := t.TempDir()
	header := filepath.Join(dir, "header.qcow2")
	if out, err := exec.CommandContext(ctx, "qemu-img", "create", "-f", "qcow2", "--", header, "64G").CombinedOutput(); err != nil {
		t.Fatalf("create qcow2 header: %v: %s", err, out)
	}
	content, err := os.ReadFile(header)
	if err != nil {
		t.Fatal(err)
	}
	disk := make([]byte, 4<<20)
	copy(disk, content)
	captured := filepath.Join(dir, "captured.raw")
	if err := os.WriteFile(captured, disk, 0600); err != nil {
		t.Fatal(err)
	}
	info, err := inspectSource(ctx, Config{Image: captured, runnerRawImage: true})
	if err != nil || info.Format != "raw" || info.VirtualSize != int64(len(disk)) {
		t.Fatalf("runner-owned disk: %+v %v", info, err)
	}
	info, err = inspectSource(ctx, Config{Image: header})
	if err != nil || info.Format != "qcow2" {
		t.Fatalf("user input lost format probing: %+v %v", info, err)
	}
}
