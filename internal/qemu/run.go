// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"pouf/internal/gce/gvnic"
	"pouf/internal/image"
	"pouf/internal/network"
	"pouf/internal/nitro/ena"
	"pouf/internal/provider/azure"
	"pouf/internal/provider/ec2"
	"pouf/internal/provider/gce"
	"pouf/internal/report"
	"pouf/internal/verify"
)

// Generated from the project-owned ARM64 EFI installer and GPT fixture.
//
//go:embed testdata/azure_arm64_acpi_installer.raw.gz
var azureARM64ACPIInstaller []byte

func writeAzureARM64Installer(path string) error {
	z, err := gzip.NewReader(bytes.NewReader(azureARM64ACPIInstaller))
	if err != nil {
		return err
	}
	defer z.Close()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(f, io.LimitReader(z, 36*1024*1024+1))
	closeErr := f.Close()
	if copyErr != nil || closeErr != nil {
		return errors.Join(copyErr, closeErr)
	}
	if n != 36*1024*1024 {
		return fmt.Errorf("invalid embedded Azure ACPI installer size %d", n)
	}
	return nil
}

type RunOptions struct {
	// AttachNetwork joins the run to the overlay named by Config.Overlay
	// when Config.Network is "overlay"; it is unused otherwise.
	AttachNetwork NetworkAttacher
	// Invocation, if set, is recorded in the report.
	Invocation          *report.Invocation
	AzureMetadata       azure.Config
	OnMetadataReady     func(string)
	GCEMetadata         gce.Config
	ReprovisionUserData []byte
	ReprovisionCommands []string
	managedSigner       ssh.Signer
	previousSigner      ssh.Signer
	previousInstanceID  string
	// identityKind selects the seed derivation of the instance ID (""
	// means KindInstanceID); reprovisioning gives its second instance
	// its own.
	identityKind        string
	poweroffAfterVerify bool
	Metadata            ec2.Config
	OnNetworkReady      func(network.Snapshot)
	Image               image.Info
	Config              Config
	OutputRoot          string
	ExpectSerial        *regexp.Regexp
	SerialSendAfter     string
	SerialSend          string
	SerialSteps         []SerialStep
	AssertCommands      []string
	// Hold, if set, is called once provisioning verification (and any
	// AssertCommands) has fully passed, while the guest is running and the
	// verified SSH session is open. The guest is shut down after Hold
	// returns. A nil result records a passed required "held-session" check;
	// an error records it as failed and Run returns the error; cancellation
	// of ctx makes the run inconclusive. Hold requires a verification mode
	// and cannot be combined with reprovisioning. With --verify-reboot it
	// runs after the reboot. Hold must honor ctx.
	Hold               func(ctx context.Context, g HeldGuest) error
	onMonitorReady     func(context.Context, *QMP, string)
	onSerialInputReady func(io.Writer)
	onARP              func(network.ARPEvent)
	onEBSCommand       func(byte, uint32, uint64)
	onEBSIOComplete    func(uint16, byte, uint32, uint64, uint16)
	onGVNICTX          func(uint32)
	onVerifiedSSH      func(context.Context, *ssh.Client)
	// testEndpointErrors stands in for an independent device endpoint's
	// error channel in fake-QEMU tests.
	testEndpointErrors <-chan error
}

// SerialStep sends Input after the guest emits Trigger. Steps are observed in
// order, and the final serial assertion is armed only after the last input.
type SerialStep struct {
	Trigger string
	Input   string
}

func Run(ctx context.Context, opts RunOptions) (*report.Report, error) {
	if (opts.SerialSendAfter == "") != (opts.SerialSend == "") || len(opts.SerialSendAfter) > 4096 || len(opts.SerialSend) > 4096 {
		return nil, errors.New("serial-send and serial-send-after must both be present and at most 4096 bytes")
	}
	if len(opts.SerialSteps) > 16 || (len(opts.SerialSteps) != 0 && opts.SerialSend != "") {
		return nil, errors.New("serial steps must contain at most 16 entries and cannot be combined with serial-send")
	}
	steps := append([]SerialStep(nil), opts.SerialSteps...)
	if opts.SerialSend != "" {
		steps = []SerialStep{{Trigger: opts.SerialSendAfter, Input: opts.SerialSend}}
	}
	for _, step := range steps {
		if step.Trigger == "" || step.Input == "" || len(step.Trigger) > 4096 || len(step.Input) > 4096 {
			return nil, errors.New("serial step trigger and input must both be present and at most 4096 bytes")
		}
	}
	opts.SerialSteps = steps
	opts.SerialSendAfter, opts.SerialSend = "", ""
	cfg, err := opts.Config.Normalize()
	if err != nil {
		return nil, err
	}
	if cfg.VerifyGuestNetwork && (opts.ExpectSerial == nil || opts.ExpectSerial.MatchString("")) {
		return nil, errors.New("--verify-guest-network requires a nonempty --expect-serial assertion so the probe runs after guest boot")
	}
	if len(opts.AssertCommands) > 0 && !cfg.VerificationEnabled() {
		return nil, errors.New("guest assertions require provisioning verification")
	}
	if !cfg.VerifyReprovisioning && (opts.ReprovisionUserData != nil || len(opts.ReprovisionCommands) > 0) {
		return nil, errors.New("reprovisioning data and assertions require --verify-reprovisioning")
	}
	if err := validateHold(opts, cfg); err != nil {
		return nil, err
	}
	if cfg.Seed == "" {
		// Every identity follows from one recorded seed, also when none was
		// given. Reprovisioning children inherit it through their Config.
		if cfg.Seed, err = NewSeed(); err != nil {
			return nil, err
		}
		cfg.seedRandom = true
	}
	var startupDigest string
	if cfg.VerifyStartupScript {
		script, scriptErr := gce.StartupScript(opts.GCEMetadata)
		if scriptErr != nil {
			return nil, scriptErr
		}
		digest := sha256.Sum256([]byte(script))
		startupDigest = hex.EncodeToString(digest[:])
	}
	root, err := filepath.Abs(opts.OutputRoot)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(root, "run-")
	if err != nil {
		return nil, err
	}
	r := &report.Report{
		Invocation:          reproducibleInvocation(opts.Invocation, cfg),
		Clock:               cfg.Clock,
		StartupScriptSHA256: startupDigest, Profile: cfg.Profile, EBSVolumeID: cfg.EBSVolumeID, GCEDiskDeviceName: cfg.GCEDiskDeviceName, Network: network.Snapshot{Mode: cfg.Network, Egress: "denied"},
		SchemaVersion: 1, Scope: "boot-observation", StartedAt: time.Now().UTC(),
		Image: opts.Image, Architecture: cfg.Arch, Boot: cfg.Boot, Accelerator: cfg.Accel, Directory: dir,
	}
	if opts.ExpectSerial != nil {
		r.Scope = "serial-assertion"
		if cfg.VerifyGuestNetwork {
			r.Scope = "serial-and-guest-network"
		}
	}
	if cfg.VerificationEnabled() {
		r.Scope = cfg.Profile + "-provisioning"
		if cfg.VerifyGuestAgent {
			r.Scope = "gce-guest-agent"
		}
		if cfg.VerifyStartupScript {
			r.Scope = "gce-startup-script"
			if cfg.VerifyGuestAgent {
				r.Scope = "gce-guest-agent-startup-script"
			}
		}
		if cfg.VerifyReboot {
			r.Scope = cfg.Profile + "-reboot"
			if cfg.VerifyGuestAgent {
				r.Scope = "gce-guest-agent-reboot"
			}
		}
		if cfg.VerifyVMBusHeartbeat {
			r.Scope = "azure-vmbus-heartbeat"
		}
	}
	r.Add("image-container", report.Passed, true, "Supported self-contained disk container; partition layout and guest architecture are not inferred.")
	recordProviderTopology(cfg, r)
	if !cfg.VerificationEnabled() {
		if cfg.Metadata != "none" {
			r.Add("cloud-provisioning", report.Inconclusive, false, "Local "+cfg.Metadata+" metadata is provided; guest provisioning has not been verified.")
		} else {
			r.Add("cloud-provisioning", report.Unsupported, false, "No provider metadata selected.")
		}
	}
	if cfg.Profile == "gce" {
		detail := "Google guest-agent daemon and OS Login are untested. Metadata-update effects require explicit guest assertions."
		name := "gce-guest-agent"
		if cfg.VerifyGuestAgent {
			name = "gce-platform-services"
			detail = "OS Login, manager/plugins, and network reconfiguration are untested. Metadata-update effects require explicit guest assertions."
		}
		if cfg.VerifyStartupScript {
			detail = "The native startup service is checked separately. " + detail
		} else if !cfg.VerifyGuestAgent {
			detail = "This scope verifies cloud-init; native startup scripts are untested. " + detail
		}
		r.Add(name, report.Unsupported, false, detail)
	}
	if cfg.Profile == "azure" {
		if cfg.AzureARM64TCGPlugin != "" {
			r.Add("vmbus-transport", report.Inconclusive, false, "Experimental single-vCPU ARM64 TCG VMBus plugin; guest driver binding and operation require separate observation.")
		} else if !cfg.VerifyVMBusHeartbeat {
			r.Add("vmbus-transport", report.Unsupported, false, "This scope uses generic storage/networking and does not enable or verify the optional QEMU VMBus heartbeat extension.")
		} else {
			r.Add("vmbus-storage-network", report.Unsupported, false, "The native heartbeat device is checked separately; storage/networking use generic devices and StorVSP/NetVSP are untested.")
		}
		detail := "Synthetic OVF, IMDS and bounded cloud-init WireServer only; Hyper-V devices, resource disks, WALinuxAgent extensions and identity credentials are untested."
		if cfg.AzureARM64TCGPlugin != "" {
			detail = "Synthetic OVF, IMDS and bounded cloud-init WireServer; guest use of VMBus devices is checked separately. Resource disks, WALinuxAgent extensions and identity credentials are untested."
		}
		if cfg.VerifyVMBusHeartbeat {
			detail = "Native heartbeat is checked separately; resource disks, WALinuxAgent extensions and identity credentials are untested."
		}
		r.Add("azure-platform-services", report.Unsupported, false, detail)
	}
	hardware := "Generic virtio storage; provider-specific storage compatibility is untested."
	if cfg.RootDevice == "nitro-ebs-vfio" {
		hardware = "Experimental independent EBS NVMe PCI controller; EBS vendor commands and complete MSI-X behavior are untested."
		if cfg.EC2EBSCoherentDMA {
			hardware += " Disk writes to guest memory are mediated by QEMU; queue exhaustion or unsafe reset stops the VM."
		}
	} else if cfg.RootDevice == "gce-nvme-vfio" {
		hardware = "Experimental independent Google-identified NVMe persistent disk; multi-namespace, hotplug and complete Google storage behavior are untested."
		if cfg.GCENVMeCoherentDMA {
			hardware += " Disk writes to guest memory are mediated by QEMU; queue exhaustion or unsafe reset stops the VM."
		}
	} else if cfg.RootDevice == "nitro-ebs" {
		hardware = "Experimental EBS NVMe identity with generic NVMe I/O; EBS vendor commands are untested."
	} else if cfg.RootDevice == "azure-nvme" {
		hardware = "Azure NVMe accelerator model and namespace identity on generic NVMe; PCI identity, management and provider-specific behavior are untested."
	} else if cfg.RootDevice == "nvme" {
		hardware = "Generic NVMe storage; Nitro-specific NVMe and other provider storage compatibility are untested."
		if cfg.Profile == "azure" {
			hardware = "Generic NVMe storage; Azure-specific NVMe identity, disk management and storage behavior are untested."
		}
	} else if cfg.RootDevice == "gce-pd" {
		hardware = "GCE Persistent Disk SCSI identity on a generic virtio-SCSI backend; Google storage behavior is not fully emulated."
		if len(cfg.GCEDiskDeviceName) > maxGCESCSISerialBytes {
			hardware += " The SCSI serial-number page contains only the first 36 characters of the device name; the full name is configured for the identification page and metadata."
		}
	} else if cfg.RootDevice == "virtio-scsi" {
		hardware = "Generic virtio-SCSI storage; provider-specific storage compatibility is untested."
	}
	if cfg.Network == "none" {
		hardware += " Networking disabled; provider network compatibility is untested."
	} else if cfg.NetworkDevice == "ena" || cfg.NetworkDevice == "ena-vfio" {
		hardware += " Experimental ENA PCI device; broader guest-driver support, offloads and full Nitro compatibility are unverified."
		if cfg.EC2ENACoherentDMA {
			hardware += " Network writes to guest memory are mediated by QEMU; queue exhaustion or unsafe reset stops the VM."
		}
	} else if cfg.NetworkDevice == "gvnic" || cfg.NetworkDevice == "gvnic-vfio" {
		hardware += " Experimental gVNIC PCI device; broader guest-driver support, offloads and full GCE hardware compatibility are unverified."
		if cfg.NetworkDevice == "gvnic-vfio" {
			hardware += " The independent endpoint has incomplete MSI-X pending-bit fidelity and uses host time for statistics."
			if cfg.GCEGVNICCoherentDMA {
				hardware += " Network writes to guest memory are mediated by QEMU; queue exhaustion or unsafe reset stops the VM."
			}
		}
	} else if cfg.Profile == "gce" {
		hardware += " Virtio networking models the legacy GCE interface; gVNIC compatibility is untested in this run."
	} else {
		hardware += " Generic virtio networking; provider-specific network compatibility is untested."
	}
	if cfg.VerifyVMBusHeartbeat {
		hardware = "Native VMBus heartbeat coverage does not establish StorVSP/NetVSP compatibility; root storage and networking use generic devices."
	}
	if cfg.AzureARM64TCGPlugin != "" {
		hardware = "Experimental VMBus StorVSP and NetVSP with a separate virtio EFI boot volume. Firmware does not boot from StorVSP; guest root mounting and network operation require separate checks. Reset, migration and multiple CPUs are unsupported."
	}
	r.Add("cloud-hardware", report.Unsupported, false, hardware)
	if cfg.Accel == "tcg" && (cfg.RootDevice == "nitro-ebs-vfio" && !cfg.EC2EBSCoherentDMA || cfg.RootDevice == "gce-nvme-vfio" && !cfg.GCENVMeCoherentDMA || cfg.NetworkDevice == "ena-vfio" && !cfg.EC2ENACoherentDMA || cfg.NetworkDevice == "gvnic-vfio" && !cfg.GCEGVNICCoherentDMA) {
		r.Add("tcg-shared-dma-coherency", report.Unsupported, false, "Independent vfio-user devices write shared guest memory outside QEMU; TCG may execute stale translated code after such writes, including during the first boot. A successful boot does not establish DMA coherency.")
	}
	if cfg.GCENVMeCoherentDMA || cfg.GCEGVNICCoherentDMA || cfg.EC2ENACoherentDMA || cfg.EC2EBSCoherentDMA {
		r.Add("tcg-mediated-dma", report.Unsupported, false, "Experimental qtest-mediated device writes require identity-mapped guest DMA and do not establish atomic publication, reset-under-load, or full device compatibility in all scenarios. Ambiguous DMA or unsafe reset stops the VM.")
	}
	var firmwareErrs []error
	r.FirmwareInputs, firmwareErrs = digestFirmwareInputs(ctx, cfg)
	if cfg.VerifyReprovisioning {
		r.Scope = cfg.Profile + "-reprovisioning"
	}
	err = checkImageDigest(cfg, opts.Image, r)
	switch {
	case err != nil:
		// The guest never starts from an image other than the pinned one.
	case cfg.VerifyReprovisioning:
		err = executeReprovisioning(ctx, opts, cfg, r)
	default:
		err = execute(ctx, opts, cfg, r)
	}
	if ctxErr := ctx.Err(); ctxErr != nil && err != nil && !errors.Is(err, ctxErr) {
		// Keep the interruption visible to callers (exit 124 or 130).
		err = errors.Join(err, ctxErr)
	}
	if !cfg.VerifyReprovisioning {
		recordGuestDeviceDiagnostics(cfg, r)
	}
	if cfg.VerifyVMBusHeartbeat {
		found := false
		for _, check := range r.Checks {
			if check.Name == "vmbus-heartbeat" && check.Required {
				found = true
			}
		}
		if !found {
			r.Add("vmbus-heartbeat", report.Inconclusive, true, "Native heartbeat verification did not complete.")
			err = errors.Join(err, errors.New("native VMBus verification incomplete"))
		}
	}
	if cfg.Metadata == "azure" && cfg.VerifyProvisioning {
		err = errors.Join(err, recordAzureFabricReadiness(r))
	}
	// Post-run digests are not tied to the (possibly canceled) run context.
	// Each is bounded by the larger of the run's own budget, which already
	// covered the pre-run digest, and a limit scaled with the file size.
	var budget time.Duration
	if deadline, ok := ctx.Deadline(); ok {
		budget = deadline.Sub(r.StartedAt)
	}
	digest, hashErr := postRunDigest(opts.Image.Path, budget)
	switch {
	case hashErr != nil:
		r.Add("source-unchanged", report.Inconclusive, true, hashErr.Error())
		err = errors.Join(err, hashErr)
	case digest != opts.Image.SHA256:
		r.Add("source-unchanged", report.Failed, true, "Source digest changed during the run.")
		err = errors.Join(err, errors.New("source image changed during run"))
	default:
		r.Add("source-unchanged", report.Passed, true, "SHA-256 matches the source inspected before launch.")
	}
	err = errors.Join(err, checkFirmwareUnchanged(r, firmwareErrs, budget))
	if err != nil {
		r.Error = err.Error()
	}
	r.Complete()
	if saveErr := r.Save(); saveErr != nil {
		err = errors.Join(err, fmt.Errorf("save report: %w", saveErr))
	}
	return r, err
}

// postRunDigestTimeout bounds a post-run digest. The size-scaled term
// assumes at least 16 MiB/s of read throughput and is capped at six hours.
func postRunDigestTimeout(size int64, budget time.Duration) time.Duration {
	const base, rate, ceiling = 30 * time.Second, 16 << 20, 6 * time.Hour
	timeout := ceiling
	if size >= 0 && size/rate < int64((ceiling-base)/time.Second) {
		timeout = base + time.Duration(size/rate)*time.Second
	}
	return max(timeout, budget)
}

func postRunDigest(path string, budget time.Duration) (string, error) {
	var size int64
	if st, err := os.Stat(path); err == nil {
		size = st.Size()
	}
	ctx, cancel := context.WithTimeout(context.Background(), postRunDigestTimeout(size, budget))
	defer cancel()
	return image.Digest(ctx, path)
}

// digestFirmwareInputs records user-supplied firmware and boot inputs that
// QEMU reads directly or through a private copy. Absent inputs are omitted;
// a digest that cannot be computed leaves SHA256 empty and its error at the
// same index.
func digestFirmwareInputs(ctx context.Context, cfg Config) ([]report.InputDigest, []error) {
	var inputs []report.InputDigest
	var errs []error
	for _, input := range []report.InputDigest{
		{Name: "firmware-code", Path: cfg.FirmwareCode},
		{Name: "firmware-vars", Path: cfg.FirmwareVars},
		{Name: "azure-arm64-tcg-efi-boot", Path: cfg.AzureARM64TCGEFIBoot},
		{Name: "azure-arm64-tcg-plugin", Path: cfg.AzureARM64TCGPlugin},
		{Name: "nitro-uefi-chainloader", Path: cfg.NitroUEFIChainloader},
	} {
		if input.Path == "" {
			continue
		}
		digest, err := image.Digest(ctx, input.Path)
		input.SHA256 = digest
		inputs = append(inputs, input)
		errs = append(errs, err)
	}
	return inputs, errs
}

// checkFirmwareUnchanged mirrors source-unchanged for the firmware inputs
// recorded before launch.
func checkFirmwareUnchanged(r *report.Report, before []error, budget time.Duration) error {
	if len(r.FirmwareInputs) == 0 {
		return nil
	}
	var changed, unknown []string
	var errs []error
	for i := range r.FirmwareInputs {
		input := &r.FirmwareInputs[i]
		if input.SHA256 == "" {
			cause := errors.New("no digest")
			if i < len(before) && before[i] != nil {
				cause = before[i]
			}
			unknown = append(unknown, input.Name)
			errs = append(errs, fmt.Errorf("%s pre-run digest: %w", input.Name, cause))
			continue
		}
		digest, err := postRunDigest(input.Path, budget)
		if err != nil {
			unknown = append(unknown, input.Name)
			errs = append(errs, fmt.Errorf("%s: %w", input.Name, err))
			continue
		}
		input.PostRunSHA256 = digest
		if digest != input.SHA256 {
			changed = append(changed, input.Name)
		}
	}
	switch {
	case len(changed) != 0:
		r.Add("firmware-unchanged", report.Failed, true, "Digest changed during the run: "+strings.Join(changed, ", ")+".")
		return errors.Join(append([]error{fmt.Errorf("firmware input changed during run: %s", strings.Join(changed, ", "))}, errs...)...)
	case len(unknown) != 0:
		err := errors.Join(errs...)
		r.Add("firmware-unchanged", report.Inconclusive, true, err.Error())
		return err
	default:
		r.Add("firmware-unchanged", report.Passed, true, "SHA-256 of each firmware and boot input matches the file inspected before launch.")
		return nil
	}
}

func recordAzureFabricReadiness(r *report.Report) error {
	switch {
	case r.AzureFabric != nil && r.AzureFabric.LastState == "NotReady":
		r.Add("azure-fabric-ready", report.Failed, true, "Guest's latest synthetic fabric report is NotReady.")
		return errors.New("Azure guest's latest fabric report is NotReady")
	case r.AzureFabric != nil && r.AzureFabric.LastState == "Ready" && r.AzureFabric.GoalStates > 0:
		r.Add("azure-fabric-ready", report.Passed, true, "Guest retrieved the goal state and reported matching Ready; guest provisioning is verified separately.")
		return nil
	default:
		r.Add("azure-fabric-ready", report.Inconclusive, true, "A matching fabric Ready report was not established.")
		return errors.New("Azure fabric readiness not observed")
	}
}

func execute(ctx context.Context, opts RunOptions, cfg Config, r *report.Report) error {
	steps := opts.SerialSteps
	// A canceled or expired run is inconclusive, and its error always carries
	// the context error so callers can classify the interruption.
	fail := func(err error) error {
		status := report.Failed
		if ctxErr := ctx.Err(); ctxErr != nil {
			status = report.Inconclusive
			if !errors.Is(err, ctxErr) {
				err = errors.Join(err, ctxErr)
			}
		}
		r.Add("execution", status, true, err.Error())
		return err
	}
	qemuBinary, err := absoluteBinary(cfg.Binary())
	if err != nil {
		return fail(fmt.Errorf("install %s: %w", cfg.Binary(), err))
	}
	r.QEMUBinaryPath = qemuBinary
	version, versionErr := queryBinary(ctx, qemuBinary, "--version")
	if versionErr != nil {
		return fail(fmt.Errorf("query QEMU version: %w", versionErr))
	}
	r.QEMUVersion = strings.TrimSpace(string(version))
	if err := checkProviderDevices(ctx, qemuBinary, cfg, r); err != nil {
		return err
	}
	if cfg.VerifyVMBusHeartbeat {
		if err := checkVMBusBackend(ctx, qemuBinary, r.QEMUVersion, r); err != nil {
			return err
		}
	}

	metadata := opts.Metadata
	gceMetadata := opts.GCEMetadata
	if cfg.RootDevice == "gce-pd" || cfg.RootDevice == "gce-nvme-vfio" {
		if gceMetadata.BootDiskName != "" && gceMetadata.BootDiskName != cfg.GCEDiskDeviceName {
			return fail(fmt.Errorf("GCE boot disk metadata does not match the selected device"))
		}
		gceMetadata.BootDiskName = cfg.GCEDiskDeviceName
	} else if gceMetadata.BootDiskName != "" {
		return fail(fmt.Errorf("GCE boot disk metadata requires a GCE persistent disk device"))
	}
	azureMetadata := opts.AzureMetadata
	if err := resolveIdentity(cfg, opts.identityKind, r, &metadata, &gceMetadata, &azureMetadata); err != nil {
		return fail(err)
	}
	var verificationOptions verify.Options
	if cfg.VerificationEnabled() {
		signer := opts.managedSigner
		var keyErr error
		if signer == nil {
			signer, _, keyErr = verify.Key()
		}
		if keyErr != nil {
			return fail(keyErr)
		}
		key := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
		if cfg.Metadata == "gce" {
			gceMetadata.PublicKeys = append(append([]string(nil), gceMetadata.PublicKeys...), key)
		} else if cfg.Metadata == "azure" {
			azureMetadata.PublicKeys = append(append([]string(nil), azureMetadata.PublicKeys...), key)
		} else {
			metadata.PublicKeys = append(append([]string(nil), metadata.PublicKeys...), key)
		}
		verificationOptions = verify.Options{VerifyVMBusHeartbeat: cfg.VerifyVMBusHeartbeat, GuestAgent: cfg.VerifyGuestAgent, VerifyStartupScript: cfg.VerifyStartupScript, Poweroff: opts.poweroffAfterVerify, PreviousSigner: opts.previousSigner, PreviousInstanceID: opts.previousInstanceID, Reboot: cfg.VerifyReboot, User: cfg.SSHUser, Signer: signer, Identity: r.MachineIdentity, InstanceID: r.InstanceID, Directory: r.Directory, Commands: opts.AssertCommands}
		verificationOptions.OnAuthenticated = opts.onVerifiedSSH
	}
	overlay := filepath.Join(r.Directory, "overlay.qcow2")
	if opts.Image.Format == "vhdx" {
		if _, err := image.ConvertVHDX(ctx, opts.Image, overlay); err != nil {
			return fail(err)
		}
	} else if err := image.Overlay(ctx, opts.Image, overlay); err != nil {
		return fail(err)
	}
	guestDiskSize := opts.Image.VirtualSize
	if cfg.DiskSizeMiB != 0 {
		guestDiskSize = int64(cfg.DiskSizeMiB) << 20
		if err := image.GrowOverlay(ctx, overlay, opts.Image.VirtualSize, guestDiskSize); err != nil {
			return fail(fmt.Errorf("grow disposable disk: %w", err))
		}
	}
	r.GuestDiskSizeBytes = guestDiskSize
	rawDisk := ""
	if cfg.RootDevice == "nitro-ebs-vfio" || cfg.RootDevice == "gce-nvme-vfio" || cfg.NitroUEFIChainloader != "" || cfg.AzureARM64TCGPlugin != "" {
		rawDisk = filepath.Join(r.Directory, "root.raw")
		if err := image.RawCopy(ctx, overlay, rawDisk, guestDiskSize); err != nil {
			return fail(fmt.Errorf("prepare independent NVMe disk: %w", err))
		}
	}
	if cfg.AzureARM64TCGPlugin != "" {
		if strings.Contains(rawDisk, ",") {
			return fail(fmt.Errorf("Azure ARM64 TCG output path cannot contain a comma"))
		}
		var bootInfo image.Info
		if cfg.AzureARM64TCGAutoEFI {
			bootPath := filepath.Join(r.Directory, "azure-efi.raw")
			version, err := prepareAzureARM64EFI(ctx, r.Directory, rawDisk, bootPath, cfg.AzureARM64TCGKernel, cfg.AzureARM64TCGVendor, cfg.AzureARM64TCGArgs, cfg.AzureARM64TCGRootPartition)
			if err != nil {
				return fail(fmt.Errorf("prepare Azure ARM64 EFI boot volume: %w", err))
			}
			st, err := os.Stat(bootPath)
			if err != nil {
				return fail(err)
			}
			bootInfo = image.Info{Path: bootPath, Format: "raw", VirtualSize: st.Size()}
			r.Add("azure-arm64-tcg-efi-preparation", report.Inconclusive, false, "Generated an EFI-only volume using kernel "+version+" with a root PARTUUID, console=ttyAMA0, and any requested extra arguments; guest boot and root mount require separate observation.")
		} else {
			var err error
			bootInfo, err = image.Inspect(ctx, cfg.AzureARM64TCGEFIBoot)
			if err != nil {
				return fail(fmt.Errorf("inspect EFI boot volume: %w", err))
			}
		}
		if bootInfo.Format != "raw" {
			return fail(fmt.Errorf("Azure ARM64 TCG EFI boot volume must be raw"))
		}
		boot, err := os.Open(bootInfo.Path)
		if err != nil {
			return fail(err)
		}
		err = image.ValidateEFIOnlyGPT(boot, bootInfo.VirtualSize)
		_ = boot.Close()
		if err != nil {
			return fail(err)
		}
		bootStat, bootErr := os.Stat(bootInfo.Path)
		rootStat, rootErr := os.Stat(opts.Image.Path)
		if bootErr != nil || rootErr != nil || os.SameFile(bootStat, rootStat) {
			return fail(fmt.Errorf("EFI boot volume and source guest disk must be separate files"))
		}
		if err := os.Remove(overlay); err != nil {
			return fail(err)
		}
		if err := image.Overlay(ctx, bootInfo, overlay); err != nil {
			return fail(fmt.Errorf("prepare EFI boot overlay: %w", err))
		}
		r.Add("azure-arm64-tcg-boot", report.Inconclusive, false, "EFI-only boot volume uses a disposable overlay; synthetic guest root is a separate disposable disk. The guest root mount is not inferred.")
	}
	if cfg.NitroUEFIChainloader != "" {
		if err := stageNitroUEFI(ctx, rawDisk, cfg.NitroUEFIChainloader, cfg.NitroUEFILoaderPath); err != nil {
			return fail(fmt.Errorf("stage Nitro UEFI handoff: %w", err))
		}
		if cfg.RootDevice != "nitro-ebs-vfio" {
			if err := os.Remove(overlay); err != nil {
				return fail(err)
			}
			if err := image.Overlay(ctx, image.Info{Path: rawDisk, Format: "raw"}, overlay); err != nil {
				return fail(err)
			}
		}
		r.Add("nitro-uefi-handoff", report.Inconclusive, false, "Experimental chainloader staged at "+cfg.NitroUEFILoaderPath+"; firmware selection, actual handoff and Nitro interrupt behavior are not inferred.")
	}
	vars := filepath.Join(r.Directory, "vars.fd")
	if cfg.Boot == "uefi" {
		if err := copyFile(cfg.FirmwareVars, vars); err != nil {
			return fail(err)
		}
	}
	controlDir, err := os.MkdirTemp("/tmp", "pouf-qmp-")
	if err != nil {
		return fail(err)
	}
	defer os.RemoveAll(controlDir)
	var networkErrors <-chan error
	var enaVFIOErrors <-chan error
	var gvnicVFIOErrors <-chan error
	var mediatedFence *processFence
	var ebsVFIOErrors <-chan error
	var guestNetwork GuestNetwork
	var provisioningISO string
	guestIP, guestMAC := network.GuestIP, network.GuestMAC
	// The subnet and gateway the provider metadata reports: the one-guest
	// network's, or the overlay's.
	guestSubnet, guestGateway := network.Subnet, network.GatewayIP
	if cfg.privateNetwork() {
		var handler http.Handler
		var wireHandler, hostPluginHandler http.Handler
		var lease NetworkLease
		var capture *network.PcapWriter
		if cfg.CaptureNetwork {
			capFile, capErr := os.OpenFile(filepath.Join(r.Directory, "network.pcap"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if capErr != nil {
				return fail(fmt.Errorf("create network capture: %w", capErr))
			}
			// Registered before the network's own defer, so the file closes after the network.
			defer func() {
				if closeErr := capFile.Close(); closeErr != nil {
					r.Add("network-capture-close", report.Inconclusive, false, fmt.Sprintf("close network.pcap: %v", closeErr))
				}
			}()
			capture = network.NewPcapWriter(capFile, 0)
		}
		if cfg.Network == "overlay" {
			if opts.AttachNetwork == nil {
				return fail(fmt.Errorf("overlay %q requires an overlay attacher", cfg.Overlay))
			}
			lease, err = opts.AttachNetwork.Reserve(ctx, NetworkReservation{
				Overlay: cfg.Overlay, InstanceName: cfg.InstanceName, Provider: cfg.Metadata, MTU: guestNetworkMTU(cfg),
				SocketPath: filepath.Join(controlDir, "network.sock"), SSH: cfg.SSH, SSHPort: cfg.SSHPort, ObserveARP: opts.onARP, Capture: capture,
			})
			if err != nil {
				return fail(fmt.Errorf("join overlay %q: %w", cfg.Overlay, err))
			}
			defer lease.Release()
			guestIP, guestMAC = lease.IP(), lease.MAC()
			guestSubnet, guestGateway = lease.Subnet(), lease.Gateway()
			// Instance IDs (above) derive from the seed and the instance name,
			// which is unique on an overlay, so instances on one overlay never
			// share them even when they share a seed. The instance name is the
			// guest's provider name or hostname where the provider has one.
			if gceMetadata.Name == "" {
				gceMetadata.Name = cfg.InstanceName
			}
			if azureMetadata.Hostname == "" {
				azureMetadata.Hostname = cfg.InstanceName
			}
		}
		if cfg.Metadata != "none" {
			trace, err := os.OpenFile(filepath.Join(r.Directory, "metadata.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err != nil {
				return fail(err)
			}
			defer trace.Close()
			setMetadataNetwork(guestIP, guestMAC, guestSubnet, guestGateway, &metadata, &gceMetadata, &azureMetadata)
			if cfg.Arch == "arm64" {
				metadata.Architecture = "arm64"
			} else {
				metadata.Architecture = "x86_64"
			}
			writer := &cappedWriter{w: trace, remaining: 8 * 1024 * 1024}
			if cfg.Metadata == "azure" {
				azureMetadata.AdminUser = cfg.SSHUser
				wireLog, openErr := os.OpenFile(filepath.Join(r.Directory, "wire.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
				if openErr != nil {
					return fail(openErr)
				}
				defer wireLog.Close()
				service, serviceErr := azure.New(azureMetadata, writer, &cappedWriter{w: wireLog, remaining: 8 * 1024 * 1024})
				if serviceErr != nil {
					return fail(serviceErr)
				}
				handler = service
				wireHandler = service.WireHandler()
				hostPluginHandler = service.HostPluginHandler()
				defer func() {
					snapshot := service.Snapshot()
					r.AzureFabric = &report.AzureFabric{GoalStates: snapshot.GoalStates, Ready: snapshot.Ready, NotReady: snapshot.NotReady, LastState: snapshot.LastState}
				}()
				provisioningISO, err = service.WriteMedia(ctx, r.Directory)
				if err != nil {
					return fail(err)
				}
				r.ProvisioningMedia = "provisioning.iso"
				r.ProvisioningMediaSHA256, err = image.Digest(ctx, provisioningISO)
				if err != nil {
					return fail(err)
				}
			} else if cfg.Metadata == "gce" {
				gceMetadata.SSHUser = cfg.SSHUser
				gceMetadata.FreezeStartupScript = cfg.VerifyStartupScript
				gceMetadata.MTU = int(guestNetworkMTU(cfg))
				var service *gce.Service
				service, err = gce.New(gceMetadata, writer)
				if err != nil {
					return fail(err)
				}
				defer service.Close()
				audit, openErr := os.OpenFile(filepath.Join(r.Directory, "metadata-updates.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
				if openErr != nil {
					return fail(openErr)
				}
				defer audit.Close()
				control, controlErr := gce.NewControl(ctx, filepath.Join(controlDir, "metadata-control.sock"), service, &cappedWriter{w: audit, remaining: 8 * 1024 * 1024})
				if controlErr != nil {
					return fail(controlErr)
				}
				r.MetadataControlSocket = control.Path()
				defer func() { _ = control.Close(); r.MetadataUpdates = service.Status().Updates }()
				handler = service
				if opts.OnMetadataReady != nil {
					opts.OnMetadataReady(control.Path())
				}
			} else {
				if cfg.RootDevice == "nitro-ebs" || cfg.RootDevice == "nitro-ebs-vfio" {
					metadata.RootDeviceName = "/dev/sda1"
				}
				handler, err = ec2.New(metadata, writer)
			}
			if err != nil {
				return fail(err)
			}
		}
		var egressCfg *network.EgressConfig
		if lease == nil && cfg.EgressEnabled() {
			var traceFile *os.File
			egressCfg, traceFile, err = openEgress(cfg, r.Directory)
			if err != nil {
				return fail(err)
			}
			// Registered before the network's own defer, so the file closes after the network.
			defer func() {
				if closeErr := traceFile.Close(); closeErr != nil {
					r.Add("egress-trace-close", report.Inconclusive, false, fmt.Sprintf("close %s: %v", egressTraceName, closeErr))
				}
			}()
		}
		netConfig := network.Config{Egress: egressCfg, ObserveARP: opts.onARP, WireServer: wireHandler, HostPlugin: hostPluginHandler, MetadataProvider: cfg.Metadata, SocketPath: filepath.Join(controlDir, "network.sock"), Metadata: handler, SSH: cfg.SSH, SSHPort: cfg.SSHPort, MTU: guestNetworkMTU(cfg), Capture: capture}
		if lease != nil {
			guestNetwork, err = lease.Start(ctx, NetworkHandlers{Metadata: handler, WireServer: wireHandler, HostPlugin: hostPluginHandler})
		} else {
			var private *network.Network
			if private, err = network.New(ctx, netConfig); err == nil {
				guestNetwork = private
			}
		}
		if err != nil {
			return fail(fmt.Errorf("guest network: %w", err))
		}
		joined := ""
		if lease != nil {
			joined = fmt.Sprintf("Joined overlay %q as %s (%s, %s)", cfg.Overlay, cfg.InstanceName, guestIP, guestMAC)
		}
		defer func() {
			guestNetwork.Close()
			r.Network = guestNetwork.Snapshot()
			if capture != nil {
				r.Add("network-capture", report.Inconclusive, false, networkCaptureDetail(r.Network))
			}
			if egressEnabled(r.Network) {
				var dropped uint64
				if d, ok := guestNetwork.(interface{ EgressTraceDropped() uint64 }); ok {
					dropped = d.EgressTraceDropped()
				}
				// Replace the start-up counts with the final ones.
				for i := range r.Checks {
					if r.Checks[i].Name == "network-services" {
						r.Checks[i].Detail = networkServicesDetail(joined, r.Network, egressCfg != nil, dropped)
					}
				}
				r.Add("egress", report.Inconclusive, false, egressDetail(r.Network, egressCfg != nil, dropped))
			}
		}()
		r.Network = guestNetwork.Snapshot()
		networkErrors = guestNetwork.Errors()
		verificationOptions.Dial = guestNetwork.DialGuestSSH
		r.Add("network-services", report.Passed, true, networkServicesDetail(joined, r.Network, egressCfg != nil, 0))
		if opts.OnNetworkReady != nil {
			opts.OnNetworkReady(r.Network)
		}
	}
	var mediatedDisk *ebsVFIOEndpoint
	if cfg.RootDevice == "nitro-ebs-vfio" {
		var endpoint *ebsVFIOEndpoint
		var endpointErr error
		if cfg.EC2EBSCoherentDMA {
			mediatedFence = newProcessFence()
			endpoint, endpointErr = startEBSMediated(ctx, controlDir, rawDisk, cfg.EBSVolumeID, mediatedFence.stop)
		} else {
			endpoint, endpointErr = startEBSVFIO(ctx, controlDir, rawDisk, cfg.EBSVolumeID, opts.onEBSCommand, opts.onEBSIOComplete)
		}
		if endpointErr != nil {
			return fail(fmt.Errorf("start EBS vfio-user endpoint: %w", endpointErr))
		}
		defer endpoint.Close()
		mediatedDisk = endpoint
		if mediatedFence != nil {
			defer mediatedFence.abandon()
		}
		ebsVFIOErrors = endpoint.Errors()
	} else if cfg.RootDevice == "gce-nvme-vfio" {
		var endpoint *ebsVFIOEndpoint
		var endpointErr error
		if cfg.GCENVMeCoherentDMA {
			if mediatedFence == nil {
				mediatedFence = newProcessFence()
			}
			endpoint, endpointErr = startGCENVMeMediated(ctx, controlDir, rawDisk, cfg.GCEDiskDeviceName, mediatedFence.stop)
		} else {
			endpoint, endpointErr = startGCENVMeVFIO(ctx, controlDir, rawDisk, cfg.GCEDiskDeviceName)
		}
		if endpointErr != nil {
			return fail(fmt.Errorf("start GCE NVMe vfio-user endpoint: %w", endpointErr))
		}
		defer endpoint.Close()
		mediatedDisk = endpoint
		if mediatedFence != nil {
			defer mediatedFence.abandon()
		}
		ebsVFIOErrors = endpoint.Errors()
	}
	// The vfio-user NIC models present the same MAC Args gives a generic NIC
	// (Config.nicMAC): the overlay lease, or the fixed one-guest GuestMAC.
	var nicAddr [6]byte
	if cfg.NetworkDevice == "gvnic-vfio" || cfg.NetworkDevice == "ena-vfio" {
		if nicAddr, err = nicHardwareAddr(guestMAC); err != nil {
			return fail(err)
		}
	}
	if cfg.NetworkDevice == "gvnic-vfio" {
		var endpoint *gvnicVFIOEndpoint
		var endpointErr error
		if cfg.GCEGVNICCoherentDMA {
			if mediatedFence == nil {
				mediatedFence = newProcessFence()
			}
			if cfg.GCENVMeCoherentDMA {
				endpoint, endpointErr = startGVNICMediatedShared(ctx, controlDir, nicAddr, cfg.CPUs, mediatedDisk, mediatedFence.stop)
			} else {
				endpoint, endpointErr = startGVNICMediated(ctx, controlDir, nicAddr, cfg.CPUs, mediatedFence.stop)
			}
		} else {
			endpoint, endpointErr = startGVNICVFIO(ctx, controlDir, nicAddr, cfg.CPUs, opts.onGVNICTX)
		}
		if endpointErr != nil {
			return fail(fmt.Errorf("start gVNIC vfio-user endpoint: %w", endpointErr))
		}
		defer endpoint.Close()
		if mediatedFence != nil {
			defer mediatedFence.abandon()
		}
		gvnicVFIOErrors = endpoint.Errors()
	}

	if cfg.NetworkDevice == "ena-vfio" {
		var endpoint *enaVFIOEndpoint
		var endpointErr error
		if cfg.EC2ENACoherentDMA {
			if mediatedFence == nil {
				mediatedFence = newProcessFence()
			}
			if cfg.EC2EBSCoherentDMA {
				endpoint, endpointErr = startENAMediatedShared(ctx, controlDir, nicAddr, mediatedDisk, mediatedFence.stop)
			} else {
				endpoint, endpointErr = startENAMediated(ctx, controlDir, nicAddr, mediatedFence.stop)
			}
		} else {
			endpoint, endpointErr = startENAVFIO(ctx, controlDir, nicAddr)
		}
		if endpointErr != nil {
			return fail(fmt.Errorf("start ENA vfio-user endpoint: %w", endpointErr))
		}
		defer endpoint.Close()
		if mediatedFence != nil {
			defer mediatedFence.abandon()
		}
		enaVFIOErrors = endpoint.Errors()
	}
	if opts.testEndpointErrors != nil && ebsVFIOErrors == nil {
		ebsVFIOErrors = opts.testEndpointErrors
	}

	trace, err := os.OpenFile(filepath.Join(r.Directory, "qmp.jsonl"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fail(err)
	}
	defer trace.Close()
	serial, err := os.OpenFile(filepath.Join(r.Directory, "serial.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fail(err)
	}
	defer serial.Close()
	stderr, err := os.OpenFile(filepath.Join(r.Directory, "qemu.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fail(err)
	}
	defer stderr.Close()
	observer := &serialObserver{output: &cappedWriter{w: serial, remaining: 64 * 1024 * 1024}, pattern: opts.ExpectSerial, matched: make(chan struct{}), triggered: make(chan struct{})}
	if len(steps) != 0 {
		observer.trigger = steps[0].Trigger
	}
	launchConfig := cfg
	launchConfig.guestMAC = guestMAC
	if opts.poweroffAfterVerify {
		// Keep reboot emulation enabled: a guest reboot must not masquerade
		// as a successful poweroff through QEMU's -no-reboot exit behavior.
		launchConfig.VerifyReboot = true
	}
	args := launchConfig.Args(overlay, vars)
	if cfg.AzureARM64TCGPlugin != "" {
		installer := filepath.Join(r.Directory, "azure-acpi-installer.raw")
		if err := writeAzureARM64Installer(installer); err != nil {
			return fail(fmt.Errorf("prepare Azure ACPI installer: %w", err))
		}
		args, err = azureARM64TCGArgs(args, cfg.AzureARM64TCGPlugin, rawDisk, installer, launchConfig.nicMAC())
		if err != nil {
			return fail(err)
		}
	}
	if provisioningISO != "" {
		args = append(args, "-device", "virtio-scsi-pci,id=pouf-scsi",
			"-blockdev", block("file", "provision-file", provisioningISO, true),
			"-blockdev", `{"driver":"raw","node-name":"provision","file":"provision-file","read-only":true}`,
			"-device", "scsi-cd,drive=provision,bus=pouf-scsi.0")
	}
	if r.MachineIdentity != nil {
		args = append(args, r.MachineIdentity.Args()...)
	}
	r.Command = append([]string{qemuBinary}, args...)
	cmd := exec.Command(qemuBinary, args...)
	cmd.Dir = controlDir
	cmd.Stdout = observer
	cmd.Stderr = &cappedWriter{w: stderr, remaining: 4 * 1024 * 1024}
	var azureWakeErrors <-chan struct{}
	if cfg.AzureARM64TCGPlugin != "" {
		watcher := &azureWakeWatcher{matched: make(chan struct{})}
		cmd.Stderr = io.MultiWriter(cmd.Stderr, watcher)
		azureWakeErrors = watcher.matched
	}
	var input io.WriteCloser
	if len(steps) != 0 {
		input, err = cmd.StdinPipe()
		if err != nil {
			return fail(fmt.Errorf("serial input pipe: %w", err))
		}
		defer input.Close()
	}
	done := make(chan struct{})
	var waitErr error
	if err := startQEMU(cmd, func(err error) {
		waitErr = err
		close(done)
		if mediatedFence != nil {
			mediatedFence.markExited()
		}
	}); err != nil {
		return fail(err)
	}
	if mediatedFence != nil {
		mediatedFence.bind(cmd.Process)
	}
	if opts.onSerialInputReady != nil && input != nil {
		opts.onSerialInputReady(input)
	}
	var inputDone <-chan error
	if input != nil {
		sent := make(chan error, 1)
		inputDone = sent
		go func() {
			triggered := observer.triggered
			for i, step := range steps {
				select {
				case <-triggered:
				case <-done:
					sent <- errors.New("VM exited before serial input trigger")
					return
				case <-ctx.Done():
					sent <- ctx.Err()
					return
				}
				var next string
				var nextTriggered chan struct{}
				if i+1 < len(steps) {
					next = steps[i+1].Trigger
					nextTriggered = make(chan struct{})
				}
				if err := observer.sendStep(input, step.Input, next, nextTriggered); err != nil {
					sent <- err
					return
				}
				triggered = nextTriggered
			}
			sent <- nil
		}()
	}
	var monitor *QMP
	defer func() {
		if monitor != nil {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), time.Second)
			_, _ = monitor.Execute(shutdownCtx, "quit")
			cancel()
			_ = monitor.Close()
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	}()
	startCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	monitor, err = waitForMonitor(startCtx, filepath.Join(controlDir, "qmp.sock"), trace, done)
	cancel()
	if err != nil {
		return fail(fmt.Errorf("QMP startup: %w (see qemu.log)", err))
	}
	if _, err := monitor.Execute(ctx, "query-status"); err != nil {
		return fail(err)
	}
	if opts.onMonitorReady != nil {
		probeCtx, stopProbe := context.WithCancel(ctx)
		probeDone := make(chan struct{})
		go func() {
			defer close(probeDone)
			opts.onMonitorReady(probeCtx, monitor, r.Directory)
		}()
		defer func() { stopProbe(); <-probeDone }()
	}
	if cfg.VerifyVMBusHeartbeat {
		if _, err := readVMBusHost(ctx, monitor); err != nil {
			status := report.Unsupported
			if errors.Is(err, verify.ErrVMBusVMStopped) {
				status = report.Failed
			}
			r.Add("vmbus-device", status, true, "Native QOM heartbeat device could not be established: "+err.Error())
			return err
		}
		verificationOptions.ReadVMBus = func(ctx context.Context) (verify.VMBusHostEvidence, error) { return readVMBusHost(ctx, monitor) }
		r.Add("vmbus-device", report.Passed, true, "Native heartbeat QOM property is present; fresh guest replies are checked separately.")
	}
	r.Add("qemu-start", report.Passed, true, "QEMU started and answered QMP; this does not establish guest boot.")

	type verificationResult struct {
		result verify.Result
		err    error
	}
	var verified <-chan verificationResult
	if cfg.VerificationEnabled() {
		if opts.Hold != nil {
			verificationOptions.OnVerified = holdVerified(opts.Hold, r.Directory, r.Network)
			verificationOptions.OnVerifiedCheck = HoldCheck
		}
		verifyCtx, stop := context.WithCancel(ctx)
		completed := make(chan struct{})
		results := make(chan verificationResult, 1)
		verified = results
		go func() {
			result, err := verify.Verify(verifyCtx, verificationOptions)
			results <- verificationResult{result, err}
			close(completed)
		}()
		defer func() {
			stop()
			<-completed
			// Retain completed checks and partial evidence even if cancellation or
			// an early VM exit won the supervision select.
			if verified != nil {
				pending := <-results
				recordVerification(r, pending.result)
			}
		}()
	}
	serialPassed := opts.ExpectSerial == nil
	verificationPassed := !cfg.VerificationEnabled()
	networkPassed := !cfg.VerifyGuestNetwork
	var networkProbe <-chan error
	probeCtx, stopProbe := context.WithCancel(ctx)
	defer stopProbe()
	inputPassed := inputDone == nil
	var serialMatch <-chan struct{}
	if opts.ExpectSerial != nil {
		serialMatch = observer.matched
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	recordSerial := func() {
		if !serialPassed {
			r.Add("serial-assertion", report.Passed, true, "Guest serial output matched the user-supplied expression: "+opts.ExpectSerial.String())
			serialPassed = true
			serialMatch = nil
			if cfg.VerifyGuestNetwork {
				result := make(chan error, 1)
				networkProbe = result
				go func() { result <- guestNetwork.WaitGuest(probeCtx) }()
			}
		}
	}
	// interrupted classifies cancellation (Ctrl-C) and the run deadline. It
	// takes priority over any other event observed at the same time, such as
	// a QEMU exit, so an interruption is never a failure or a nil error.
	interrupted := func() error {
		if !networkPassed {
			r.Add("guest-network", report.Inconclusive, true, "No ICMP echo reply was observed after the serial assertion; the guest may be unreachable or block ICMP.")
		}
		r.Add("guest-observation", report.Inconclusive, true, ctx.Err().Error())
		return ctx.Err()
	}
	// endpointError handles an independent endpoint's error. When QEMU exits
	// within the grace period, only a clean disconnect after a normal exit is
	// a consequence of that exit; any other endpoint error is retained and
	// joined with the exit status.
	endpointError := func(endpointErr error) (error, bool) {
		select {
		case <-done:
			if waitErr != nil || !endpointDisconnected(endpointErr) {
				return fail(errors.Join(endpointErr, qemuExitError(waitErr))), true
			}
			return nil, false
		case <-ctx.Done():
			return interrupted(), true
		case <-time.After(100 * time.Millisecond):
			return fail(endpointErr), true
		}
	}
	monitorLate := false
	for {
		if ctx.Err() != nil {
			return interrupted()
		}
		select {
		case <-azureWakeErrors:
			return fail(errors.New("Azure ARM64 TCG network wake worker failed (see qemu.log)"))
		case result := <-verified:
			verified = nil
			recordVerification(r, result.result)
			if ctx.Err() != nil {
				return interrupted()
			}
			if result.err != nil {
				return result.err
			}
			verificationPassed = true
			if serialPassed && inputPassed && networkPassed && !opts.poweroffAfterVerify {
				return nil
			}
		case <-serialMatch:
			if ctx.Err() != nil {
				return interrupted()
			}
			recordSerial()
			if verificationPassed && inputPassed && networkPassed && !opts.poweroffAfterVerify {
				return nil
			}
		case probeErr := <-networkProbe:
			networkProbe = nil
			if ctx.Err() != nil {
				return interrupted()
			}
			if probeErr != nil {
				r.Add("guest-network", report.Inconclusive, true, "No ICMP echo reply was observed after the serial assertion; the guest may be unreachable or block ICMP.")
				return fmt.Errorf("guest network probe: %w", probeErr)
			}
			networkPassed = true
			r.Add("guest-network", report.Passed, true, "After the serial assertion, the guest returned a fresh ICMP echo over the selected network device.")
			if serialPassed && verificationPassed && inputPassed && !opts.poweroffAfterVerify {
				return nil
			}
		case inputErr := <-inputDone:
			inputDone = nil
			if ctx.Err() != nil {
				return interrupted()
			}
			if inputErr != nil {
				r.Add("serial-input", report.Failed, true, "Serial input could not be delivered.")
				return fmt.Errorf("serial input: %w", inputErr)
			}
			inputPassed = true
			r.Add("serial-input", report.Passed, true, "Serial input was written to the QEMU stdin pipe after the requested output trigger.")
			if serialPassed && verificationPassed && networkPassed && (opts.ExpectSerial != nil || cfg.VerificationEnabled()) && !opts.poweroffAfterVerify {
				return nil
			}
		case endpointErr := <-ebsVFIOErrors:
			if err, stop := endpointError(endpointErr); stop {
				return err
			}
		case endpointErr := <-enaVFIOErrors:
			if err, stop := endpointError(endpointErr); stop {
				return err
			}
		case endpointErr := <-gvnicVFIOErrors:
			if err, stop := endpointError(endpointErr); stop {
				return err
			}
		case networkErr := <-networkErrors:
			select {
			case <-done:
				continue
			case <-ctx.Done():
				return interrupted()
			case <-time.After(100 * time.Millisecond):
				return fail(fmt.Errorf("guest network: %w", networkErr))
			}
		case <-ctx.Done():
			return interrupted()
		case <-done:
			if ctx.Err() != nil {
				return interrupted()
			}
			if cfg.VerifyVMBusHeartbeat {
				r.Add("vmbus-vm-running", report.Inconclusive, true, "VM exited before the combined native verification scope completed.")
				return errors.New("VM exited before native VMBus scope completed")
			}
			if waitErr != nil {
				if cfg.EC2ENACoherentDMA {
					select {
					case endpointErr := <-enaVFIOErrors:
						return fail(errors.Join(endpointErr, qemuExitError(waitErr)))
					case <-time.After(time.Second):
					}
				}
				if cfg.GCEGVNICCoherentDMA {
					select {
					case endpointErr := <-gvnicVFIOErrors:
						return fail(errors.Join(endpointErr, qemuExitError(waitErr)))
					case <-time.After(time.Second):
					}
				}
				if cfg.GCENVMeCoherentDMA || cfg.EC2EBSCoherentDMA {
					// A fail-stop endpoint waits for QEMU to be reaped before
					// it can publish the underlying DMA or reset error.
					select {
					case endpointErr := <-ebsVFIOErrors:
						return fail(errors.Join(endpointErr, qemuExitError(waitErr)))
					case <-time.After(time.Second):
					}
				}
				return fail(errors.Join(pendingEndpointErrors(false, ebsVFIOErrors, enaVFIOErrors, gvnicVFIOErrors), qemuExitError(waitErr)))
			}
			// An endpoint failure already queued when QEMU exited normally
			// must not be lost behind a serial marker or poweroff result.
			if endpointErr := pendingEndpointErrors(true, ebsVFIOErrors, enaVFIOErrors, gvnicVFIOErrors); endpointErr != nil {
				return fail(errors.Join(endpointErr, qemuExitError(nil)))
			}
			if opts.poweroffAfterVerify && verified != nil {
				// A fast shutdown can beat delivery of the verifier result.
				select {
				case result := <-verified:
					verified = nil
					recordVerification(r, result.result)
					if ctx.Err() != nil {
						return interrupted()
					}
					if result.err != nil {
						return result.err
					}
					verificationPassed = true
				case <-ctx.Done():
					r.Add("guest-poweroff", report.Inconclusive, true, ctx.Err().Error())
					return ctx.Err()
				}
			}
			if !inputPassed {
				select {
				case inputErr := <-inputDone:
					inputDone = nil
					if inputErr != nil {
						r.Add("serial-input", report.Failed, true, "Serial input could not be delivered.")
						return fmt.Errorf("serial input: %w", inputErr)
					}
					inputPassed = true
					r.Add("serial-input", report.Passed, true, "Serial input was written to the QEMU stdin pipe after the requested output trigger.")
				default:
					r.Add("serial-input", report.Failed, true, "VM exited before serial input was delivered.")
					return errors.New("VM exited before serial input was delivered")
				}
			}
			if !verificationPassed {
				name := "cloud-init"
				if cfg.VerifyGuestAgent {
					name = "gce-agent"
				}
				r.Add(name, report.Inconclusive, true, "VM exited before provisioning verification finished.")
				return errors.New("VM exited before provisioning verification")
			}
			if !serialPassed {
				select {
				case <-observer.matched:
					recordSerial()
				default:
					r.Add("serial-assertion", report.Failed, true, "QEMU exited before the required serial expression appeared.")
					return errors.New("serial assertion not observed")
				}
			}
			if !networkPassed {
				r.Add("guest-network", report.Inconclusive, true, "VM exited before a post-serial ICMP reply was observed.")
				return errors.New("VM exited before guest network verification")
			}
			if opts.poweroffAfterVerify {
				r.Add("guest-poweroff", report.Passed, true, "Guest powered off and QEMU exited normally before disk capture.")
				return nil
			}
			if opts.ExpectSerial != nil {
				return nil
			}
			r.Add("guest-observation", report.Inconclusive, true, "QEMU exited normally; no guest assertion was supplied.")
			return nil
		case <-ticker.C:
			status, statusErr := monitor.Execute(ctx, "query-status")
			if statusErr != nil {
				// The monitor socket can close just before cmd.Wait reports
				// an abnormal process exit. Briefly wait for that result so
				// the exit status is not lost behind a generic QMP error.
				timer := time.NewTimer(150 * time.Millisecond)
				select {
				case <-done:
					timer.Stop()
					if waitErr != nil {
						return fail(errors.Join(fmt.Errorf("QMP status: %w", statusErr), qemuExitError(waitErr)))
					}
					continue
				case <-ctx.Done():
					timer.Stop()
					return interrupted()
				case <-timer.C:
				}
				if !errors.Is(statusErr, errQMPTimeout) {
					return fail(fmt.Errorf("QMP status: %w", statusErr))
				}
				// A late reply is host-side monitor latency, not a guest or
				// emulator failure. Allow one recovery; a monitor that stays
				// unresponsive leaves the run without supervision evidence.
				if !monitorLate {
					monitorLate = true
					continue
				}
				r.Add("qemu-monitor", report.Inconclusive, true, "QMP status replies repeatedly exceeded the monitor deadline while QEMU was running; host-side monitor latency does not establish a guest or emulator failure.")
				return fmt.Errorf("QMP status: %w", statusErr)
			}
			monitorLate = false
			if cfg.VerifyVMBusHeartbeat {
				var state struct {
					Running bool   `json:"running"`
					Status  string `json:"status"`
				}
				if err := json.Unmarshal(status, &state); err != nil {
					return fail(err)
				}
				if !state.Running || state.Status != "running" {
					r.Add("vmbus-vm-running", report.Failed, true, "Native VM stopped: "+state.Status)
					return fmt.Errorf("%w: %s", verify.ErrVMBusVMStopped, state.Status)
				}
			}
		}
	}
}

// guestNetworkMTU is the MTU the isolated network advertises over DHCP:
// --network-mtu when set, otherwise the selected device's default.
func guestNetworkMTU(cfg Config) uint16 {
	if cfg.NetworkMTU != 0 {
		return uint16(cfg.NetworkMTU)
	}
	switch cfg.NetworkDevice {
	case "gvnic", "gvnic-vfio":
		return gvnic.MaxMTU
	case "ena", "ena-vfio":
		return ena.DefaultNetworkMTU
	}
	return network.MTU
}

// errVFIOUserDisconnected marks an endpoint whose QEMU peer closed the
// connection cleanly, which is the expected result of QEMU exiting.
var errVFIOUserDisconnected = errors.New("vfio-user connection closed")

// endpointDisconnected reports whether an endpoint error only records the
// loss of its QEMU peer. A peer that closes with unread messages can surface
// as a reset or broken pipe instead of a clean end of stream, and a mediated
// endpoint's qtest writer can observe the same closed connection.
func endpointDisconnected(err error) bool {
	return errors.Is(err, errVFIOUserDisconnected) || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}

// pendingEndpointErrors drains endpoint errors that are already queued. With
// onlyFailures, disconnects caused by QEMU's exit are ignored.
func pendingEndpointErrors(onlyFailures bool, channels ...<-chan error) error {
	var errs []error
	for _, ch := range channels {
		select {
		case err := <-ch:
			if !onlyFailures || !endpointDisconnected(err) {
				errs = append(errs, err)
			}
		default:
		}
	}
	return errors.Join(errs...)
}

func qemuExitError(waitErr error) error {
	if waitErr == nil {
		return errors.New("QEMU exited normally (see qemu.log)")
	}
	return fmt.Errorf("QEMU exited: %w (see qemu.log)", waitErr)
}

func waitForMonitor(ctx context.Context, path string, trace io.Writer, done <-chan struct{}) (*QMP, error) {
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	var lastErr error
	for {
		q, err := OpenQMP(ctx, path, trace)
		if err == nil {
			return q, nil
		}
		lastErr = err
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("%w: %v", ctx.Err(), lastErr)
		case <-done:
			return nil, fmt.Errorf("QEMU exited before monitor became ready: %v", lastErr)
		case <-ticker.C:
		}
	}
}

func copyFile(source, dest string) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	return errors.Join(err, out.Close())
}

// Logs are bounded while the stream continues to drain. Assertions can still
// match after the log cap. The matching window is the last 64 KiB of output.
type cappedWriter struct {
	w         io.Writer
	remaining int
}

// QEMU plugin messages may be split across writes. Keep a bounded suffix and
// notify the runner even after the retained QEMU log has reached its limit.
type azureWakeWatcher struct {
	window  []byte
	matched chan struct{}
	once    sync.Once
}

func (w *azureWakeWatcher) Write(p []byte) (int, error) {
	const marker = "arm64 NetVSP asynchronous wake unavailable\n"
	n := len(p)
	w.window = append(w.window, p...)
	if bytes.Contains(w.window, []byte(marker)) {
		w.once.Do(func() { close(w.matched) })
	}
	if len(w.window) >= len(marker) {
		w.window = append(w.window[:0], w.window[len(w.window)-(len(marker)-1):]...)
	}
	return n, nil
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	n := len(p)
	write := p
	if len(write) > w.remaining {
		write = write[:w.remaining]
	}
	if len(write) > 0 {
		written, err := w.w.Write(write)
		w.remaining -= written
		if err != nil {
			return 0, err
		}
		if written != len(write) {
			return 0, io.ErrShortWrite
		}
	}
	return n, nil
}

type serialObserver struct {
	mu          sync.Mutex
	armed       bool
	output      io.Writer
	pattern     *regexp.Regexp
	window      []byte
	matched     chan struct{}
	trigger     string
	triggered   chan struct{}
	triggerOnce sync.Once
	once        sync.Once
}

// send serializes the write and arming of the response matcher with output
// observation. Guest output received during the write cannot be lost.
func (w *serialObserver) send(input io.Writer, data string) error {
	return w.sendStep(input, data, "", nil)
}

func (w *serialObserver) sendStep(input io.Writer, data, next string, nextTriggered chan struct{}) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	n, err := io.WriteString(input, data)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	if err == nil {
		w.window = nil
		w.armed = next == ""
		w.trigger = next
		w.triggered = nextTriggered
		w.triggerOnce = sync.Once{}
	}
	return err
}

func (w *serialObserver) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n, err := w.output.Write(p)
	if err != nil {
		return n, err
	}
	if w.pattern == nil && w.trigger == "" {
		return n, nil
	}
	// Process chunks so a large Write cannot skip a marker near its beginning.
	for len(p) > 0 {
		size := len(p)
		if size > 4096 {
			size = 4096
		}
		w.window = append(w.window, p[:size]...)
		p = p[size:]
		if len(w.window) > 64*1024 {
			w.window = w.window[len(w.window)-64*1024:]
		}
		if w.pattern != nil && (w.trigger == "" || w.armed) && w.pattern.Match(w.window) {
			w.once.Do(func() { close(w.matched) })
		}
		if w.trigger != "" && bytes.Contains(w.window, []byte(w.trigger)) {
			w.triggerOnce.Do(func() { close(w.triggered) })
		}
	}
	return n, nil
}

func recordVerification(r *report.Report, result verify.Result) {
	if result.VMBusEvidence != nil {
		r.VMBusHeartbeatEvidence = "vmbus-heartbeat-evidence.json"
	}
	r.Checks = append(r.Checks, result.Checks...)
	r.SSHHostKeyFingerprint = result.HostKeyFingerprint
	r.Boots = result.Boots
	if result.GuestAgentEvidence != nil {
		r.GuestAgentEvidence = "guest-agent-evidence.json"
	}
	if result.RebootGuestAgentEvidence != nil {
		r.RebootGuestAgentEvidence = "reboot/guest-agent-evidence.json"
	}
	if result.StartupScriptEvidence != nil {
		r.StartupScriptEvidence = "startup-script-evidence.json"
	}
	if result.RebootStartupScriptEvidence != nil {
		r.RebootStartupScriptEvidence = "reboot/startup-script-evidence.json"
	}
	if result.Evidence != nil {
		r.GuestEvidence = "guest-evidence.json"
	}
	if result.RebootEvidence != nil {
		r.RebootEvidence = "reboot/guest-evidence.json"
	}
}

// networkCaptureDetail describes a finished network.pcap. The capture is
// diagnostic evidence only, so its check is informational.
func networkCaptureDetail(s network.Snapshot) string {
	d := fmt.Sprintf("Recorded %d Ethernet frames (%d file bytes) to network.pcap at the guest port boundary.", s.CaptureFrames, s.CaptureBytes)
	if s.CaptureDropped > 0 {
		d += fmt.Sprintf(" %d frames were not recorded because the capture size cap was reached.", s.CaptureDropped)
	}
	if s.CaptureError != "" {
		d += " Capture stopped after a write error: " + s.CaptureError + "."
	}
	return d
}

const egressTraceName = "egress.jsonl"

// openEgress creates the run's egress trace file and the engine configuration
// that writes to it. The caller closes the file after the network closes.
func openEgress(cfg Config, dir string) (*network.EgressConfig, *os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, egressTraceName), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, nil, fmt.Errorf("create egress trace: %w", err)
	}
	ec, err := network.NewEgressConfig(cfg.EgressAllow, cfg.EgressDNS, f)
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return ec, f, nil
}

func egressEnabled(s network.Snapshot) bool { return s.Egress != "" && s.Egress != "denied" }

// egressTraceNote says where the flow records of a run went.
func egressTraceNote(local bool, dropped uint64) string {
	note := "trace kept by the overlay"
	if local {
		note = "trace in " + egressTraceName
	}
	if dropped > 0 {
		note += fmt.Sprintf(" (%d trace records dropped)", dropped)
	}
	return note
}

// networkServicesDetail is the network-services check text. joined is the
// "Joined overlay ..." prefix of an overlay run, or "" for the one-guest
// network. The denied text is fixed; see QUALITY_GATE.md before changing it.
func networkServicesDetail(joined string, s network.Snapshot, localTrace bool, dropped uint64) string {
	base := joined
	if base == "" {
		base = "Isolated DHCP and local DNS started"
	}
	if !egressEnabled(s) {
		return base + "; host/internet egress is denied. Guest connectivity is not inferred from service startup."
	}
	return fmt.Sprintf("%s; egress %s is enabled, so this run is not hermetic and reaches real networks: %d TCP connections, %d UDP flows, %d denied; %s. Guest connectivity is not inferred from service startup.",
		base, s.Egress, s.EgressTCPConnections, s.EgressUDPFlows, s.EgressDenied, egressTraceNote(localTrace, dropped))
}

// egressDetail is the informational egress check text.
func egressDetail(s network.Snapshot, localTrace bool, dropped uint64) string {
	return fmt.Sprintf("Egress %s: %d TCP connections, %d UDP flows, %d denied, %d bytes to host, %d bytes to guest; %s. The run is not hermetic.",
		s.Egress, s.EgressTCPConnections, s.EgressUDPFlows, s.EgressDenied, s.EgressBytesToHost, s.EgressBytesToGuest, egressTraceNote(localTrace, dropped))
}
