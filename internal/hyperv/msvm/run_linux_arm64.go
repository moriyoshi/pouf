// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

// Package msvm provides an experimental Azure ARM64 boot check.
package msvm

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"pouf/internal/hyperv/kvp"
	"pouf/internal/hyperv/netvsp"
	"pouf/internal/hyperv/shutdown"
	"pouf/internal/hyperv/storvsp"
	"pouf/internal/hyperv/synic"
	"pouf/internal/hyperv/timesync"
	"pouf/internal/hyperv/vmbus"
	"pouf/internal/image"
	"pouf/internal/network"
	"pouf/internal/provider/azure"
	"pouf/internal/report"
	"pouf/internal/repro"
	"pouf/internal/verify"
)

// Config describes one disposable boot. Firmware must use standard SMCCC,
// or be the pinned release when ReleasedFirmwareCompat is enabled. The image is never opened for writing; a
// private raw copy can require its full virtual size in temporary storage.
// ExpectSerial is a literal byte string, at most 4096 bytes. Serial output is
// written to Serial, which must not block indefinitely or reenter Run.
type Config struct {
	Image, Firmware, TempRoot string
	MemoryMiB                 int
	DiskSizeMiB               int
	ResourceDiskMiB           int
	CPUs                      int
	Azure                     azure.Config
	ExpectSerial              string
	SerialInputAfter          string
	SerialInput               []byte
	SerialInputDelay          time.Duration
	Serial                    io.Writer
	SerialConsole             bool
	VerifyProvisioning        bool
	VerifyNetworkReopen       bool
	VerifyGuestNetwork        bool
	VerifyAgentGoalState      bool
	VerifyKVPExchange         bool
	VerifyKVPGet              bool
	VerifyStorageIO           bool
	TimeSync                  bool
	VerifyShutdown            bool
	ReleasedFirmwareCompat    bool
	AssertCommands            []string
	// Seed derives the Azure VM ID unless InstanceID or Azure.VMID gives
	// one; Run draws and records a random seed when it is empty. Clock
	// (RFC 3339) starts guest wall time; ImageSHA256 is the required source
	// image digest. See package repro.
	Seed, InstanceID, Clock, ImageSHA256 string
	onNetworkLeaseOpen                   func()          // test observer; must not block or reenter the runner
	onAssertion                          func(int, bool) // test observer; must not block or reenter verification
}

type ProvisioningResult struct {
	Verified             bool             `json:"verified"`
	HostKeyFingerprint   string           `json:"ssh_host_key_fingerprint,omitempty"`
	Evidence             *verify.Evidence `json:"guest_evidence,omitempty"`
	Checks               []report.Check   `json:"checks,omitempty"`
	Error                string           `json:"error,omitempty"`
	Diagnostics          string           `json:"diagnostics,omitempty"`
	DiagnosticsTruncated bool             `json:"diagnostics_truncated,omitempty"`
}

func provisioningText(s string) string {
	s = strings.ReplaceAll(s, "see provisioning.log", "see provisioning diagnostics")
	return strings.ReplaceAll(s, "see guest-evidence.json", "see guest evidence")
}

type provisioningError struct{ cause error }

func (e provisioningError) Error() string { return provisioningText(e.cause.Error()) }
func (e provisioningError) Unwrap() error { return e.cause }

// Failure diagnostics are copied before the private run directory is removed.
// Keep only the tail so a noisy guest cannot make the JSON report unbounded.
func provisioningResult(value verify.Result, failure error, dir string) *ProvisioningResult {
	r := &ProvisioningResult{HostKeyFingerprint: value.HostKeyFingerprint, Evidence: value.Evidence, Checks: append([]report.Check(nil), value.Checks...)}
	for i := range r.Checks {
		r.Checks[i].Detail = provisioningText(r.Checks[i].Detail)
	}
	if failure == nil {
		return r
	}
	r.Error = provisioningText(failure.Error())
	f, err := os.Open(filepath.Join(dir, "provisioning.log"))
	if err != nil {
		return r
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() {
		return r
	}
	const limit = int64(16 << 10)
	start := int64(0)
	if stat.Size() > limit {
		start = stat.Size() - limit
		r.DiagnosticsTruncated = true
	}
	data, err := io.ReadAll(io.NewSectionReader(f, start, stat.Size()-start))
	if err == nil {
		r.Diagnostics = string(data)
	}
	return r
}

type Result struct {
	// Invocation records the identity seed; InstanceID (the VM ID),
	// IdentitySource, Clock and the image-digest check in Checks use the
	// field names of pouf run's report.
	Invocation                *report.Invocation   `json:"invocation,omitempty"`
	Scope                     string               `json:"scope"`
	Experimental              bool                 `json:"experimental"`
	MemoryMiB                 int                  `json:"memory_mib"`
	GuestDiskSizeBytes        int64                `json:"guest_disk_size_bytes,omitempty"`
	CPUs                      int                  `json:"cpus"`
	VMID                      string               `json:"vm_id"`
	SourceSHA256              string               `json:"source_sha256"`
	FirmwareSHA256            string               `json:"firmware_sha256"`
	FirmwareConduit           string               `json:"firmware_conduit"`
	SourceUnchanged           bool                 `json:"source_unchanged"`
	SerialMatched             bool                 `json:"serial_matched"`
	GuestDiagnostics          []string             `json:"guest_diagnostics,omitempty"`
	GuestNetworkCheck         bool                 `json:"guest_network_check"`
	GuestNetworkVerified      bool                 `json:"guest_network_verified"`
	SerialInputBytes          int                  `json:"serial_input_bytes,omitempty"`
	DiskIO                    DiskIO               `json:"disk_io"`
	ResourceDiskMiB           int                  `json:"resource_disk_mib,omitempty"`
	ResourceDiskIO            *DiskIO              `json:"resource_disk_io,omitempty"`
	KVP                       kvp.Snapshot         `json:"kvp"`
	TimeSync                  *timesync.Snapshot   `json:"time_sync,omitempty"`
	Shutdown                  *shutdown.Snapshot   `json:"shutdown,omitempty"`
	ShutdownError             string               `json:"shutdown_error,omitempty"`
	GuestPoweredOff           bool                 `json:"guest_powered_off"`
	FirmwareBootEvents        []FirmwareBootEvent  `json:"firmware_boot_events,omitempty"`
	FirmwareBootEventsDropped uint64               `json:"firmware_boot_events_dropped,omitempty"`
	Network                   network.Snapshot     `json:"network"`
	Fabric                    azure.FabricSnapshot `json:"fabric"`
	Provisioning              *ProvisioningResult  `json:"provisioning,omitempty"`
	InstanceID                string               `json:"instance_id,omitempty"`
	IdentitySource            string               `json:"identity_source,omitempty"`
	Clock                     string               `json:"clock,omitempty"`
	Checks                    []report.Check       `json:"checks,omitempty"`
}

// resolveVMID chooses the Azure VM ID and its identity source: an explicit
// --instance-id, then a caller-preset Azure.VMID, then the seed derivation
// that pouf run uses for Azure (instance name "").
func resolveVMID(pins repro.Pins, preset string) (string, string, error) {
	switch {
	case pins.InstanceID != "":
		return pins.InstanceID, repro.IdentitySourceExplicit, nil
	case preset != "":
		return preset, repro.IdentitySourceExplicit, nil
	}
	id, err := repro.DeriveInstanceID(pins.Seed, "azure", repro.KindInstanceID, "")
	return id, repro.IdentitySourceSeed, err
}

// reproduceNote is the result's reminder of what reproduces a run.
const reproduceNote = "Repeat with the same options, --seed set to the recorded seed, and an image whose SHA-256 is source_sha256 (--image-sha256 enforces it) to obtain the same Azure VM ID, SMBIOS serial and BIOS GUID; --clock pins the guest wall-clock start (firmware EFI time and, with --time-sync, Hyper-V time synchronization). Managed SSH keys, firmware entropy, the generation ID, boot IDs, timing and guest-side randomness are not pinned."

// FirmwareBootEvent contains a decoded MSVM boot-device event. The values are
// firmware status codes; an event alone does not prove a guest reached userspace.
type FirmwareBootEvent struct {
	Status         uint32 `json:"status"`
	ExtendedStatus uint64 `json:"extended_status"`
}

func (r *Result) recordFirmwareBootEvents(channel synic.MSVMFirmwareEventChannel) {
	for _, event := range channel.Events {
		status, extended, ok := event.BootDeviceStatus()
		if !ok {
			continue
		}
		if len(r.FirmwareBootEvents) == 64 {
			r.FirmwareBootEventsDropped++
			continue
		}
		r.FirmwareBootEvents = append(r.FirmwareBootEvents, FirmwareBootEvent{Status: status, ExtendedStatus: extended})
	}
}

// DiskIO counts backend calls and transferred bytes across firmware and guest
// channel opens. It does not distinguish which component issued an operation.
type DiskIO struct {
	Opens          uint64 `json:"opens"`
	Reads          uint64 `json:"reads"`
	BytesRead      uint64 `json:"bytes_read"`
	Writes         uint64 `json:"writes"`
	BytesWritten   uint64 `json:"bytes_written"`
	Syncs          uint64 `json:"syncs"`
	Discards       uint64 `json:"discards,omitempty"`
	BytesDiscarded uint64 `json:"bytes_discarded,omitempty"`
}

type countedDisk struct {
	storvsp.Backend
	stats *diskCounters
}

type diskCounters struct{ opens, reads, bytesRead, writes, bytesWritten, syncs, discards, bytesDiscarded atomic.Uint64 }

func (d *diskCounters) snapshot() DiskIO {
	return DiskIO{Opens: d.opens.Load(), Reads: d.reads.Load(), BytesRead: d.bytesRead.Load(), Writes: d.writes.Load(), BytesWritten: d.bytesWritten.Load(), Syncs: d.syncs.Load(), Discards: d.discards.Load(), BytesDiscarded: d.bytesDiscarded.Load()}
}

// serialAssertion matches a byte marker incrementally. The caller can gate
// observation until requested input has been accepted into the guest UART.
type serialAssertion struct {
	marker  string
	prefix  []int
	matched int
}

func (s *serialAssertion) observe(b byte, inputComplete bool) bool {
	if s.marker == "" || !inputComplete {
		return false
	}
	// Build a failure table once so a long or self-overlapping marker does
	// not require copying or rescanning it for every guest serial byte.
	if s.prefix == nil {
		s.prefix = make([]int, len(s.marker))
		for i, k := 1, 0; i < len(s.marker); i++ {
			for k > 0 && s.marker[i] != s.marker[k] {
				k = s.prefix[k-1]
			}
			if s.marker[i] == s.marker[k] {
				k++
			}
			s.prefix[i] = k
		}
	}
	for s.matched > 0 && b != s.marker[s.matched] {
		s.matched = s.prefix[s.matched-1]
	}
	if b == s.marker[s.matched] {
		s.matched++
	}
	if s.matched == len(s.marker) {
		s.matched = s.prefix[s.matched-1]
		return true
	}
	return false
}

// netBSDVMBusDiagnostic records observed output only; it never stops a VM or
// changes the user's serial assertion or provisioning result.
type netBSDVMBusDiagnostic struct {
	kernel, missingBus, missingRoot                    serialAssertion
	sawKernel, sawMissingBus, sawMissingRoot, reported bool
}

func newNetBSDVMBusDiagnostic() netBSDVMBusDiagnostic {
	return netBSDVMBusDiagnostic{
		kernel:      serialAssertion{marker: "NetBSD "},
		missingBus:  serialAssertion{marker: "VMBS (MSFT1000) at acpi0 not configured"},
		missingRoot: serialAssertion{marker: "boot device: <unknown>"},
	}
}

func (d *netBSDVMBusDiagnostic) observe(b byte) bool {
	d.sawKernel = d.kernel.observe(b, true) || d.sawKernel
	d.sawMissingBus = d.missingBus.observe(b, true) || d.sawMissingBus
	d.sawMissingRoot = d.missingRoot.observe(b, true) || d.sawMissingRoot
	if !d.reported && d.sawKernel && d.sawMissingBus && d.sawMissingRoot {
		d.reported = true
		return true
	}
	return false
}

func fabricReady(fabric azure.FabricSnapshot, requireAgent bool) bool {
	return fabric.LastState == "Ready" && (!requireAgent || fabric.VMSettingsUnsupported > 0 && fabric.HostingConfigs > 0 && fabric.SharedConfigs > 0)
}

func (d *countedDisk) ReadAt(p []byte, off int64) (int, error) {
	n, err := d.Backend.ReadAt(p, off)
	d.stats.reads.Add(1)
	d.stats.bytesRead.Add(uint64(n))
	return n, err
}

func (d *countedDisk) WriteAt(p []byte, off int64) (int, error) {
	n, err := d.Backend.WriteAt(p, off)
	d.stats.writes.Add(1)
	d.stats.bytesWritten.Add(uint64(n))
	return n, err
}

func (d *countedDisk) DiscardSupported() bool {
	underlying, ok := d.Backend.(storvsp.Discarder)
	return ok && underlying.DiscardSupported()
}

func (d *countedDisk) Discard(offset, length int64) error {
	underlying, ok := d.Backend.(storvsp.Discarder)
	if !ok || !underlying.DiscardSupported() {
		return fmt.Errorf("backend discard unavailable")
	}
	if err := underlying.Discard(offset, length); err != nil {
		return err
	}
	d.stats.discards.Add(1)
	d.stats.bytesDiscarded.Add(uint64(length))
	return nil
}

func (d *countedDisk) Sync() error {
	err := d.Backend.Sync()
	if err == nil {
		d.stats.syncs.Add(1)
	}
	return err
}

// Run checks the requested serial marker and/or Azure provisioning until the
// checks succeed or ctx expires. A serial match alone does not establish
// cloud provisioning or workload success.
// Guest vCPUs execute serially, and device memory/DMA work is serialized while
// they are stopped. The private network has no guest-initiated host or internet
// egress. An error during teardown can leave temporary resources for inspection.
func Run(ctx context.Context, cfg Config) (result Result, err error) {
	result.Scope, result.Experimental = "azure-arm64-serial", true
	result.GuestNetworkCheck = cfg.VerifyGuestNetwork
	if cfg.VerifyProvisioning {
		result.Scope = "azure-arm64-provisioning"
	}
	if ctx == nil || cfg.Image == "" || cfg.Firmware == "" || len(cfg.ExpectSerial) > 4096 || cfg.ExpectSerial == "" && !cfg.VerifyProvisioning {
		return result, fmt.Errorf("image, firmware, and a serial marker or provisioning verification are required")
	}
	if cfg.VerifyGuestNetwork && cfg.ExpectSerial == "" {
		return result, fmt.Errorf("guest network verification requires a serial marker")
	}
	if len(cfg.AssertCommands) > 0 && !cfg.VerifyProvisioning {
		return result, fmt.Errorf("guest assertions require provisioning verification")
	}
	if cfg.VerifyNetworkReopen && !cfg.VerifyProvisioning {
		return result, fmt.Errorf("network reopen requires provisioning verification")
	}
	if cfg.VerifyStorageIO && !cfg.VerifyProvisioning {
		return result, fmt.Errorf("storage I/O verification requires provisioning verification")
	}
	if cfg.VerifyKVPExchange && !cfg.VerifyProvisioning {
		return result, fmt.Errorf("KVP exchange requires provisioning verification")
	}
	if cfg.VerifyShutdown && !cfg.VerifyProvisioning {
		return result, fmt.Errorf("shutdown verification requires provisioning verification")
	}
	if cfg.VerifyKVPGet && !cfg.VerifyKVPExchange {
		return result, fmt.Errorf("KVP get verification requires KVP exchange verification")
	}
	if cfg.VerifyAgentGoalState && !cfg.VerifyProvisioning {
		return result, fmt.Errorf("agent goal-state verification requires provisioning verification")
	}
	if (cfg.SerialInputAfter == "") != (len(cfg.SerialInput) == 0) || len(cfg.SerialInputAfter) > 4096 || len(cfg.SerialInput) > 4096 || cfg.SerialInputDelay < 0 || cfg.SerialInputDelay > time.Minute || cfg.SerialInputDelay > 0 && len(cfg.SerialInput) == 0 {
		return result, fmt.Errorf("serial input and trigger must both be present and at most 4096 bytes; delay must be between zero and one minute")
	}
	if cfg.MemoryMiB == 0 {
		cfg.MemoryMiB = 768
	}
	if cfg.MemoryMiB < 128 || cfg.MemoryMiB > 3072 {
		return result, fmt.Errorf("memory must be between 128 and 3072 MiB")
	}
	result.MemoryMiB = cfg.MemoryMiB
	if cfg.DiskSizeMiB < 0 || cfg.DiskSizeMiB > 1048576 {
		return result, fmt.Errorf("disk size must be between 0 and 1048576 MiB")
	}
	if cfg.ResourceDiskMiB < 0 || cfg.ResourceDiskMiB > 1048576 {
		return result, fmt.Errorf("resource disk must be between 0 and 1048576 MiB")
	}
	result.ResourceDiskMiB = cfg.ResourceDiskMiB
	if cfg.CPUs == 0 {
		cfg.CPUs = 1
	}
	if cfg.CPUs < 1 || cfg.CPUs > 8 {
		return result, fmt.Errorf("CPUs must be between 1 and 8")
	}
	result.CPUs = cfg.CPUs
	if cfg.Azure.PrivateIP != "" && cfg.Azure.PrivateIP != network.GuestIP {
		return result, fmt.Errorf("Azure metadata IP must match the isolated guest network")
	}
	if cfg.Azure.MAC != "" {
		mac, err := net.ParseMAC(cfg.Azure.MAC)
		if err != nil || mac.String() != network.GuestMAC {
			return result, fmt.Errorf("Azure metadata MAC must match the synthetic NIC")
		}
	}
	pins, err := repro.Pins{Seed: cfg.Seed, InstanceID: cfg.InstanceID, Clock: cfg.Clock, ImageSHA256: cfg.ImageSHA256}.Normalize("azure")
	if err != nil {
		return result, err
	}
	randomSeed := pins.Seed == ""
	if randomSeed {
		if pins.Seed, err = repro.NewSeed(); err != nil {
			return result, err
		}
	}
	result.Invocation = repro.Invocation(pins.Seed, randomSeed, reproduceNote)
	result.Clock = pins.Clock
	if cfg.TempRoot == "" {
		cfg.TempRoot = os.TempDir()
	}
	if cfg.Serial == nil {
		cfg.Serial = io.Discard
	}
	path, err := filepath.Abs(cfg.Image)
	if err != nil {
		return result, err
	}
	info, err := image.Inspect(ctx, path)
	if err != nil {
		return result, err
	}
	result.SourceSHA256 = info.SHA256
	check, err := repro.CheckImageDigest(pins.ImageSHA256, info.SHA256, info.Path)
	if check != nil {
		result.Checks = append(result.Checks, *check)
	}
	if err != nil {
		return result, err
	}
	firmwareFile, err := os.Open(cfg.Firmware)
	if err != nil {
		return result, err
	}
	stat, statErr := firmwareFile.Stat()
	if statErr != nil || !stat.Mode().IsRegular() || stat.Size() != synic.MSVMARM64ImageSize {
		_ = firmwareFile.Close()
		return result, fmt.Errorf("firmware must be a regular %d-byte MSVM image", synic.MSVMARM64ImageSize)
	}
	firmware := make([]byte, synic.MSVMARM64ImageSize)
	_, readErr := io.ReadFull(firmwareFile, firmware)
	closeErr := firmwareFile.Close()
	if readErr != nil || closeErr != nil {
		return result, errors.Join(readErr, closeErr)
	}
	result.FirmwareSHA256 = fmt.Sprintf("%x", sha256.Sum256(firmware))
	result.FirmwareConduit = "standard-smccc"
	if !cfg.ReleasedFirmwareCompat && result.FirmwareSHA256 == synic.ReleasedMSVMARM64SHA256 {
		return result, fmt.Errorf("the pinned released ARM64 firmware requires -released-firmware-compat")
	}
	if cfg.ReleasedFirmwareCompat {
		firmware, err = synic.PrepareReleasedMSVMARM64(firmware)
		if err != nil {
			return result, fmt.Errorf("released firmware compatibility: %w", err)
		}
		result.FirmwareConduit = "released-legacy-smccc-compat"
	}
	cfg.Azure.VMID, result.IdentitySource, err = resolveVMID(pins, cfg.Azure.VMID)
	if err != nil {
		return result, err
	}
	result.VMID, result.InstanceID = cfg.Azure.VMID, cfg.Azure.VMID
	var signer ssh.Signer
	if cfg.VerifyProvisioning {
		var public string
		signer, public, err = verify.Key()
		if err != nil {
			return result, err
		}
		cfg.Azure.PublicKeys = append(append([]string(nil), cfg.Azure.PublicKeys...), public)
		if cfg.Azure.AdminUser == "" {
			cfg.Azure.AdminUser = "pouf"
		}
	}
	service, err := azure.New(cfg.Azure, nil, nil)
	if err != nil {
		return result, err
	}
	dir, err := os.MkdirTemp(cfg.TempRoot, "pouf-msvm-")
	if err != nil {
		return result, err
	}
	var disk, resourceDisk *storvsp.RawDisk
	diskStats := &diskCounters{}
	resourceStats := &diskCounters{}
	var netstack *network.Network
	var shared *netvsp.SharedBackend
	var machine *synic.KVMARM64Machine
	var runtime *synic.KVMARM64MSVMRuntime
	var kvpDevice *kvp.Device
	var timeSyncDevice *timesync.Device
	var shutdownDevice *shutdown.Device
	var ram []byte
	var remappableRAM *synic.KVMRemappableRAM
	// A pinned clock starts guest wall time (firmware EFI GetTime and the
	// time synchronization samples below) at --clock when the vCPUs first
	// run. The reference counter and the architectural timer are unaffected.
	var clock *synic.VMClock
	if pinned, ok := pins.ClockTime(); ok {
		clock, err = synic.NewVMClockAt(time.Now, pinned)
	} else {
		clock, err = synic.NewVMClock(time.Now)
	}
	if err != nil {
		_ = os.RemoveAll(dir)
		return result, err
	}
	defer func() {
		result.DiskIO = diskStats.snapshot()
		if resourceDisk != nil {
			stats := resourceStats.snapshot()
			result.ResourceDiskIO = &stats
		}
		if kvpDevice != nil {
			result.KVP = kvpDevice.Snapshot()
		}
		if timeSyncDevice != nil {
			snapshot := timeSyncDevice.Snapshot()
			result.TimeSync = &snapshot
		}
		if shutdownDevice != nil {
			snapshot := shutdownDevice.Snapshot()
			result.Shutdown = &snapshot
		}
		if disk != nil {
			verifyCtx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			verifyErr := disk.VerifySource(verifyCtx)
			cancel()
			result.SourceUnchanged = verifyErr == nil
			if verifyErr != nil {
				err = errors.Join(err, fmt.Errorf("source verification: %w", verifyErr))
			}
		}
		// A failed device teardown leaves callbacks or open leases that may
		// still refer to guest memory; releaseRunResources then retains the
		// machine and RAM. Everything else is still closed and the private
		// directory is still removed, so the disk copy cannot leak on disk.
		devicesStopped := true
		if runtime != nil {
			if closeErr := runtime.Close(); closeErr != nil {
				err = errors.Join(err, fmt.Errorf("runtime cleanup: %w", closeErr))
				devicesStopped = false
			}
		}
		clock.Pause()
		if netstack != nil {
			result.Network = netstack.Snapshot()
		}
		result.Fabric = service.Snapshot()
		if shared != nil {
			if closeErr := shared.Close(); closeErr != nil {
				err = errors.Join(err, fmt.Errorf("network stream cleanup: %w", closeErr))
			}
		}
		if netstack != nil {
			netstack.Close()
			result.Network = netstack.Snapshot()
		}
		result.Fabric = service.Snapshot()
		if !result.GuestPoweredOff && result.Provisioning != nil && result.Provisioning.Verified && result.Fabric.LastState != "Ready" {
			result.Provisioning.Verified = false
			stateErr := fmt.Errorf("latest Azure fabric state after network shutdown is %q", result.Fabric.LastState)
			result.Provisioning.Error = stateErr.Error()
			err = errors.Join(err, stateErr)
		}
		var closeMachine, releaseRAM func() error
		if machine != nil {
			closeMachine = machine.Close
		}
		if remappableRAM != nil {
			releaseRAM = remappableRAM.Close
		} else if ram != nil {
			releaseRAM = func() error { return syscall.Munmap(ram) }
		}
		var disks []namedCloser
		if disk != nil {
			disks = append(disks, namedCloser{"disk", disk.Close})
		}
		if resourceDisk != nil {
			disks = append(disks, namedCloser{"resource disk", resourceDisk.Close})
		}
		err = errors.Join(err, releaseRunResources(dir, devicesStopped, closeMachine, releaseRAM, disks))
	}()
	disk, err = storvsp.PrepareRawDisk(ctx, info, dir)
	if err != nil {
		return result, err
	}
	result.GuestDiskSizeBytes = info.VirtualSize
	if cfg.DiskSizeMiB != 0 {
		capacity := int64(cfg.DiskSizeMiB) << 20
		if err = disk.Grow(capacity); err != nil {
			return result, err
		}
		result.GuestDiskSizeBytes = capacity
	}
	if cfg.ResourceDiskMiB > 0 {
		resourceDisk, err = storvsp.NewEmptyRawDisk(dir, int64(cfg.ResourceDiskMiB)<<20)
		if err != nil {
			return result, err
		}
	}
	iso, err := service.WriteMedia(ctx, dir)
	if err != nil {
		return result, err
	}
	socket := filepath.Join(dir, "network.sock")
	netstack, err = network.New(context.Background(), network.Config{SocketPath: socket, MetadataProvider: "azure", Metadata: service, WireServer: service.WireHandler(), HostPlugin: service.HostPluginHandler()})
	if err != nil {
		return result, err
	}
	conn, err := net.Dial("unix", socket)
	if err != nil {
		return result, err
	}
	stream, err := netvsp.NewFrameStream(conn, 32)
	if err != nil {
		_ = conn.Close()
		return result, err
	}
	shared, err = netvsp.NewSharedBackend(stream)
	if err != nil {
		_ = stream.Close()
		return result, err
	}
	diskID, _ := vmbus.ParseGUID("00000000-0000-2222-3333-123456789abc")
	nicID, _ := vmbus.ParseGUID("fdb1d8c1-1111-2222-3333-123456789abc")
	opticalID, _ := vmbus.ParseGUID("fdb1d8c2-1111-2222-3333-123456789abc")
	heartbeatID, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	storage, err := storvsp.NewDevice(diskID, "POUF-ROOT", func() (storvsp.Backend, error) {
		backend, openErr := disk.Open()
		if openErr != nil {
			return backend, openErr
		}
		diskStats.opens.Add(1)
		return &countedDisk{Backend: backend, stats: diskStats}, nil
	})
	if err != nil {
		return result, err
	}
	devices := []vmbus.AdapterDevice{storage}
	if resourceDisk != nil {
		resourceID, _ := vmbus.ParseGUID("00000000-0001-2222-3333-123456789abc")
		resource, resourceErr := storvsp.NewDevice(resourceID, "POUF-RESOURCE", func() (storvsp.Backend, error) {
			backend, openErr := resourceDisk.Open()
			if openErr != nil {
				return nil, openErr
			}
			resourceStats.opens.Add(1)
			return &countedDisk{Backend: backend, stats: resourceStats}, nil
		})
		if resourceErr != nil {
			return result, resourceErr
		}
		devices = append(devices, resource)
	}
	optical, err := storvsp.NewOpticalDevice(opticalID, "POUF-OVF", func() (storvsp.Backend, error) { return storvsp.OpenOpticalFile(iso) })
	if err != nil {
		return result, err
	}
	openNetwork := func() (netvsp.FrameBackend, error) {
		backend, openErr := shared.Open()
		if openErr == nil && cfg.onNetworkLeaseOpen != nil {
			cfg.onNetworkLeaseOpen()
		}
		return backend, openErr
	}
	nic, err := netvsp.NewDevice(nicID, [6]byte{0x52, 0x54, 0, 0x12, 0x34, 0x56}, openNetwork)
	if err != nil {
		return result, err
	}
	kvpDevice = kvp.NewDevice()
	devices = append(devices, optical, nic, kvpDevice)
	if cfg.VerifyShutdown {
		shutdownDevice = shutdown.NewDevice()
		devices = append(devices, shutdownDevice)
	}
	if cfg.TimeSync {
		// The reference counter follows VM elapsed time; UTC must come from
		// the host clock, not the VM clock's frozen creation-time baseline,
		// unless --clock pinned the guest clock: then it is VM time, which
		// started at the pinned instant, so the guest is not resynchronized
		// to host time.
		_, pinnedClock := pins.ClockTime()
		timeSyncDevice, err = timesync.NewDevice(func() (time.Time, uint64, error) {
			reference, sampleErr := clock.ReferenceCounter()
			if pinnedClock {
				return clock.Now(), reference, sampleErr
			}
			return time.Now(), reference, sampleErr
		})
		if err != nil {
			return result, err
		}
		devices = append(devices, timeSyncDevice)
	}
	if os.Getpagesize() == 4096 {
		remappableRAM, err = synic.NewKVMRemappableRAM(cfg.MemoryMiB << 20)
		if err == nil {
			ram = remappableRAM.Bytes()
		}
	} else {
		ram, err = syscall.Mmap(-1, 0, cfg.MemoryMiB<<20, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANON|syscall.MAP_PRIVATE)
	}
	if err != nil {
		return result, err
	}
	machine, err = synic.NewKVMARM64Machine(context.Background(), synic.KVMARM64MachineConfig{RAM: []synic.KVMRAMRegion{{GPA: 0, Data: ram}}, RemappableRAM: remappableRAM, VPs: uint32(cfg.CPUs), PSCI: cfg.CPUs > 1 || cfg.VerifyShutdown, Distributor: 0xffff0000, Redistributor: 0xefff0000, SynICVector: 0x12, SynICPPI: 18, LegacySMCCCControls: cfg.ReleasedFirmwareCompat, VirtualTimerPPI: 20, PhysicalTimerPPI: 19, Interrupt: func(tid int) error { return syscall.Tgkill(syscall.Getpid(), tid, syscall.SIGURG) }})
	if err != nil {
		return result, err
	}
	mpidrs := make([]uint64, cfg.CPUs)
	for vp := range mpidrs {
		mpidrs[vp], err = machine.MPIDR(uint32(vp))
		if err != nil {
			return result, err
		}
	}
	madt, err := synic.BuildMSVMARM64MADT(synic.MSVMARM64ACPITopology{Distributor: 0xffff0000, Redistributor: 0xefff0000, MPIDRs: mpidrs})
	if err != nil {
		return result, err
	}
	vmID, err := vmbus.ParseGUID(cfg.Azure.VMID)
	if err != nil {
		return result, err
	}
	config := synic.MSVMARM64Config{BIOSGUID: [16]byte(vmID), SystemSerial: cfg.Azure.VMID, ChassisAssetTag: azure.ChassisAssetTag, LowMMIO: synic.MSVMARM64MMIORange{Base: 0xc0000000, Size: 0x40000000}, Serial: true, SerialConsole: cfg.SerialConsole, VMBus: true, ACPITables: [][]byte{madt}}
	if _, err = rand.Read(config.Entropy[:]); err != nil {
		return result, err
	}
	blob, err := machine.BuildMSVMARM64Config(config)
	if err != nil {
		return result, err
	}
	var generation [16]byte
	if _, err = rand.Read(generation[:]); err != nil {
		return result, err
	}
	output := bufio.NewWriterSize(cfg.Serial, 4096)
	defer func() { err = errors.Join(err, output.Flush()) }()
	diagnostic := newNetBSDVMBusDiagnostic()
	marker := serialAssertion{marker: cfg.ExpectSerial}
	trigger := serialAssertion{marker: cfg.SerialInputAfter}
	triggered := false
	var inputReadyAt time.Time
	transmit := func(_ uint64, b byte) error {
		if err := output.WriteByte(b); err != nil {
			return err
		}
		if b == '\n' {
			if err := output.Flush(); err != nil {
				return err
			}
		}
		if diagnostic.observe(b) {
			result.GuestDiagnostics = append(result.GuestDiagnostics, "NetBSD reported an unconfigured VMBus ACPI device and an unknown boot device; its kernel may lack the VMBus driver needed for the synthetic root disk.")
		}
		if marker.observe(b, result.SerialInputBytes == len(cfg.SerialInput)) {
			result.SerialMatched = true
		}
		if !triggered && trigger.observe(b, true) {
			triggered = true
			inputReadyAt = time.Now().Add(cfg.SerialInputDelay)
		}
		return nil
	}
	runtime, err = synic.NewKVMARM64MSVMRuntime(context.Background(), synic.KVMARM64MSVMRuntimeConfig{Machine: machine, Firmware: firmware, FirmwareConfiguration: blob, Clock: clock, HeartbeatInstance: heartbeatID, Devices: devices, SyntheticTimers: true, Authorize: func(synic.KVMARM64SMCCCTrap) error { return nil }, LegacySMCCC: cfg.ReleasedFirmwareCompat, PollInterval: time.Millisecond,
		Platform: synic.MSVMARM64PlatformConfig{GenerationID: generation, GenerationNotify: func() error { return fmt.Errorf("generation ID notification unavailable") }, WatchdogExpired: func() error { return fmt.Errorf("firmware watchdog expired") }, SerialTransmit: transmit, Diagnostics: func(gpa uint64) error { return machine.Memory.Validate(gpa, 1) }, EventLog: func(gpa uint64) error {
			channel, e := synic.ReadMSVMFirmwareEventChannel(machine.Memory, gpa)
			if e != nil {
				return e
			}
			result.recordFirmwareBootEvents(channel)
			return nil
		}}})
	if err != nil {
		return result, err
	}
	type verificationOutcome struct {
		value verify.Result
		err   error
	}
	var outcomeCh chan verificationOutcome
	var verificationDone bool
	if cfg.VerifyProvisioning {
		identity, identityErr := azure.NewIdentity(cfg.Azure.VMID)
		if identityErr != nil {
			return result, identityErr
		}
		verificationCtx, cancelVerification := context.WithCancel(ctx)
		outcomeCh = make(chan verificationOutcome, 1)
		go func() {
			var getKVP func(context.Context, uint8, string) (string, error)
			if cfg.VerifyKVPGet {
				getKVP = func(ctx context.Context, pool uint8, key string) (string, error) {
					entry, err := kvpDevice.Get(ctx, pool, key)
					if err != nil {
						return "", err
					}
					if entry.Type != 1 && entry.Type != 2 {
						return "", fmt.Errorf("unexpected KVP value type %#x", entry.Type)
					}
					return entry.String, nil
				}
			}
			value, err := verify.Verify(verificationCtx, verify.Options{GetAzureKVP: getKVP, LookupAzureKVP: func(ctx context.Context, pool uint8, key string) (string, bool, error) {
				entry, err := kvpDevice.Lookup(ctx, pool, key, 256)
				if errors.Is(err, kvp.ErrKeyNotFound) {
					return "", false, nil
				}
				if err != nil {
					return "", false, err
				}
				if entry.Type != 1 && entry.Type != 2 {
					return "", false, fmt.Errorf("unexpected KVP value type %#x", entry.Type)
				}
				return entry.String, true, nil
			}, User: cfg.Azure.AdminUser, Signer: signer, Dial: netstack.DialGuestSSH, Identity: identity, InstanceID: cfg.Azure.VMID, Directory: dir, Commands: append([]string(nil), cfg.AssertCommands...), OnAssertion: cfg.onAssertion, VerifyAzureNetworkReopen: cfg.VerifyNetworkReopen, VerifyAzureAgentGoalState: cfg.VerifyAgentGoalState, VerifyAzureKVPExchange: cfg.VerifyKVPExchange, VerifyAzureStorageIO: cfg.VerifyStorageIO, AzureStorageCounters: func() (uint64, uint64, uint64) {
				snap := diskStats.snapshot()
				return snap.BytesRead, snap.BytesWritten, snap.Syncs
			}, SetAzureKVP: kvpDevice.Set, DeleteAzureKVP: kvpDevice.Delete, EnumerateAzureKVP: func(ctx context.Context, pool uint8, index uint32) (string, string, error) {
				entry, err := kvpDevice.Enumerate(ctx, pool, index)
				if err != nil {
					return "", "", err
				}
				if entry.Type != 1 && entry.Type != 2 {
					return "", "", fmt.Errorf("unexpected KVP value type %#x", entry.Type)
				}
				return entry.Key, entry.String, nil
			}})
			outcomeCh <- verificationOutcome{value: value, err: err}
		}()
		defer func() {
			cancelVerification()
			if !verificationDone {
				outcome := <-outcomeCh
				result.Provisioning = provisioningResult(outcome.value, outcome.err, dir)
			}
		}()
	}
	clock.Resume()
	verified := !cfg.VerifyProvisioning
	networkVerified := !cfg.VerifyGuestNetwork
	var networkProbe chan error
	probeStarted := false
	probeCtx, cancelProbe := context.WithCancel(ctx)
	defer func() {
		cancelProbe()
		if networkProbe != nil {
			<-networkProbe
		}
	}()
	shutdownRequested := false
	var shutdownRequest shutdown.PowerOffRequest
	for {
		if cfg.VerifyGuestNetwork && result.SerialMatched && !probeStarted {
			probeStarted = true
			networkProbe = make(chan error, 1)
			probeResult := networkProbe
			go func() { probeResult <- netstack.WaitGuest(probeCtx) }()
		}
		if (cfg.ExpectSerial == "" || result.SerialMatched) && verified && networkVerified && result.SerialInputBytes == len(cfg.SerialInput) {
			fabric := service.Snapshot()
			if !cfg.VerifyProvisioning || fabricReady(fabric, cfg.VerifyAgentGoalState) && netstack.Snapshot().DHCPACKs > 0 && netstack.Snapshot().MetadataRequests > 0 {
				if result.Provisioning != nil {
					result.Provisioning.Verified = true
				}
				if !cfg.VerifyShutdown {
					return result, nil
				}
				if !shutdownRequested && shutdownDevice.Snapshot().Active {
					request, err := shutdownDevice.TrackPowerOff()
					if err != nil {
						return result, fmt.Errorf("request guest shutdown: %w", err)
					}
					shutdownRequest, shutdownRequested = request, true
				}
			}
		}
		select {
		case probeErr := <-networkProbe:
			networkProbe = nil
			if probeErr != nil {
				return result, fmt.Errorf("guest network probe: %w", probeErr)
			}
			networkVerified, result.GuestNetworkVerified = true, true
			continue
		case outcome := <-outcomeCh:
			verificationDone = true
			outcomeCh = nil
			result.Provisioning = provisioningResult(outcome.value, outcome.err, dir)
			if outcome.err != nil {
				return result, fmt.Errorf("provisioning verification: %w", provisioningError{cause: outcome.err})
			}
			verified = true
			continue
		case networkErr := <-netstack.Errors():
			return result, fmt.Errorf("isolated network: %w", networkErr)
		default:
		}
		if triggered && !time.Now().Before(inputReadyAt) && result.SerialInputBytes < len(cfg.SerialInput) {
			n, receiveErr := runtime.ReceiveSerialBuffered(synic.MSVMPL011ConsoleBase, cfg.SerialInput[result.SerialInputBytes:])
			if receiveErr != nil {
				return result, fmt.Errorf("serial input: %w", receiveErr)
			}
			result.SerialInputBytes += n
		}
		if shutdownRequested {
			if err := checkShutdownRequest(&result, shutdownRequest, shutdownDevice.Snapshot()); err != nil {
				return result, err
			}
		}
		step, stepErr := runtime.Step(ctx)
		if stepErr != nil {
			return result, stepErr
		}
		if step.Kind == synic.KVMARM64StepUnhandled {
			if cfg.VerifyShutdown && shutdownRequested && guestPowerOff(step) {
				if shutdownDevice.Snapshot().Acknowledgements == 0 {
					return result, errors.New("guest powered off before acknowledging VMBus shutdown")
				}
				result.GuestPoweredOff = true
				return result, nil
			}
			return result, fmt.Errorf("unhandled KVM exit %d on vCPU %d", step.Reason, step.VP)
		}
	}
}

type namedCloser struct {
	name  string
	close func() error
}

// releaseRunResources releases a stopped VM's resources and always removes the
// private directory. If devices did not stop, callbacks or open leases may
// still refer to guest memory or the KVM machine, so both stay allocated until
// the process exits; likewise RAM stays mapped when closing the machine fails.
// Disks refuse to close while leased, and unlinking keeps open descriptors and
// mappings of the directory's files valid. Every failure is reported.
func releaseRunResources(dir string, devicesStopped bool, closeMachine, releaseRAM func() error, disks []namedCloser) error {
	var err error
	if !devicesStopped {
		err = errors.New("guest memory and the KVM machine were retained because device teardown failed")
	}
	if devicesStopped && closeMachine != nil {
		if closeErr := closeMachine(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("machine cleanup: %w", closeErr))
			devicesStopped = false
		}
	}
	if devicesStopped && releaseRAM != nil {
		if closeErr := releaseRAM(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("guest memory cleanup: %w", closeErr))
		}
	}
	for _, d := range disks {
		if closeErr := d.close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("%s cleanup: %w", d.name, closeErr))
		}
	}
	if removeErr := os.RemoveAll(dir); removeErr != nil {
		err = errors.Join(err, fmt.Errorf("remove temporary files at %s: %w", dir, removeErr))
	}
	return err
}

// checkShutdownRequest fails shutdown verification as soon as the shutdown
// device reports that the runner's request expired unanswered, rather than
// waiting for the run deadline. The runner does not retry, so a later valid
// reply only adds to the snapshot's late_replies and cannot pass the check.
func checkShutdownRequest(result *Result, request shutdown.PowerOffRequest, snapshot shutdown.Snapshot) error {
	err := request.Err(snapshot)
	if err == nil {
		return nil
	}
	result.ShutdownError = err.Error()
	return fmt.Errorf("shutdown verification: %w", err)
}

func guestPowerOff(step synic.KVMARM64Step) bool {
	return step.Kind == synic.KVMARM64StepUnhandled && step.Reason == synic.KVMARM64ExitSystemEvent && step.SystemEvent == synic.KVMARM64SystemEventPowerOff &&
		(len(step.SystemEventData) == 0 || len(step.SystemEventData) == 1 && step.SystemEventData[0] == 0)
}
