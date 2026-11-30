// SPDX-License-Identifier: MIT OR Apache-2.0

// Package msvmx64 provides an experimental, single-vCPU Azure x64 TCG check.
package msvmx64

import (
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"pouf/internal/hyperv/storvsp"
	"pouf/internal/hyperv/synic"
	"pouf/internal/hyperv/vmbus"
	"pouf/internal/image"
	"pouf/internal/network"
	"pouf/internal/provider/azure"
	"pouf/internal/report"
	"pouf/internal/repro"
	"pouf/internal/verify"
)

// Config selects a bundle or explicitly built QEMU, plugin and firmware artifacts.
// The guest must already direct its console to COM1. The source image is
// copied and the private copy is discarded after the check.
type Config struct {
	Bundle                                                string
	Image, Firmware, QEMU, QEMUData, Plugin, ExpectSerial string
	Serial                                                io.Writer
	// Diagnostic receives advisory image findings synchronously before QEMU
	// starts. It must return promptly and must not change runner state.
	Diagnostic       func(string)
	SerialSteps      []SerialStep
	MemoryMiB        int
	DiskSizeMiB      int  // optional private OS-disk capacity; zero retains source size
	AllowGuestReboot bool // serial or provisioning check, at most three guest-requested resets
	// NVMeBoot selects the experimental Q35 generic-NVMe boot path. It uses
	// a 1/2/3/4/6/8 GiB single-vCPU layout and retains VMBus networking and services.
	NVMeBoot             bool
	IndependentWorker    bool // experimental single-vCPU qtest interrupt path
	ResourceDiskMiB      int
	ProvisioningMedia    bool
	AdminUser            string
	UserData             []byte
	PublicKeys           []string
	VerifyKVP            bool
	VerifyGuestNetwork   bool
	VerifyProvisioning   bool
	VerifyReprovisioning bool
	ReprovisionUserData  []byte // nil reuses UserData
	ReprovisionCommands  []string
	AssertCommands       []string
	TimeSync             bool
	ShutdownService      bool
	VerifyShutdown       bool
	// Seed derives the Azure VM ID unless InstanceID gives one; Run draws
	// and records a random seed when it is empty. Clock (RFC 3339) starts
	// QEMU's emulated RTC via -rtc base=. ImageSHA256 is the required source
	// image digest. See package repro.
	Seed, InstanceID, Clock, ImageSHA256 string
	seedRandom                           bool      // Seed was drawn by Run
	identityKind                         string    // "" is repro.KindInstanceID
	clockOrigin                          time.Time // first QEMU launch of a guest-reboot sequence
	// smpProbe is an unsafe test-only mode; the public runner remains single-vCPU.
	smpProbe                bool
	smpNVMeProbe            bool // private mixed-storage SMP diagnostic
	smpNoNetProbe           bool // private NVMe SMP comparison without NetVSP
	smpProbeSingleThread    bool
	smpSharedRAM            bool
	smpSharedRAMIO          bool // private direct shared-memory I/O diagnostic
	smpExternalMSI          bool // private external interrupt bridge diagnostic
	smpDirectMSI            bool // private qtest direct interrupt diagnostic
	smpFixedMSIX            bool // private fixed-vector interrupt diagnostic
	smpQ35MSIProbe          bool // private ECAM-based interrupt diagnostic
	smpWorkerPump           bool // private independent VMBus pump diagnostic
	smpWorkerMemory         bool // private worker qtest RAM-write diagnostic
	extraNVMeProbe          bool
	extraNVMePCIACPI        []byte
	q35PCIeProbe            bool
	q35SplitProbe           bool
	nvmeRootProbe           bool
	nvmeDirectProbe         bool
	nvmeNoSyntheticProbe    bool
	heartbeatDelayProbe     bool
	metadataVersionObserver func(string, string)
	arpObserver             func(network.ARPEvent) // private, nonblocking test diagnostics
	icmpObserver            func(network.ICMPEchoEvent)
	metadataTrace           io.Writer
	guestDiagnostic         func(context.Context, func(context.Context) (net.Conn, error), ssh.Signer)
	rebootSnapshot          string
	runnerRawImage          bool // Image is a runner-created raw disk; never format-probe it
	rebootVMID              string
	monitorReset            bool
	rebootSigner            ssh.Signer
	rebootHostKey           string
	rebootService           *azure.Service
	rebootResource          *storvsp.RawDisk
	captureShutdownPath     string
	previousSigner          ssh.Signer
	previousVMID            string
}

// SerialStep sends Input after Trigger appears in the guest's serial output.
type SerialStep struct{ Trigger, Input string }

type Result struct {
	// Invocation records the identity seed; InstanceID (the VM ID),
	// IdentitySource, Clock and the image-digest check in Checks use the
	// field names of pouf run's report.
	Invocation                                                      *report.Invocation    `json:"invocation,omitempty"`
	Scope                                                           string                `json:"scope"`
	Experimental                                                    bool                  `json:"experimental"`
	CPUs                                                            int                   `json:"cpus"`
	MemoryMiB                                                       int                   `json:"memory_mib"`
	GuestDiskSizeBytes                                              int64                 `json:"guest_disk_size_bytes,omitempty"`
	NVMeBoot                                                        bool                  `json:"nvme_boot"`
	IndependentWorker                                               bool                  `json:"independent_worker"`
	SharedRAMCoherencyWarning                                       string                `json:"shared_ram_coherency_warning,omitempty"`
	ExternalInterruptWrites                                         uint64                `json:"external_interrupt_writes,omitempty"`
	ResourceDiskMiB                                                 int                   `json:"resource_disk_mib,omitempty"`
	ResourceDiskOpened                                              bool                  `json:"resource_disk_opened,omitempty"`
	ResourceDiskWritten                                             bool                  `json:"resource_disk_written,omitempty"`
	ResourceDiskDiscardSupported                                    bool                  `json:"resource_disk_discard_supported,omitempty"`
	ResourceDiskDiscarded                                           bool                  `json:"resource_disk_discarded,omitempty"`
	SyntheticOSDiskDiscardSupported                                 bool                  `json:"synthetic_os_disk_discard_supported,omitempty"`
	SyntheticOSDiskDiscarded                                        bool                  `json:"synthetic_os_disk_discarded,omitempty"`
	VMID                                                            string                `json:"vm_id"`
	SourceSHA256                                                    string                `json:"source_sha256"`
	FirmwareSHA256                                                  string                `json:"firmware_sha256"`
	PluginSHA256                                                    string                `json:"plugin_sha256,omitempty"`
	PluginCopy                                                      string                `json:"plugin_copy,omitempty"`
	QEMUSHA256                                                      string                `json:"qemu_sha256,omitempty"`
	QEMUExecutedFrom                                                string                `json:"qemu_executed_from,omitempty"`
	QEMUDataSHA256                                                  string                `json:"qemu_data_sha256,omitempty"`
	QEMUDataEntries                                                 int                   `json:"qemu_data_entries,omitempty"`
	QEMUUnchanged                                                   bool                  `json:"qemu_unchanged"`
	SourceUnchanged                                                 bool                  `json:"source_unchanged"`
	GuestDiagnostics                                                []string              `json:"guest_diagnostics,omitempty"`
	SerialMatched                                                   bool                  `json:"serial_matched"`
	GuestNetworkCheck                                               bool                  `json:"guest_network_check"`
	GuestNetworkVerified                                            bool                  `json:"guest_network_verified"`
	SerialStepsSent                                                 int                   `json:"serial_steps_sent,omitempty"`
	ProvisioningMediaConfigured                                     bool                  `json:"provisioning_media_configured"`
	KVPNegotiated                                                   bool                  `json:"kvp_negotiated"`
	KVPSetDeleteAcknowledged                                        bool                  `json:"kvp_set_delete_acknowledged"`
	TimeSyncConfigured                                              bool                  `json:"time_sync_configured"`
	TimeSyncReply                                                   bool                  `json:"time_sync_reply"`
	HeartbeatRepliesObserved                                        uint64                `json:"heartbeat_replies_observed"`
	HeartbeatSpanMillis                                             uint64                `json:"heartbeat_span_millis"`
	ShutdownServiceConfigured                                       bool                  `json:"shutdown_service_configured"`
	ShutdownServiceNegotiated                                       bool                  `json:"shutdown_service_negotiated"`
	ShutdownAcknowledged                                            bool                  `json:"shutdown_acknowledged"`
	GuestPoweredOff                                                 bool                  `json:"guest_powered_off"`
	GuestRebootRequested                                            bool                  `json:"guest_reboot_requested,omitempty"`
	GuestReboots                                                    int                   `json:"guest_reboots,omitempty"`
	PowerOffSource                                                  string                `json:"power_off_source,omitempty"`
	NetVSPOpens                                                     uint64                `json:"netvsp_opens"`
	NetVSPCloses                                                    uint64                `json:"netvsp_closes"`
	NetVSPReopens                                                   uint64                `json:"netvsp_reopens"`
	Network                                                         network.Snapshot      `json:"network"`
	Fabric                                                          azure.FabricSnapshot  `json:"fabric"`
	Provisioning                                                    *ProvisioningResult   `json:"provisioning,omitempty"`
	Reprovisioning                                                  *ReprovisioningResult `json:"reprovisioning,omitempty"`
	InstanceID                                                      string                `json:"instance_id,omitempty"`
	IdentitySource                                                  string                `json:"identity_source,omitempty"`
	Clock                                                           string                `json:"clock,omitempty"`
	Checks                                                          []report.Check        `json:"checks,omitempty"`
	launchedAt                                                      time.Time             // QEMU argument time, for clock continuation
	snapshotReady                                                   bool
	shutdownSnapshotReady                                           bool
	rebootService                                                   *azure.Service
	highRAMRead, highRAMWrite                                       bool
	idleARPProbeSeen                                                bool
	sharedRAMAtomicsSeen, sharedRAMIOSeen                           bool
	workerPumpSeen                                                  bool
	externalMSIDeliveries                                           uint64
	workerMemoryWrites                                              uint64
	externalMSIRoutes                                               uint64
	bspHaltBypassSeen, bspHaltPollSeen, apIdlePumpSeen, apWakeSeen  bool
	heartbeatDelaySeen, heartbeatTimeoutSeen, heartbeatRecoverySeen bool
}

// q35PCIRootTable is an original ACPI table for the narrowly defined Q35
// layout; its source is in testdata/pci_root_probe.asl.
//
//go:embed pci_root_q35.aml
var q35PCIRootTable []byte

//go:embed q35_ecam_reservation.aml
var q35ECAMReservation []byte

//go:embed q35_msi_reservation.aml
var q35MSIReservation []byte

const privateMSIXBAR = 0xf0000000
const privateMSIXBARSize = 0x4000

type serialMatcher struct {
	mu       sync.Mutex
	output   io.Writer
	marker   []byte
	tail     []byte
	matched  bool
	stop     context.CancelFunc
	writeErr error
	steps    []SerialStep
	current  int
	trigger  chan struct{}
	signaled bool
}

func (m *serialMatcher) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, err := m.output.Write(p)
	if n < 0 || n > len(p) {
		n, err = 0, errors.New("invalid serial output write count")
	} else if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	if err != nil {
		m.writeErr = err
	}
	if n > 0 && !m.matched {
		combined := append(m.tail, p[:n]...)
		target := m.marker
		if m.current < len(m.steps) {
			target = []byte(m.steps[m.current].Trigger)
		}
		if m.current < len(m.steps) && bytes.Contains(combined, target) {
			if !m.signaled {
				m.signaled = true
				m.trigger <- struct{}{}
			}
			m.tail = nil
		} else if m.current == len(m.steps) && bytes.Contains(combined, target) {
			m.matched = true
			m.stop()
		} else {
			keep := min(len(combined), len(target)-1)
			m.tail = append(m.tail[:0], combined[len(combined)-keep:]...)
		}
	}
	return n, err
}

// sendStep serializes serial output with input so a prompt or final marker
// emitted immediately in response to the input cannot be missed.
func (m *serialMatcher) sendStep(input io.Writer) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.current >= len(m.steps) || !m.signaled {
		return errors.New("serial input step is not ready")
	}
	text := m.steps[m.current].Input
	n, err := io.WriteString(input, text)
	if err == nil && n != len(text) {
		err = io.ErrShortWrite
	}
	if err == nil {
		m.current++
		m.tail = nil
		m.signaled = false
	}
	return err
}

// firmwareLogPrefix starts every line of guest-derived firmware diagnostic
// text that the plugin prints. Such lines are never evidence.
const firmwareLogPrefix = "pouf firmware log: "

// maxEvidenceLine bounds the partial line kept for evidence matching. Longer
// lines cannot be markers and are ignored.
const maxEvidenceLine = 4096

// boundedLog retains a bounded diagnostic copy of QEMU's log output and
// extracts the plugin's evidence markers. Each marker is accepted only as a
// complete line that equals it exactly, as the plugin emits it in a single
// output call; text embedded in other output, including the guest-derived
// firmware log, cannot forge one. Plugin failures are still detected anywhere
// and immediately, because a spurious failure cannot produce a pass.
type boundedLog struct {
	data                 []byte
	head                 []byte
	truncated            bool
	line                 []byte
	lineOverflow         bool
	kvpNegotiated        bool
	kvpProbeDone         bool
	onProbeDone          func()
	failureTail          []byte
	pluginFailed         bool
	pluginFailureLine    []byte
	pluginFailureDone    bool
	onPluginFailure      func()
	highRAMRead          streamMarker
	highRAMWrite         streamMarker
	idleARPProbe         streamMarker
	sharedRAMAtomics     streamMarker
	sharedRAMIO          streamMarker
	workerPump           streamMarker
	bspHaltBypass        streamMarker
	bspHaltPoll          streamMarker
	apIdlePump           streamMarker
	apWake               streamMarker
	resourceDiskOpen     streamMarker
	resourceDiskWrite    streamMarker
	resourceDiskDiscard  streamMarker
	syntheticDiskDiscard streamMarker
	heartbeatDelay       streamMarker
	heartbeatTimeout     streamMarker
	heartbeatRecovery    streamMarker
	timeSyncReply        streamMarker
	shutdownNegotiated   streamMarker
	shutdownAcknowledged streamMarker
	pmPowerOff           streamMarker
	onPMPowerOff         func()
	netLifecycle         networkLifecycle
	heartbeat            heartbeatEvidence
}

type heartbeatEvidence struct {
	count, first, last uint64
	lastReply          uint64
}

func (h *heartbeatEvidence) observeLine(line string) {
	const prefix = "pouf guest heartbeat replies="
	if !strings.HasPrefix(line, prefix) {
		return
	}
	fields := strings.Fields(strings.TrimPrefix(line, prefix))
	if len(fields) != 2 || !strings.HasPrefix(fields[1], "monotonic_ns=") {
		return
	}
	replies, e1 := strconv.ParseUint(fields[0], 10, 64)
	at, e2 := strconv.ParseUint(strings.TrimPrefix(fields[1], "monotonic_ns="), 10, 64)
	if e1 != nil || e2 != nil || replies == 0 || at == 0 || h.count > 0 && (at < h.last || replies <= h.lastReply) {
		return
	}
	if h.count == 0 {
		h.first = at
	}
	if h.count < ^uint64(0) {
		h.count++
	}
	h.last = at
	h.lastReply = replies
}

type networkLifecycle struct {
	opens, closes, reopens uint64
	closed                 bool
}

func (m *networkLifecycle) open() {
	if m.opens < ^uint64(0) {
		m.opens++
	}
	if m.closed && m.reopens < ^uint64(0) {
		m.reopens++
	}
	m.closed = false
}

func (m *networkLifecycle) close() {
	if m.closes < ^uint64(0) {
		m.closes++
	}
	m.closed = m.opens > 0
}

type streamMarker struct{ found bool }

func (l *boundedLog) Write(p []byte) (int, error) {
	n := len(p)
	if len(l.head) < 4096 {
		l.head = append(l.head, p[:min(len(p), 4096-len(l.head))]...)
	}
	if n > 16384-len(l.data) {
		l.truncated = true
	}
	for rest := p; len(rest) > 0; {
		end := bytes.IndexByte(rest, '\n')
		chunk := rest
		if end >= 0 {
			chunk = rest[:end]
		}
		if !l.lineOverflow {
			if room := maxEvidenceLine - len(l.line); len(chunk) > room {
				l.lineOverflow = true
			} else {
				l.line = append(l.line, chunk...)
			}
		}
		if end < 0 {
			break
		}
		if !l.lineOverflow {
			l.observeLine(l.line)
		}
		l.line, l.lineOverflow = l.line[:0], false
		rest = rest[end+1:]
	}
	if !l.pluginFailed {
		marker := []byte("pouf VMBus probe failed:")
		combined := append(l.failureTail, p...)
		index := bytes.Index(combined, marker)
		l.pluginFailed = index >= 0
		if l.pluginFailed {
			l.capturePluginFailure(combined[index:])
			if l.onPluginFailure != nil {
				l.onPluginFailure()
			}
		} else {
			keep := min(len(combined), len(marker)-1)
			l.failureTail = append(l.failureTail[:0], combined[len(combined)-keep:]...)
		}
	} else if !l.pluginFailureDone {
		l.capturePluginFailure(p)
	}
	if len(p) > 16384 {
		p = p[len(p)-16384:]
	}
	l.data = append(l.data, p...)
	if len(l.data) > 16384 {
		l.data = append(l.data[:0], l.data[len(l.data)-16384:]...)
	}
	return n, nil
}

// observeLine matches one complete output line, without its newline, against
// the plugin's evidence markers.
func (l *boundedLog) observeLine(line []byte) {
	if bytes.HasPrefix(line, []byte(firmwareLogPrefix)) {
		return
	}
	var marker *streamMarker
	switch string(line) {
	case "pouf guest high RAM read completed":
		marker = &l.highRAMRead
	case "pouf guest high RAM write completed":
		marker = &l.highRAMWrite
	case "pouf delayed idle ARP request queued":
		marker = &l.idleARPProbe
	case "pouf experimental shared RAM atomics enabled":
		marker = &l.sharedRAMAtomics
	case "pouf experimental shared RAM bulk I/O enabled":
		marker = &l.sharedRAMIO
	case "pouf experimental independent VMBus pump enabled":
		marker = &l.workerPump
	case "pouf diagnostic BSP kernel HLT skipped":
		marker = &l.bspHaltBypass
	case "pouf diagnostic HLT polling active":
		marker = &l.bspHaltPoll
	case "pouf diagnostic AP idle pump active":
		marker = &l.apIdlePump
	case "pouf experimental AP wake pipe consumed":
		marker = &l.apWake
	case "pouf StorVSP resource opened":
		marker = &l.resourceDiskOpen
	case "pouf StorVSP resource written":
		marker = &l.resourceDiskWrite
	case "pouf StorVSP resource discarded":
		marker = &l.resourceDiskDiscard
	case "pouf StorVSP disk discarded":
		marker = &l.syntheticDiskDiscard
	case "pouf heartbeat test delaying guest":
		marker = &l.heartbeatDelay
	case "pouf heartbeat test observed timeout":
		marker = &l.heartbeatTimeout
	case "pouf heartbeat test observed recovery":
		marker = &l.heartbeatRecovery
	case "pouf time synchronization reply received":
		marker = &l.timeSyncReply
	case "pouf shutdown service negotiated":
		marker = &l.shutdownNegotiated
	case "pouf shutdown request acknowledged":
		marker = &l.shutdownAcknowledged
	case "pouf Hyper-V PM S5 requested":
		if !l.pmPowerOff.found {
			l.pmPowerOff.found = true
			if l.onPMPowerOff != nil {
				l.onPMPowerOff()
			}
		}
	case "pouf KVP negotiation completed":
		l.kvpNegotiated = true
	case "pouf KVP set and delete acknowledged":
		if !l.kvpProbeDone {
			l.kvpProbeDone = true
			if l.onProbeDone != nil {
				l.onProbeDone()
			}
		}
	case "pouf NetVSP network opened":
		l.netLifecycle.open()
	case "pouf NetVSP network closed":
		l.netLifecycle.close()
	default:
		if bytes.HasPrefix(line, []byte("pouf guest heartbeat replies=")) {
			l.heartbeat.observeLine(string(line))
		}
	}
	if marker != nil {
		marker.found = true
	}
}

// Keep the first failure independently of the rolling log. Cancellation
// remains immediate when the marker is seen, even if the line is incomplete.
func (l *boundedLog) capturePluginFailure(p []byte) {
	if l.pluginFailureDone {
		return
	}
	if end := bytes.IndexByte(p, '\n'); end >= 0 {
		p = p[:end]
		l.pluginFailureDone = true
	}
	remaining := 1024 - len(l.pluginFailureLine)
	if len(p) >= remaining {
		p = p[:remaining]
		l.pluginFailureDone = true
	}
	l.pluginFailureLine = append(l.pluginFailureLine, p...)
}

// diagnostic retains the beginning and end of a noisy firmware trace. The
// middle may be dominated by repeated timer events and is bounded separately.
func (l *boundedLog) diagnostic() string {
	if !l.truncated {
		return strings.TrimSpace(string(l.data))
	}
	return strings.TrimSpace(string(l.head)) + "\n... QEMU output truncated ...\n" + strings.TrimSpace(string(l.data))
}

type completionGate struct {
	mu                  sync.Mutex
	serial              bool
	kvp                 bool
	requireKVP          bool
	network             bool
	requireNetwork      bool
	provisioning        bool
	requireProvisioning bool
	stopped             bool
	stoppedAt           time.Time
	stop                context.CancelFunc
}

func (g *completionGate) mark(serial bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if serial {
		g.serial = true
	} else {
		g.kvp = true
	}
	g.maybeStop()
}

func (g *completionGate) markNetwork() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.network = true
	g.maybeStop()
}

func (g *completionGate) markProvisioning() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.provisioning = true
	g.maybeStop()
}

// Caller holds g.mu.
func (g *completionGate) maybeStop() {
	if !g.stopped && g.serial && (!g.requireKVP || g.kvp) && (!g.requireNetwork || g.network) && (!g.requireProvisioning || g.provisioning) {
		g.stopped = true
		g.stoppedAt = time.Now()
		g.stop()
	}
}

func (g *completionGate) didStop() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.stopped
}

func (g *completionGate) stopTime() time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.stoppedAt
}

// A stream EOF is expected only when the network observed it after the
// completion action began. Preserve EOFs reported before that point even if
// the serial marker subsequently arrives.
func expectedNetworkEOF(err error, observed, stopped time.Time) bool {
	return errors.Is(err, io.EOF) && !observed.IsZero() && !stopped.IsZero() && observed.After(stopped)
}

// Killing QEMU after successful observations can also reset the Unix stream
// if the peer has unread data. Preserve a reset reported before the stop, and
// do not suppress framing errors or other transport failures.
func expectedNetworkStopError(err error, observed, stopped time.Time) bool {
	return (errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET)) &&
		!observed.IsZero() && !stopped.IsZero() && observed.After(stopped)
}

// The runner deliberately kills QEMU once all requested observations arrive.
// A different signal or an explicit error exit is still an emulator failure.
func expectedQEMUExit(err error, stopped bool) bool {
	if err == nil {
		return true
	}
	var exitErr *exec.ExitError
	if !stopped || !errors.As(err, &exitErr) {
		return false
	}
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	return ok && status.Signaled() && status.Signal() == syscall.SIGKILL
}

func onlyGuestReset(err error) bool {
	if err == errGuestReset {
		return true
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		errs := joined.Unwrap()
		if len(errs) == 0 {
			return false
		}
		for _, child := range errs {
			if !onlyGuestReset(child) {
				return false
			}
		}
		return true
	}
	return false
}

func resetInterrupted(err error) bool {
	var missing *ssh.ExitMissingError
	return errors.Is(err, context.Canceled) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.As(err, &missing)
}

// Run checks a serial marker and optionally verifies provisioning. The opt-in
// reboot path restarts the whole VM with a persistent disk and identity.
func Run(ctx context.Context, c Config) (result Result, err error) {
	if c, err = c.reproducible(); err != nil {
		return result, err
	}
	defer func() {
		result.Invocation = repro.Invocation(c.Seed, c.seedRandom, reproduceNote)
		result.Clock = c.Clock
	}()
	return run(ctx, c)
}

func run(ctx context.Context, c Config) (result Result, err error) {
	if c.VerifyReprovisioning {
		return reprovision(ctx, c, Run)
	}
	if c.ReprovisionUserData != nil || len(c.ReprovisionCommands) != 0 {
		return result, errors.New("reprovisioning user data and assertions require reprovisioning verification")
	}
	if !c.AllowGuestReboot {
		return runOnce(ctx, c)
	}
	if ctx == nil || (c.ExpectSerial == "" && !c.VerifyProvisioning) || c.smpProbe || c.extraNVMeProbe || c.nvmeRootProbe {
		return result, errors.New("guest reboot continuation requires a single-vCPU serial or provisioning check")
	}
	if c.ResourceDiskMiB < 0 || c.ResourceDiskMiB > 1048576 {
		return result, errors.New("resource disk size must be between 0 and 1048576 MiB")
	}
	if c.VerifyProvisioning && c.rebootSigner == nil {
		var keyErr error
		c.rebootSigner, _, keyErr = verify.Key()
		if keyErr != nil {
			return result, keyErr
		}
	}
	original, err := inspectSource(ctx, c)
	if err != nil {
		return result, err
	}
	if err = c.checkSourceDigest(original, &result); err != nil {
		return result, err
	}
	// Every boot of the sequence carries the one check of the source.
	digestChecks := result.Checks
	c.ImageSHA256 = ""
	c.Image = original.Path
	dir, err := os.MkdirTemp("", "pouf-msvm-reboots-")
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
			digestErr = errors.New("source image changed during reboot sequence")
		}
		err = errors.Join(err, digestErr, os.RemoveAll(dir))
	}()
	if c.ResourceDiskMiB > 0 {
		c.rebootResource, err = storvsp.NewEmptyRawDisk(dir, int64(c.ResourceDiskMiB)<<20)
		if err != nil {
			return result, err
		}
		defer func() { err = errors.Join(err, c.rebootResource.Close()) }()
	}
	c.AllowGuestReboot = false
	c.monitorReset = true
	for reboot := 0; ; reboot++ {
		c.rebootSnapshot = filepath.Join(dir, fmt.Sprintf("boot-%d.raw", reboot))
		result, err = runOnce(ctx, c)
		result.GuestReboots = reboot
		result.Checks = append(append([]report.Check(nil), digestChecks...), result.Checks...)
		if c.clockOrigin.IsZero() {
			// Later boots continue the pinned clock instead of restarting it.
			c.clockOrigin = result.launchedAt
		}
		if !onlyGuestReset(err) || !result.snapshotReady {
			return result, err
		}
		if reboot >= 3 {
			return result, errors.New("guest reboot limit of three exceeded")
		}
		if c.rebootResource != nil {
			if syncErr := c.rebootResource.Sync(); syncErr != nil {
				return result, fmt.Errorf("sync resource disk after guest reset: %w", syncErr)
			}
		}
		if result.Provisioning != nil && result.Provisioning.HostKeyFingerprint != "" {
			if c.rebootHostKey != "" && c.rebootHostKey != result.Provisioning.HostKeyFingerprint {
				return result, verify.ErrHostKeyChanged
			}
			c.rebootHostKey = result.Provisioning.HostKeyFingerprint
		}
		c.Image, c.rebootVMID = c.rebootSnapshot, result.VMID
		c.runnerRawImage = true
		c.rebootService = result.rebootService
	}
}

// inspectSource probes a user-supplied image. A runner-created reboot or
// capture disk is raw by construction; probing it would let a guest-written
// qcow2, VHD or VHDX header select the next boot's format and size.
func inspectSource(ctx context.Context, c Config) (image.Info, error) {
	if c.runnerRawImage {
		return image.InspectFormat(ctx, c.Image, "raw")
	}
	return image.Inspect(ctx, c.Image)
}

func runOnce(ctx context.Context, c Config) (result Result, err error) {
	result.Scope, result.Experimental, result.CPUs = "azure-x64-tcg-serial", true, 1
	result.NVMeBoot = c.NVMeBoot
	result.IndependentWorker = c.IndependentWorker
	if c.IndependentWorker || c.smpSharedRAM {
		result.SharedRAMCoherencyWarning = "Shared guest-memory writes outside QEMU's memory APIs may leave stale translated instructions under TCG; a successful boot does not establish code coherency."
	}
	if c.smpProbe {
		result.CPUs = 2
	}
	if c.VerifyProvisioning {
		result.Scope = "azure-x64-tcg-provisioning"
	}
	result.GuestNetworkCheck = c.VerifyGuestNetwork
	if c.smpProbeSingleThread && !c.smpProbe {
		return result, errors.New("single-thread SMP control requires the SMP probe")
	}
	if c.smpNVMeProbe && (!c.NVMeBoot || !c.smpProbe || !c.smpSharedRAM) {
		return result, errors.New("SMP NVMe control requires NVMe boot and the shared-RAM SMP probe")
	}
	if c.smpNoNetProbe && !c.smpNVMeProbe {
		return result, errors.New("SMP no-network control requires the SMP NVMe probe")
	}
	if c.MemoryMiB == 0 {
		if c.NVMeBoot || c.IndependentWorker {
			c.MemoryMiB = 2048
		} else {
			c.MemoryMiB = 1024
		}
	}
	if c.MemoryMiB != 1024 && c.MemoryMiB != 2048 && c.MemoryMiB != 3072 && c.MemoryMiB != 4096 && c.MemoryMiB != 6144 && c.MemoryMiB != 8192 {
		return result, errors.New("x64 TCG memory must be 1024, 2048, 3072, 4096, 6144 or 8192 MiB")
	}
	if c.IndependentWorker {
		if runtime.GOOS != "linux" {
			return result, errors.New("independent worker requires Linux")
		}
		if c.smpProbe || c.smpProbeSingleThread || c.NVMeBoot || c.extraNVMeProbe || c.q35PCIeProbe || c.smpFixedMSIX || c.smpQ35MSIProbe || c.MemoryMiB != 2048 {
			return result, errors.New("independent worker requires one vCPU, 2048 MiB and synthetic storage")
		}
		c.smpSharedRAM, c.smpSharedRAMIO, c.smpExternalMSI, c.smpDirectMSI, c.smpWorkerPump = true, true, true, true, true
	}
	if c.NVMeBoot {
		if ((c.smpProbe || c.smpSharedRAM) && !c.smpNVMeProbe) || c.extraNVMeProbe || len(c.extraNVMePCIACPI) != 0 || c.nvmeDirectProbe || c.nvmeRootProbe || c.q35PCIeProbe || c.q35SplitProbe || c.nvmeNoSyntheticProbe {
			return result, errors.New("NVMe boot requires one vCPU and no PCI test overrides")
		}
		c.extraNVMeProbe, c.q35PCIeProbe, c.nvmeDirectProbe = true, true, true
		c.q35SplitProbe = c.MemoryMiB >= 3072
		c.nvmeNoSyntheticProbe = true
		c.extraNVMePCIACPI = q35PCIRootTable
	}
	if c.smpQ35MSIProbe {
		if !c.smpExternalMSI || !c.smpFixedMSIX || !c.smpWorkerPump || c.NVMeBoot || c.extraNVMeProbe || c.q35PCIeProbe || c.MemoryMiB != 2048 {
			return result, errors.New("Q35 MSI probe requires the 2 GiB fixed MSI-X worker and synthetic storage")
		}
		c.q35PCIeProbe = true
	}
	if c.smpSharedRAM && ((!c.smpProbe && !c.IndependentWorker) || c.smpProbeSingleThread || c.MemoryMiB != 2048) {
		return result, errors.New("shared RAM probe requires two-vCPU multithreaded TCG and 2048 MiB")
	}
	if c.smpSharedRAMIO && !c.smpSharedRAM {
		return result, errors.New("shared RAM I/O probe requires the shared RAM probe")
	}
	if c.smpExternalMSI && (!c.smpSharedRAMIO || (c.q35PCIeProbe && !c.smpQ35MSIProbe)) {
		return result, errors.New("external MSI probe requires the shared RAM I/O probe")
	}
	if c.smpWorkerMemory && (!c.smpWorkerPump || !c.smpDirectMSI || c.MemoryMiB != 2048) {
		return result, errors.New("worker memory diagnostic requires the direct MSI worker and 2048 MiB")
	}
	if c.smpWorkerPump && !c.smpExternalMSI {
		return result, errors.New("worker pump probe requires the external MSI probe")
	}
	if c.smpDirectMSI && (!c.smpExternalMSI || !c.smpWorkerPump || c.smpFixedMSIX || c.smpQ35MSIProbe) {
		return result, errors.New("direct MSI probe requires the external MSI worker without MSI-X or Q35")
	}
	if c.smpFixedMSIX && !c.smpExternalMSI {
		return result, errors.New("fixed MSI-X probe requires the external MSI probe")
	}
	if c.nvmeNoSyntheticProbe && (!c.nvmeDirectProbe || !c.q35PCIeProbe || !c.extraNVMeProbe) {
		return result, errors.New("no-synthetic-disk probe requires direct Q35 NVMe")
	}
	if c.q35SplitProbe && (!c.q35PCIeProbe || (c.MemoryMiB != 3072 && c.MemoryMiB != 4096 && c.MemoryMiB != 6144 && c.MemoryMiB != 8192)) {
		return result, errors.New("Q35 split probe requires Q35 PCIe and 3072, 4096, 6144 or 8192 MiB")
	}
	if c.MemoryMiB >= 6144 && !c.q35SplitProbe {
		return result, errors.New("6144 and 8192 MiB require Q35 NVMe boot")
	}
	result.MemoryMiB = c.MemoryMiB
	if c.DiskSizeMiB < 0 || c.DiskSizeMiB > 1048576 {
		return result, errors.New("disk size must be between 0 and 1048576 MiB")
	}
	if c.ResourceDiskMiB < 0 || c.ResourceDiskMiB > 1048576 {
		return result, errors.New("resource disk must be between 0 and 1048576 MiB")
	}
	result.ResourceDiskMiB = c.ResourceDiskMiB
	var bundleFirmwareSHA256, bundlePluginSHA256, bundleQEMUSHA256 string
	if c.Bundle != "" {
		if ctx == nil {
			return result, errors.New("context is required")
		}
		if c.Firmware != "" || c.QEMU != "" || c.QEMUData != "" || c.Plugin != "" {
			return result, errors.New("bundle cannot be combined with explicit firmware, QEMU, data or plugin paths")
		}
		artifacts, err := resolveBundle(ctx, c.Bundle)
		if err != nil {
			return result, err
		}
		c.Firmware, c.QEMU, c.QEMUData, c.Plugin = artifacts.firmware, artifacts.qemu, artifacts.data, artifacts.plugin
		bundleFirmwareSHA256, bundlePluginSHA256, bundleQEMUSHA256 = artifacts.firmwareSHA256, artifacts.pluginSHA256, artifacts.qemuSHA256
	}
	if ctx == nil || c.Image == "" || c.Firmware == "" || c.QEMU == "" || c.QEMUData == "" || c.Plugin == "" || (c.ExpectSerial == "" && !c.VerifyProvisioning) || len(c.ExpectSerial) > 4096 || c.Serial == nil {
		return result, errors.New("image, firmware, QEMU, QEMU data, plugin and a serial marker or provisioning verification are required")
	}
	if c.VerifyProvisioning && !c.ProvisioningMedia {
		return result, errors.New("provisioning verification requires Azure OVF media")
	}
	if len(c.AssertCommands) > 0 && !c.VerifyProvisioning {
		return result, errors.New("guest assertions require provisioning verification")
	}
	if c.ExpectSerial == "" && (c.VerifyGuestNetwork || len(c.SerialSteps) > 0) {
		return result, errors.New("guest network and serial input checks require a serial marker")
	}
	if len(c.SerialSteps) > 16 {
		return result, errors.New("at most 16 serial steps are supported")
	}
	for _, step := range c.SerialSteps {
		if len(step.Trigger) == 0 || len(step.Input) == 0 || len(step.Trigger) > 4096 || len(step.Input) > 4096 {
			return result, errors.New("serial step trigger and input must be nonempty and at most 4096 bytes")
		}
	}
	qemu, err := filepath.Abs(c.QEMU)
	if err != nil {
		return result, err
	}
	data, err := filepath.Abs(c.QEMUData)
	if err != nil {
		return result, err
	}
	// The data directory is digested and passed to QEMU by the same path.
	if data, err = filepath.EvalSymlinks(data); err != nil {
		return result, fmt.Errorf("QEMU data directory: %w", err)
	}
	plugin, err := filepath.Abs(c.Plugin)
	if err != nil {
		return result, err
	}
	if strings.ContainsAny(plugin, ",\n\r") {
		return result, errors.New("plugin path cannot contain commas or newlines")
	}
	info, err := inspectSource(ctx, c)
	if err != nil {
		return result, err
	}
	result.SourceSHA256 = info.SHA256
	if err = c.checkSourceDigest(info, &result); err != nil {
		return result, err
	}
	firmwareFile, err := os.Open(c.Firmware)
	if err != nil {
		return result, err
	}
	firmware, readErr := io.ReadAll(io.LimitReader(firmwareFile, (8<<20)+1))
	err = errors.Join(readErr, firmwareFile.Close())
	if err != nil {
		return result, err
	}
	result.FirmwareSHA256, err = firmwareDigest(firmware, bundleFirmwareSHA256)
	if err != nil {
		return result, err
	}
	layout, err := synic.InspectMSVMX64Firmware(firmware)
	if err != nil {
		return result, err
	}
	bootstrap, err := synic.BuildMSVMX64PCBootstrap(layout, uint32(c.MemoryMiB))
	if c.q35PCIeProbe {
		if !c.smpQ35MSIProbe && (((c.MemoryMiB != 1024 && c.MemoryMiB != 2048) && !c.q35SplitProbe) || !c.extraNVMeProbe || len(c.extraNVMePCIACPI) == 0 || ((c.smpProbe || c.smpSharedRAM) && !c.smpNVMeProbe)) {
			return result, errors.New("Q35 PCIe probe requires a supported single-vCPU NVMe and PCI ACPI layout")
		}
		bootstrap, err = synic.BuildMSVMX64Q35ProbeBootstrap(layout, uint32(c.MemoryMiB))
	}
	if err != nil {
		return result, err
	}
	result.VMID, result.IdentitySource, err = c.vmID()
	if err != nil {
		return result, err
	}
	if c.rebootVMID != "" {
		result.VMID = c.rebootVMID
	}
	result.InstanceID = result.VMID
	vmID, err := vmbus.ParseGUID(result.VMID)
	if err != nil {
		return result, err
	}
	settings := synic.MSVMX64PCConfig{FirmwareSize: layout.ImageSize, MemoryMiB: uint32(c.MemoryMiB), SerialConsole: true, MTRRsInitialized: true, SystemSerial: result.VMID, ChassisAssetTag: azure.ChassisAssetTag}
	settings.Q35SplitRAM = c.q35SplitProbe
	if c.smpProbe {
		madt, buildErr := synic.BuildMSVMX64PCMADT(2)
		if buildErr != nil {
			return result, buildErr
		}
		settings.ProcessorCount = 2
		settings.ACPITables = [][]byte{madt}
	}
	if len(c.extraNVMePCIACPI) != 0 {
		if !c.extraNVMeProbe {
			return result, errors.New("test PCI ACPI table requires the NVMe probe")
		}
		settings.ACPITables = append(settings.ACPITables, c.extraNVMePCIACPI)
	}
	if c.q35PCIeProbe {
		if c.smpQ35MSIProbe {
			settings.ACPITables = append(settings.ACPITables, q35PCIRootTable, q35MSIReservation)
		}
		settings.ACPITables = append(settings.ACPITables, q35ProbeMCFG(), q35ECAMReservation)
		settings.PCIeApertures = []synic.MSVMPCIeAperture{{StartBus: 0, EndBus: 255, LowBase: 0xc0000000, LowLength: 0x3ec00000}}
	}
	settings.BIOSGUID = [16]byte(vmID)
	if _, err = rand.Read(settings.Entropy[:]); err != nil {
		return result, err
	}
	config, err := synic.BuildMSVMX64PCConfig(settings)
	if err != nil {
		return result, err
	}
	var signer ssh.Signer
	keys := append([]string(nil), c.PublicKeys...)
	if c.VerifyProvisioning {
		signer = c.rebootSigner
		if signer == nil {
			signer, _, err = verify.Key()
			if err != nil {
				return result, err
			}
		}
		keys = append(keys, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))))
		if c.AdminUser == "" {
			c.AdminUser = "pouf"
		}
	}
	service := c.rebootService
	if service == nil {
		service, err = azure.New(azure.Config{VMID: result.VMID, AdminUser: c.AdminUser, UserData: c.UserData, PublicKeys: keys}, c.metadataTrace, io.Discard)
		if err != nil {
			return result, err
		}
	}
	result.rebootService = service
	dir, err := os.MkdirTemp("", "pouf-msvm-x64-")
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	if strings.ContainsAny(dir, ",\n\r") {
		return result, errors.New("temporary path cannot contain commas or newlines")
	}
	executable, err := openQEMU(ctx, qemu, bundleQEMUSHA256)
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, executable.Close()) }()
	result.QEMUSHA256, result.QEMUExecutedFrom = executable.digest, executable.executedFrom()
	privatePlugin, err := preparePlugin(ctx, plugin, dir, bundlePluginSHA256)
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, privatePlugin.Close()) }()
	plugin, result.PluginSHA256, result.PluginCopy = privatePlugin.path, privatePlugin.digest, privatePlugin.location
	var sharedRAMPath string
	if c.smpSharedRAM {
		sharedRAMPath = filepath.Join(dir, "shared-ram")
		f, openErr := os.OpenFile(sharedRAMPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if openErr != nil {
			return result, fmt.Errorf("create shared RAM: %w", openErr)
		}
		if fileErr := errors.Join(f.Truncate(int64(c.MemoryMiB)<<20), f.Close()); fileErr != nil {
			return result, fmt.Errorf("prepare shared RAM: %w", fileErr)
		}
	}
	var opticalPath string
	if c.ProvisioningMedia {
		opticalPath, err = service.WriteMedia(ctx, dir)
		if err != nil {
			return result, err
		}
	}
	disk, err := storvsp.PrepareRawDisk(ctx, info, dir)
	if err != nil {
		return result, err
	}
	defer func() {
		check, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		verifyErr := disk.VerifySource(check)
		result.SourceUnchanged = verifyErr == nil
		var transferErr error
		if verifyErr == nil && errors.Is(err, errGuestReset) && c.rebootSnapshot != "" {
			transferErr = disk.Transfer(c.rebootSnapshot)
		} else if verifyErr == nil && err == nil && c.captureShutdownPath != "" && result.GuestPoweredOff && result.ShutdownAcknowledged {
			transferErr = disk.Transfer(c.captureShutdownPath)
		}
		closeErr := disk.Close()
		result.snapshotReady = c.rebootSnapshot != "" && errors.Is(err, errGuestReset) && verifyErr == nil && transferErr == nil && closeErr == nil
		result.shutdownSnapshotReady = c.captureShutdownPath != "" && err == nil && result.GuestPoweredOff && result.ShutdownAcknowledged && verifyErr == nil && transferErr == nil && closeErr == nil
		err = errors.Join(err, verifyErr, transferErr, closeErr)
	}()
	result.GuestDiskSizeBytes = info.VirtualSize
	if c.DiskSizeMiB != 0 {
		capacity := int64(c.DiskSizeMiB) << 20
		if err := disk.Grow(capacity); err != nil {
			return result, err
		}
		result.GuestDiskSizeBytes = capacity
	}
	lease, err := disk.LeasePath()
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, lease.Close()) }()
	// Inspect only the private raw copy; incomplete or unsupported layouts do
	// not affect the boot result or establish the guest kernel architecture.
	if f, openErr := os.Open(lease.Path()); openErr == nil {
		if st, statErr := f.Stat(); statErr == nil && efiFallbackMismatch(f, st.Size()) {
			warning := "An EFI system partition contains an ARM64 fallback loader but no x64 fallback loader; verify that this image supports x64 UEFI boot."
			result.GuestDiagnostics = append(result.GuestDiagnostics, warning)
			if c.Diagnostic != nil {
				c.Diagnostic(warning)
			}
		}
		_ = f.Close()
	}
	firmwareLease := lease
	if c.nvmeDirectProbe {
		if c.nvmeRootProbe || !c.extraNVMeProbe || len(c.extraNVMePCIACPI) == 0 {
			return result, errors.New("test direct NVMe boot requires the NVMe and PCI ACPI probes without a split root")
		}
		if !c.nvmeNoSyntheticProbe {
			// The source copy belongs exclusively to NVMe. A blank synthetic
			// disk supplies the existing no-resource VMBus topology.
			blank, blankErr := storvsp.NewEmptyRawDisk(dir, 4<<20)
			if blankErr != nil {
				return result, blankErr
			}
			defer func() { err = errors.Join(err, blank.Close()) }()
			firmwareLease, err = blank.LeasePath()
			if err != nil {
				return result, err
			}
			defer func() { err = errors.Join(err, firmwareLease.Close()) }()
		}
	}
	if !c.nvmeDirectProbe && !c.nvmeRootProbe {
		result.SyntheticOSDiskDiscardSupported = firmwareLease.DiscardSupported()
	}
	var nvmeRootLease *storvsp.RawPathLease
	if c.nvmeRootProbe {
		if !c.extraNVMeProbe || len(c.extraNVMePCIACPI) == 0 {
			return result, errors.New("test NVMe root requires the NVMe and PCI ACPI probes")
		}
		// The firmware loads the bootloader from the private StorVSP copy.
		// Keep the original partition GUID on a second private NVMe copy and
		// change partition 1's GUID only on the firmware copy, so a guest whose
		// kernel command line uses that PARTUUID selects the NVMe root.
		nvmeDisk, prepareErr := storvsp.PrepareRawDisk(ctx, info, dir)
		if prepareErr != nil {
			return result, prepareErr
		}
		defer func() { err = errors.Join(err, nvmeDisk.Close()) }()
		if c.DiskSizeMiB != 0 {
			if err := nvmeDisk.Grow(result.GuestDiskSizeBytes); err != nil {
				return result, err
			}
		}
		nvmeRootLease, err = nvmeDisk.LeasePath()
		if err != nil {
			return result, err
		}
		defer func() { err = errors.Join(err, nvmeRootLease.Close()) }()
		command := exec.CommandContext(ctx, "sgdisk", "--partition-guid=1:fe6a76c7-55ed-495a-84ec-58b7f30535a4", lease.Path())
		if output, commandErr := command.CombinedOutput(); commandErr != nil {
			return result, fmt.Errorf("prepare test firmware disk GUID: %w: %.512s", commandErr, output)
		}
	}
	var resourceLease *storvsp.RawPathLease
	if c.ResourceDiskMiB > 0 {
		resourceDisk := c.rebootResource
		if resourceDisk == nil {
			var resourceErr error
			resourceDisk, resourceErr = storvsp.NewEmptyRawDisk(dir, int64(c.ResourceDiskMiB)<<20)
			if resourceErr != nil {
				return result, resourceErr
			}
			defer func() { err = errors.Join(err, resourceDisk.Close()) }()
		}
		resourceLease, err = resourceDisk.LeasePath()
		if err != nil {
			return result, err
		}
		defer func() { err = errors.Join(err, resourceLease.Close()) }()
		result.ResourceDiskDiscardSupported = resourceLease.DiscardSupported()
	}
	write := func(name string, content []byte) (string, error) {
		path := filepath.Join(dir, name)
		return path, os.WriteFile(path, content, 0600)
	}
	bootstrapPath, err := write("bootstrap.raw", bootstrap)
	if err != nil {
		return result, err
	}
	firmwarePath, err := write("firmware.fd", firmware)
	if err != nil {
		return result, err
	}
	configPath, err := write("config.bin", config)
	if err != nil {
		return result, err
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	resetSeen := make(chan struct{})
	var externalMSI *externalMSIBridge
	var externalMSIArgs []string
	var externalMSIPath string
	if c.smpExternalMSI {
		var bridgeErr error
		var resetSignal <-chan struct{}
		if c.monitorReset {
			resetSignal = resetSeen
		}
		externalMSI, externalMSIArgs, externalMSIPath, bridgeErr = startExternalMSIBridge(runCtx, dir, cancel, c.smpFixedMSIX, c.smpQ35MSIProbe, c.smpDirectMSI, resetSignal)
		if bridgeErr != nil {
			return result, fmt.Errorf("start external MSI bridge: %w", bridgeErr)
		}
		defer externalMSI.Close()
	}
	var metadata http.Handler = service
	if c.metadataVersionObserver != nil {
		metadata = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			version := r.URL.Query().Get("api-version")
			if _, err := time.Parse("2006-01-02", version); err != nil || len(version) != 10 {
				version = "invalid or missing"
			}
			header := "other"
			switch {
			case len(r.Header.Values("Metadata")) == 0:
				header = "missing"
			case len(r.Header.Values("Metadata")) == 1 && r.Header.Get("Metadata") == "true":
				header = "true"
			case len(r.Header.Values("Metadata")) == 1 && r.Header.Get("Metadata") == "True":
				header = "True"
			}
			c.metadataVersionObserver(version, header)
			service.ServeHTTP(w, r)
		})
	}
	// The guest can still execute briefly after runCtx is cancelled while the
	// command is being stopped. Keep its network alive until cmd.Run has
	// reaped the process, or its callbacks can turn an expected stop into a
	// fatal transport error. Explicit Close below owns this separate lifetime.
	guestNetwork, err := network.New(context.WithoutCancel(runCtx), network.Config{SocketPath: filepath.Join(dir, "network.sock"), MetadataProvider: "azure", Metadata: metadata, WireServer: service.WireHandler(), HostPlugin: service.HostPluginHandler(), ObserveARP: c.arpObserver, ObserveICMPEcho: c.icmpObserver})
	if err != nil {
		return result, err
	}
	defer guestNetwork.Close()
	if c.guestDiagnostic != nil {
		done := make(chan struct{})
		go func() {
			defer close(done)
			c.guestDiagnostic(runCtx, guestNetwork.DialGuestSSH, signer)
		}()
		defer func() { cancel(); <-done }()
	}
	var shutdownStarted atomic.Bool
	networkDone := make(chan error, 1)
	go func() {
		select {
		case networkErr := <-guestNetwork.Errors():
			// A guest may close its virtual NIC while powering off. Preserve
			// the QMP monitor long enough to verify the terminal event.
			if c.monitorReset && (errors.Is(networkErr, io.EOF) || errors.Is(networkErr, syscall.ECONNRESET)) {
				// Let a terminating QEMU deliver its reset event before closing
				// the monitor; still bound a genuine network failure.
				timer := time.NewTimer(30 * time.Second)
				select {
				case <-resetSeen:
				case <-runCtx.Done():
				case <-timer.C:
					cancel()
				}
				timer.Stop()
			} else if !(c.VerifyShutdown && shutdownStarted.Load() && errors.Is(networkErr, io.EOF)) {
				cancel()
			}
			networkDone <- networkErr
		case <-runCtx.Done():
			networkDone <- nil
		}
	}()
	pluginOptions := fmt.Sprintf("%s,sec-entry=%#x,sec-fv=%#x,page=on,guest=on,firmware-hyperv=on,firmware-timer-probe=on,firmware-timer-expire=on,idle-pump=on,firmware-timer-deliver=on,firmware-continue=on,firmware-boot=on,firmware-guest=on,kvp=on,firmware-ram%d=on", plugin, layout.SECEntry, layout.BootFV, c.MemoryMiB)
	if !c.smpNoNetProbe {
		pluginOptions += ",net=on"
	}
	if !c.nvmeNoSyntheticProbe {
		pluginOptions += ",disk=on"
	}
	if c.q35SplitProbe {
		pluginOptions += ",firmware-q35-split=on"
	}
	if c.smpProbe {
		pluginOptions += ",smp-probe=on"
	}
	if c.smpSharedRAM {
		pluginOptions += ",shared-ram-probe=on"
	}
	if c.smpSharedRAMIO {
		pluginOptions += ",shared-ram-io=on"
	}
	if c.smpExternalMSI {
		pluginOptions += ",external-msi=on"
	}
	if c.smpWorkerPump {
		pluginOptions += ",worker-pump=on"
	}
	if c.smpWorkerMemory {
		pluginOptions += ",worker-memory=on"
	}
	if opticalPath != "" {
		pluginOptions += ",optical=on"
	}
	if resourceLease != nil {
		pluginOptions += ",resource=on"
	}
	if c.TimeSync {
		pluginOptions += ",timesync=on"
		result.TimeSyncConfigured = true
	}
	if c.ShutdownService || c.VerifyShutdown {
		pluginOptions += ",shutdown=on"
		result.ShutdownServiceConfigured = true
	}
	if c.VerifyShutdown {
		pluginOptions += ",shutdown-request=on"
	}
	if c.heartbeatDelayProbe {
		pluginOptions += ",heartbeat-delay=on"
	}
	if c.VerifyKVP {
		pluginOptions += ",kvp-probe=on"
	}
	machine := "pc,accel=tcg,vmport=off"
	if c.q35PCIeProbe {
		machine = "q35,accel=tcg,vmport=off"
	}
	cpuTopology := "1"
	if c.smpProbe {
		if c.q35PCIeProbe {
			machine = "q35,vmport=off"
		} else {
			machine = "pc,vmport=off"
		}
		cpuTopology = "2,sockets=1,cores=2,threads=1"
	}
	if c.smpSharedRAM {
		machine += ",memory-backend=poufshared"
	}
	if c.q35SplitProbe {
		machine += ",max-ram-below-4g=2G"
	} else if c.MemoryMiB >= 3072 {
		// Keep RAM below the firmware's 3 GiB PCI MMIO aperture.
		machine += ",max-ram-below-4g=3G"
	}
	// Digest the data directory as late as possible before QEMU reads it,
	// and fail the run if it differs once QEMU has exited.
	result.QEMUDataSHA256, result.QEMUDataEntries, err = digestQEMUData(ctx, data)
	if err != nil {
		return result, err
	}
	defer func() {
		check, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		checkErr := verifyQEMUArtifacts(check, executable, data, result.QEMUDataSHA256)
		result.QEMUUnchanged = checkErr == nil
		err = errors.Join(err, checkErr)
	}()
	args := []string{"-machine", machine, "-smp", cpuTopology, "-m", fmt.Sprint(c.MemoryMiB), "-cpu", "max,hypervisor=on,x2apic=off", "-L", data, "-display", "none", "-serial", "stdio", "-monitor", "none", "-nic", "none", "-no-reboot", "-drive", "file=" + bootstrapPath + ",if=floppy,format=raw", "-device", fmt.Sprintf("loader,file=%s,addr=%#x,force-raw=on", firmwarePath, layout.ImageBase), "-device", fmt.Sprintf("loader,file=%s,addr=%#x,force-raw=on", configPath, layout.ImageBase+layout.ImageSize+9*4096), "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04", "-plugin", pluginOptions, "-d", "plugin"}
	result.launchedAt = time.Now()
	args = append(args, c.rtcArgs(result.launchedAt)...)
	if c.q35PCIeProbe {
		// The serial-only Azure machine does not need QEMU's automatic VGA
		// and removable-media devices. The bootstrap floppy and serial ports
		// are supplied explicitly.
		args = append(args, "-nodefaults", "-vga", "none")
		// The MSVM ACPI tables advertise a second UART at 0x2f8. Give the
		// diagnostic machine a matching port with a sink backend.
		args = append(args, "-serial", "null")
	}
	if c.extraNVMeProbe {
		// The separate NVMe disk is either empty or a private source-image copy.
		// It probes PCI NVMe alongside VMBus without opening the source writable.
		path := ""
		if c.nvmeDirectProbe {
			path = lease.Path()
		} else if nvmeRootLease != nil {
			path = nvmeRootLease.Path()
		} else {
			path = filepath.Join(dir, "nvme-probe.raw")
			f, createErr := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
			if createErr != nil {
				return result, createErr
			}
			truncateErr := f.Truncate(4 << 20)
			closeErr := f.Close()
			if truncateErr != nil || closeErr != nil {
				return result, errors.Join(truncateErr, closeErr)
			}
		}
		file, marshalErr := json.Marshal(map[string]any{"driver": "file", "filename": path, "node-name": "pouf-nvme-file"})
		if marshalErr != nil {
			return result, marshalErr
		}
		nvmeDevice := "nvme,drive=pouf-nvme,serial=pouf-probe,model=MSFT NVMe Accelerator v1.0"
		if c.q35PCIeProbe {
			nvmeDevice += ",bus=pcie.0,addr=0x2"
		}
		args = append(args, "-blockdev", string(file), "-blockdev", `{"driver":"raw","file":"pouf-nvme-file","node-name":"pouf-nvme"}`,
			"-device", nvmeDevice)
		if c.nvmeRootProbe || c.nvmeDirectProbe || c.q35PCIeProbe {
			// Force the bootstrap floppy first; otherwise the PC BIOS can boot
			// the second disk directly and bypass MSVM/VMBus entirely.
			args = append(args, "-boot", "order=a")
		}
	}
	if c.smpSharedRAM {
		args = append(args, "-object", "memory-backend-file,id=poufshared,mem-path="+sharedRAMPath+",size=2048M,share=on")
	}
	if c.smpProbe {
		threading := "multi"
		if c.smpProbeSingleThread {
			threading = "single"
		}
		args = append(args, "-accel", "tcg,thread="+threading)
	}
	args = append(args, externalMSIArgs...)
	var qmpDone chan error
	var pmPowerOff atomic.Bool
	qemuExited := make(chan struct{})
	if c.VerifyShutdown || c.DiskSizeMiB != 0 || c.monitorReset {
		listener, listenErr := net.Listen("unix", filepath.Join(dir, "qmp.sock"))
		if listenErr != nil {
			return result, fmt.Errorf("QMP listen: %w", listenErr)
		}
		defer listener.Close()
		if c.VerifyShutdown && !c.monitorReset {
			args = append(args, "-no-shutdown")
		}
		args = append(args, "-qmp", "unix:qmp.sock,server=off")
		qmpDone = make(chan error, 1)
		go func() {
			stopListener := context.AfterFunc(runCtx, func() { _ = listener.Close() })
			defer stopListener()
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				qmpDone <- acceptErr
				cancel()
				return
			}
			defer conn.Close()
			stopConn := context.AfterFunc(runCtx, func() { _ = conn.Close() })
			defer stopConn()
			monitorErr := readShutdownQMP(conn)
			if errors.Is(monitorErr, errGuestReset) {
				close(resetSeen)
				// Bound a QEMU that emits reset but does not exit cleanly.
				go func() {
					timer := time.NewTimer(10 * time.Second)
					defer timer.Stop()
					select {
					case <-qemuExited:
					case <-runCtx.Done():
					case <-timer.C:
						cancel()
					}
				}()
			}
			if pmPowerOff.Load() && (errors.Is(monitorErr, net.ErrClosed) || errors.Is(monitorErr, io.EOF)) {
				monitorErr = errQMPStoppedForPM
			}
			qmpDone <- monitorErr
			if !c.monitorReset || !onlyGuestReset(monitorErr) {
				cancel()
			}
		}()
	}
	cmd := exec.CommandContext(runCtx, qemu, args...)
	attachQEMUFiles(cmd, executable, privatePlugin)
	cmd.Dir = dir
	cmd.Env = os.Environ()
	// The diagnostic plugin swaps page contents instead of installing mappings.
	// Reject GPADLs that alias those temporary overlays in either order.
	cmd.Env = append(cmd.Env, "POUF_REJECT_GPADL_OVERLAY_ALIASES=1")
	if c.nvmeNoSyntheticProbe {
		// The plugin must not inherit an unrelated synthetic boot-disk path
		// when this VM intentionally offers only the resource disk.
		filtered := cmd.Env[:0]
		for _, value := range cmd.Env {
			if !strings.HasPrefix(value, "POUF_BOOT_HYPERV_DISK=") && !strings.HasPrefix(value, "POUF_BOOT_HYPERV_DISK_DISCARD=") {
				filtered = append(filtered, value)
			}
		}
		cmd.Env = filtered
	}
	if c.smpSharedRAM {
		cmd.Env = append(cmd.Env, "POUF_MSVM_X64_SHARED_RAM_FILE="+sharedRAMPath)
	}
	if c.smpExternalMSI {
		cmd.Env = append(cmd.Env, "POUF_MSVM_X64_MSI_SOCKET="+externalMSIPath)
	}
	if c.smpWorkerMemory {
		cmd.Env = append(cmd.Env, "POUF_MSVM_X64_MEMORY_SOCKET="+filepath.Join(dir, "worker-memory.sock"))
	}
	if !c.nvmeNoSyntheticProbe {
		cmd.Env = append(cmd.Env, "POUF_BOOT_HYPERV_DISK="+firmwareLease.Path())
		rootDiscard := "0"
		if firmwareLease.DiscardSupported() {
			rootDiscard = "1"
		}
		cmd.Env = append(cmd.Env, "POUF_BOOT_HYPERV_DISK_DISCARD="+rootDiscard)
	}
	if resourceLease != nil {
		cmd.Env = append(cmd.Env, "POUF_BOOT_HYPERV_RESOURCE="+resourceLease.Path())
		resourceDiscard := "0"
		if resourceLease.DiscardSupported() {
			resourceDiscard = "1"
		}
		cmd.Env = append(cmd.Env, "POUF_BOOT_HYPERV_RESOURCE_DISCARD="+resourceDiscard)
	}
	if c.VerifyKVP {
		cmd.Env = append(cmd.Env, "POUF_BOOT_HYPERV_KVP_KEY=pouf-"+result.VMID, "POUF_BOOT_HYPERV_KVP_VALUE=pouf-kvp-probe")
	}
	if opticalPath != "" {
		cmd.Env = append(cmd.Env, "POUF_BOOT_HYPERV_OPTICAL="+opticalPath)
		result.ProvisioningMediaConfigured = true
	}
	var triggerErr chan error
	complete := cancel
	if c.VerifyShutdown {
		triggerErr = make(chan error, 1)
		complete = func() {
			shutdownStarted.Store(true)
			e := os.WriteFile(filepath.Join(dir, "shutdown.request"), nil, 0600)
			triggerErr <- e
			if e != nil {
				cancel()
			}
		}
	}
	gate := &completionGate{serial: c.ExpectSerial == "", requireKVP: c.VerifyKVP, requireNetwork: c.VerifyGuestNetwork, requireProvisioning: c.VerifyProvisioning, stop: complete}
	serialReady := make(chan struct{})
	matcher := &serialMatcher{output: c.Serial, marker: []byte(c.ExpectSerial), matched: c.ExpectSerial == "", stop: func() { gate.mark(true); close(serialReady) }, steps: append([]SerialStep(nil), c.SerialSteps...), trigger: make(chan struct{}, 1)}
	var provisioningDone chan provisioningOutcome
	provisioningJoined := false
	if c.VerifyProvisioning {
		identity, identityErr := azure.NewIdentity(result.VMID)
		if identityErr != nil {
			return result, identityErr
		}
		provisioningDone = make(chan provisioningOutcome, 1)
		defer func() {
			if !provisioningJoined {
				cancel()
				outcome := <-provisioningDone
				result.Provisioning = makeProvisioningResult(outcome.value, outcome.err, dir)
			}
		}()
		go func() {
			value, verifyErr := verify.Verify(runCtx, verify.Options{User: c.AdminUser, Signer: signer, PreviousSigner: c.previousSigner, PreviousInstanceID: c.previousVMID, ExpectedHostKeyFingerprint: c.rebootHostKey, Dial: guestNetwork.DialGuestSSH, Identity: identity, InstanceID: result.VMID, Directory: dir, Commands: append([]string(nil), c.AssertCommands...)})
			if verifyErr == nil {
				verifyErr = waitAzureProvisioning(runCtx, service.Snapshot, guestNetwork.Snapshot)
			}
			if verifyErr != nil {
				if c.monitorReset && resetInterrupted(verifyErr) {
					timer := time.NewTimer(30 * time.Second)
					select {
					case <-resetSeen:
					case <-runCtx.Done():
					case <-timer.C:
						cancel()
					}
					timer.Stop()
				} else {
					cancel()
				}
			} else {
				gate.markProvisioning()
			}
			provisioningDone <- provisioningOutcome{value: value, err: verifyErr}
		}()
	}
	var networkProbeDone chan error
	if c.VerifyGuestNetwork {
		networkProbeDone = make(chan error, 1)
		go func() {
			select {
			case <-serialReady:
				probeErr := guestNetwork.WaitGuest(runCtx)
				if probeErr == nil {
					gate.markNetwork()
				}
				networkProbeDone <- probeErr
			case <-runCtx.Done():
				networkProbeDone <- runCtx.Err()
			}
		}()
	}
	log := boundedLog{onProbeDone: func() { gate.mark(false) }, onPluginFailure: cancel}
	if c.VerifyShutdown {
		log.onPMPowerOff = func() { pmPowerOff.Store(true); cancel() }
	}
	cmd.Stdout, cmd.Stderr = matcher, &log
	var inputDone chan error
	if len(c.SerialSteps) != 0 {
		input, pipeErr := cmd.StdinPipe()
		if pipeErr != nil {
			return result, pipeErr
		}
		defer input.Close()
		inputDone = make(chan error, 1)
		go func() {
			for range c.SerialSteps {
				select {
				case <-runCtx.Done():
					inputDone <- nil
					return
				case <-matcher.trigger:
					if sendErr := matcher.sendStep(input); sendErr != nil {
						inputDone <- sendErr
						cancel()
						return
					}
				}
			}
			inputDone <- nil
		}()
	}
	if c.smpWorkerMemory {
		var memoryReset <-chan struct{}
		if c.monitorReset {
			memoryReset = resetSeen
		}
		if err := externalMSI.startWorkerMemory(runCtx, filepath.Join(dir, "worker-memory.sock"), cancel, qemuExited, memoryReset); err != nil {
			return result, fmt.Errorf("start worker memory bridge: %w", err)
		}
	}
	runErr := runQEMU(cmd)
	close(qemuExited)
	var qmpErr error
	qmpJoined := false
	if c.monitorReset && qmpDone != nil {
		// QEMU has exited. Drain its terminal event before cancel closes QMP.
		select {
		case qmpErr = <-qmpDone:
			qmpJoined = true
		case <-time.After(2 * time.Second):
		case <-ctx.Done():
		}
	}
	cancel()
	// QEMU can issue a final interrupt after runner cancellation. Keep the
	// private bridge alive until the process has actually been reaped.
	if externalMSI != nil {
		externalMSI.Close()
	}
	var provisioningErr error
	if provisioningDone != nil {
		outcome := <-provisioningDone
		provisioningJoined = true
		provisioningErr = outcome.err
		result.Provisioning = makeProvisioningResult(outcome.value, outcome.err, dir)
	}
	if networkProbeDone != nil {
		result.GuestNetworkVerified = <-networkProbeDone == nil
	}
	if qmpDone != nil && !qmpJoined {
		qmpErr = <-qmpDone
	}
	var requestErr error
	if triggerErr != nil && gate.didStop() {
		requestErr = <-triggerErr
	}
	// Keep the network available until QEMU has terminated. Joining the
	// workers makes an already-reported error observable even if the marker
	// and the network fault raced.
	guestNetwork.Close()
	networkErr := <-networkDone
	if networkErr == nil {
		select {
		case networkErr = <-guestNetwork.Errors():
		default:
		}
	}
	var inputErr error
	if inputDone != nil {
		inputErr = <-inputDone
	}
	result.SerialMatched = c.ExpectSerial != "" && matcher.matched
	result.SerialStepsSent = matcher.current
	result.Network = guestNetwork.Snapshot()
	result.Fabric = service.Snapshot()
	result.sharedRAMAtomicsSeen = log.sharedRAMAtomics.found
	result.sharedRAMIOSeen = log.sharedRAMIO.found
	result.workerPumpSeen = log.workerPump.found
	if externalMSI != nil {
		result.externalMSIDeliveries = externalMSI.Delivered()
		result.workerMemoryWrites = externalMSI.MemoryWrites()
		if c.IndependentWorker {
			result.ExternalInterruptWrites = result.externalMSIDeliveries
		}
		result.externalMSIRoutes = externalMSI.Routes()
	}
	result.bspHaltBypassSeen = log.bspHaltBypass.found
	result.bspHaltPollSeen = log.bspHaltPoll.found
	result.apIdlePumpSeen = log.apIdlePump.found
	result.apWakeSeen = log.apWake.found
	result.KVPNegotiated = log.kvpNegotiated
	result.KVPSetDeleteAcknowledged = log.kvpProbeDone
	result.TimeSyncReply = log.timeSyncReply.found
	result.HeartbeatRepliesObserved = log.heartbeat.count
	if log.heartbeat.count > 1 {
		result.HeartbeatSpanMillis = (log.heartbeat.last - log.heartbeat.first) / 1000000
	}
	result.ShutdownServiceNegotiated = log.shutdownNegotiated.found
	result.ShutdownAcknowledged = log.shutdownAcknowledged.found
	pmStopped := errors.Is(qmpErr, errQMPStoppedForPM)
	result.GuestRebootRequested = errors.Is(qmpErr, errGuestReset)
	result.GuestPoweredOff = c.VerifyShutdown && (qmpErr == nil || pmStopped) && gate.didStop() && requestErr == nil
	if result.GuestPoweredOff {
		result.PowerOffSource = "qmp-guest-shutdown"
		if pmStopped {
			result.PowerOffSource = "hyperv-pm-s5"
		}
	}
	if c.VerifyShutdown && result.GuestPoweredOff && result.ShutdownAcknowledged && expectedNetworkEOF(networkErr, guestNetwork.FirstErrorTime(), gate.stopTime()) {
		networkErr = nil
	}
	// Once the completion gate has stopped QEMU, its socket can close before
	// the network workers are joined. EOF and a peer reset observed after the
	// stop are expected process exits; other failures remain reportable.
	if !c.VerifyShutdown && expectedNetworkStopError(networkErr, guestNetwork.FirstErrorTime(), gate.stopTime()) {
		networkErr = nil
	}
	result.NetVSPOpens, result.NetVSPCloses, result.NetVSPReopens = log.netLifecycle.opens, log.netLifecycle.closes, log.netLifecycle.reopens
	result.highRAMRead, result.highRAMWrite = log.highRAMRead.found, log.highRAMWrite.found
	result.ResourceDiskOpened, result.ResourceDiskWritten = log.resourceDiskOpen.found, log.resourceDiskWrite.found
	result.ResourceDiskDiscarded = log.resourceDiskDiscard.found
	result.SyntheticOSDiskDiscarded = result.SyntheticOSDiskDiscardSupported && log.syntheticDiskDiscard.found
	result.idleARPProbeSeen = log.idleARPProbe.found
	result.heartbeatDelaySeen, result.heartbeatTimeoutSeen, result.heartbeatRecoverySeen = log.heartbeatDelay.found, log.heartbeatTimeout.found, log.heartbeatRecovery.found
	if ctx.Err() != nil {
		if output := log.diagnostic(); output != "" {
			return result, fmt.Errorf("%w; QEMU output: %s", ctx.Err(), output)
		}
		return result, ctx.Err()
	}
	if result.GuestRebootRequested {
		if c.monitorReset {
			if externalMSI != nil && externalMSI.Err() != nil {
				return result, fmt.Errorf("external MSI bridge during guest reset: %w", externalMSI.Err())
			}
			if c.smpWorkerMemory && result.workerMemoryWrites == 0 {
				return result, errors.New("guest reset could not be safely continued: no mediated worker writes were observed")
			}
			if c.IndependentWorker && (!result.workerPumpSeen || !result.sharedRAMAtomicsSeen || !result.sharedRAMIOSeen || result.ExternalInterruptWrites == 0) {
				return result, errors.New("guest reset could not be safely continued: independent VMBus worker or interrupt delivery was not observed")
			}
			if !onlyGuestReset(qmpErr) || runErr != nil || log.pluginFailed || matcher.writeErr != nil || inputErr != nil ||
				(provisioningErr != nil && !resetInterrupted(provisioningErr)) ||
				(networkErr != nil && !errors.Is(networkErr, io.EOF) && !errors.Is(networkErr, syscall.ECONNRESET)) {
				return result, fmt.Errorf("guest reset could not be safely continued: QMP=%v QEMU=%v plugin_failed=%t serial=%v input=%v provisioning=%v network=%v", qmpErr, runErr, log.pluginFailed, matcher.writeErr, inputErr, provisioningErr, networkErr)
			}
		}
		return result, errGuestReset
	}
	if (c.DiskSizeMiB != 0 || c.monitorReset) && !c.VerifyShutdown && qmpErr != nil &&
		!(gate.didStop() && (errors.Is(qmpErr, net.ErrClosed) || errors.Is(qmpErr, io.EOF))) {
		if provisioningErr != nil && !resetInterrupted(provisioningErr) {
			return result, fmt.Errorf("Azure provisioning verification: %w", provisioningErr)
		}
		return result, fmt.Errorf("guest reset monitor: %w", qmpErr)
	}
	if log.pluginFailed {
		return result, fmt.Errorf("MSVM x64 VMBus plugin reported a failure: %s; QEMU output: %s", strings.TrimSpace(string(log.pluginFailureLine)), log.diagnostic())
	}
	if externalMSI != nil && externalMSI.Err() != nil {
		return result, fmt.Errorf("external MSI bridge: %w; QEMU output: %s", externalMSI.Err(), log.diagnostic())
	}
	if c.VerifyShutdown && qmpErr != nil && !pmStopped && errors.Is(networkErr, io.EOF) {
		return result, fmt.Errorf("guest shutdown monitor: %w; QEMU exit: %v; QEMU output: %s", qmpErr, runErr, log.diagnostic())
	}
	if networkErr != nil {
		return result, fmt.Errorf("MSVM x64 guest network: %w; QEMU exit: %v; QEMU output: %s", networkErr, runErr, log.diagnostic())
	}
	if inputErr != nil {
		return result, fmt.Errorf("serial input: %w", inputErr)
	}
	if provisioningErr != nil {
		return result, fmt.Errorf("Azure provisioning verification: %w", provisioningErr)
	}
	if requestErr != nil {
		return result, fmt.Errorf("request guest shutdown: %w", requestErr)
	}
	if c.VerifyShutdown && qmpErr != nil && !pmStopped {
		return result, fmt.Errorf("guest shutdown monitor: %w; QEMU exit: %v; QEMU output: %s", qmpErr, runErr, log.diagnostic())
	}
	if matcher.writeErr != nil {
		return result, fmt.Errorf("serial output: %w", matcher.writeErr)
	}
	if !expectedQEMUExit(runErr, gate.didStop()) {
		return result, fmt.Errorf("MSVM x64 QEMU exited abnormally: %w; QEMU output: %s", runErr, log.diagnostic())
	}
	if c.IndependentWorker && (!result.workerPumpSeen || !result.sharedRAMAtomicsSeen || !result.sharedRAMIOSeen || result.ExternalInterruptWrites == 0) {
		return result, fmt.Errorf("independent VMBus worker or interrupt delivery was not observed; QEMU output: %s", log.diagnostic())
	}
	if c.ExpectSerial != "" && !matcher.matched {
		return result, fmt.Errorf("MSVM x64 guest did not reach serial marker: %v; QEMU output: %s", runErr, log.diagnostic())
	}
	if c.VerifyGuestNetwork && !result.GuestNetworkVerified {
		return result, errors.New("guest did not return an ICMP echo after the serial marker; it may be unreachable or block ICMP")
	}
	if c.VerifyKVP && !log.kvpProbeDone {
		return result, fmt.Errorf("MSVM x64 guest did not acknowledge KVP set and delete: %v; QEMU output: %s", runErr, log.diagnostic())
	}
	if c.VerifyShutdown && (!result.GuestPoweredOff || !result.ShutdownAcknowledged) {
		return result, fmt.Errorf("guest shutdown was not acknowledged and observed; QEMU output: %s", log.diagnostic())
	}
	return result, nil
}

// q35ProbeMCFG describes Q35's SeaBIOS-initialized 256 MiB ECAM window.
// This test-only table must not be used for a differently configured machine.
func q35ProbeMCFG() []byte {
	table := make([]byte, 60)
	copy(table, "MCFG")
	binary.LittleEndian.PutUint32(table[4:], uint32(len(table)))
	table[8] = 1
	copy(table[10:], "POUF  ")
	copy(table[16:], "Q35PROBE")
	binary.LittleEndian.PutUint32(table[24:], 1)
	copy(table[28:], "PUFY")
	binary.LittleEndian.PutUint32(table[32:], 1)
	binary.LittleEndian.PutUint64(table[44:], 0xb0000000)
	table[55] = 255
	var sum byte
	for _, b := range table {
		sum += b
	}
	table[9] = -sum
	return table
}
