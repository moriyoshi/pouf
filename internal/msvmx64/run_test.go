// SPDX-License-Identifier: MIT OR Apache-2.0

package msvmx64

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"pouf/internal/verify"
)

func TestOnlyGuestReset(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{errGuestReset, true},
		{errors.Join(errGuestReset, nil), true},
		{errors.Join(errGuestReset, errors.New("cleanup failed")), false},
		{fmt.Errorf("other error: %w", errGuestReset), false},
		{nil, false},
	} {
		if got := onlyGuestReset(tc.err); got != tc.want {
			t.Fatalf("onlyGuestReset(%v) = %t, want %t", tc.err, got, tc.want)
		}
	}
}

func TestResetInterrupted(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{context.Canceled, true},
		{fmt.Errorf("connection: %w", io.EOF), true},
		{syscall.ECONNRESET, true},
		{context.DeadlineExceeded, false},
		{verify.ErrHostKeyChanged, false},
		{errors.New("guest assertion failed"), false},
	} {
		if got := resetInterrupted(tc.err); got != tc.want {
			t.Fatalf("resetInterrupted(%v) = %t, want %t", tc.err, got, tc.want)
		}
	}
}

func TestQ35ECAMReservation(t *testing.T) {
	table := q35ECAMReservation
	if len(table) < 36 || string(table[:4]) != "SSDT" || binary.LittleEndian.Uint32(table[4:]) != uint32(len(table)) {
		t.Fatal("invalid ECAM reservation table header")
	}
	var checksum byte
	for _, b := range table {
		checksum += b
	}
	if checksum != 0 || !bytes.Contains(table, []byte{0x41, 0xd0, 0x0c, 0x02}) {
		t.Fatal("invalid table checksum or missing PNP0C02 ID")
	}
	resource := bytes.Index(table, []byte{0x86, 0x09, 0x00, 0x01})
	if resource < 0 || len(table)-resource < 12 {
		t.Fatal("missing fixed memory resource")
	}
	base := binary.LittleEndian.Uint32(table[resource+4:])
	length := binary.LittleEndian.Uint32(table[resource+8:])
	mcfg := q35ProbeMCFG()
	if uint64(base) != binary.LittleEndian.Uint64(mcfg[44:]) || length != 0x10000000 || mcfg[54] != 0 || mcfg[55] != 255 {
		t.Fatalf("ECAM reservation does not match MCFG: base=%#x length=%#x", base, length)
	}
	if compiler := os.Getenv("POUF_TEST_IASL"); compiler != "" {
		prefix := filepath.Join(t.TempDir(), "ecam")
		output, err := exec.Command(compiler, "-p", prefix, "testdata/q35_ecam_reservation.asl").CombinedOutput()
		if err != nil {
			t.Fatalf("compile ECAM reservation: %v: %s", err, output)
		}
		actual, err := os.ReadFile(prefix + ".aml")
		if err != nil || !bytes.Equal(actual, table) {
			t.Fatalf("ECAM reservation differs from source: %v", err)
		}
	}
}

func TestQ35MSIReservation(t *testing.T) {
	table := q35MSIReservation
	if len(table) < 36 || string(table[:4]) != "SSDT" || binary.LittleEndian.Uint32(table[4:]) != uint32(len(table)) {
		t.Fatal("invalid MSI reservation table header")
	}
	var checksum byte
	for _, b := range table {
		checksum += b
	}
	resource := bytes.Index(table, []byte{0x86, 0x09, 0x00, 0x01})
	if checksum != 0 || !bytes.Contains(table, []byte{0x41, 0xd0, 0x0c, 0x02}) || resource < 0 || len(table)-resource < 12 {
		t.Fatal("invalid MSI motherboard resource")
	}
	base := binary.LittleEndian.Uint32(table[resource+4:])
	length := binary.LittleEndian.Uint32(table[resource+8:])
	if base != privateMSIXBAR || length != privateMSIXBARSize {
		t.Fatalf("MSI resource mismatch: base=%#x length=%#x", base, length)
	}
	if compiler := os.Getenv("POUF_TEST_IASL"); compiler != "" {
		prefix := filepath.Join(t.TempDir(), "msi")
		output, err := exec.Command(compiler, "-p", prefix, "testdata/q35_msi_reservation.asl").CombinedOutput()
		if err != nil {
			t.Fatalf("compile MSI reservation: %v: %s", err, output)
		}
		actual, err := os.ReadFile(prefix + ".aml")
		if err != nil || !bytes.Equal(actual, table) {
			t.Fatalf("MSI reservation differs from source: %v", err)
		}
	}
}

type failedWriter struct{}

func (failedWriter) Write(p []byte) (int, error) { return len(p), errors.New("serial failure") }

type blockedInput struct{ entered, release chan struct{} }

func TestNVMeBootConfiguration(t *testing.T) {
	result, err := Run(context.Background(), Config{NVMeBoot: true})
	if err == nil || !result.NVMeBoot || result.MemoryMiB != 2048 || !strings.Contains(err.Error(), "image, firmware") {
		t.Fatalf("NVMe defaults: %+v: %v", result, err)
	}
	for _, c := range []Config{
		{NVMeBoot: true, smpProbe: true},
		{NVMeBoot: true, extraNVMeProbe: true},
		{NVMeBoot: true, extraNVMePCIACPI: []byte{1}},
		{NVMeBoot: true, nvmeNoSyntheticProbe: true},
	} {
		if _, err := Run(context.Background(), c); err == nil || !strings.Contains(err.Error(), "NVMe boot requires") {
			t.Fatalf("invalid NVMe configuration accepted: %+v: %v", c, err)
		}
	}
	for _, c := range []Config{
		{smpNVMeProbe: true},
		{NVMeBoot: true, smpNVMeProbe: true},
		{NVMeBoot: true, smpProbe: true, smpNVMeProbe: true},
	} {
		if _, err := Run(context.Background(), c); err == nil || !strings.Contains(err.Error(), "SMP NVMe control requires") {
			t.Fatalf("incomplete SMP NVMe control accepted: %+v: %v", c, err)
		}
	}
	result, err = Run(context.Background(), Config{NVMeBoot: true, smpProbe: true, smpSharedRAM: true, smpNVMeProbe: true})
	if err == nil || result.CPUs != 2 || !strings.Contains(err.Error(), "image, firmware") {
		t.Fatalf("SMP NVMe control rejected before artifact validation: %+v: %v", result, err)
	}
	if _, err := Run(context.Background(), Config{smpNoNetProbe: true}); err == nil || !strings.Contains(err.Error(), "SMP no-network control requires") {
		t.Fatalf("no-network control accepted without SMP NVMe: %v", err)
	}
	result, err = Run(context.Background(), Config{NVMeBoot: true, MemoryMiB: 1024})
	if err == nil || !result.NVMeBoot || result.MemoryMiB != 1024 || !strings.Contains(err.Error(), "image, firmware") {
		t.Fatalf("NVMe 1 GiB configuration: %+v: %v", result, err)
	}
	for _, memory := range []int{3072, 4096, 6144, 8192} {
		result, err = Run(context.Background(), Config{NVMeBoot: true, MemoryMiB: memory})
		if err == nil || !result.NVMeBoot || result.MemoryMiB != memory || !strings.Contains(err.Error(), "image, firmware") {
			t.Fatalf("NVMe %d MiB configuration: %+v: %v", memory, result, err)
		}
	}
	for _, memory := range []int{6144, 8192} {
		if _, err := Run(context.Background(), Config{MemoryMiB: memory}); err == nil || !strings.Contains(err.Error(), "require Q35 NVMe") {
			t.Fatalf("accepted %d MiB without the Q35 layout: %v", memory, err)
		}
	}
	result, err = Run(context.Background(), Config{NVMeBoot: true, ResourceDiskMiB: 256})
	if err == nil || !result.NVMeBoot || result.MemoryMiB != 2048 || result.ResourceDiskMiB != 256 || !strings.Contains(err.Error(), "image, firmware") {
		t.Fatalf("NVMe resource defaults: %+v: %v", result, err)
	}
	if _, err := Run(context.Background(), Config{nvmeNoSyntheticProbe: true}); err == nil || !strings.Contains(err.Error(), "no-synthetic-disk probe requires") {
		t.Fatalf("accepted a no-disk probe without direct NVMe: %v", err)
	}
}

func (w *blockedInput) Write(p []byte) (int, error) {
	close(w.entered)
	<-w.release
	return len(p), nil
}

func TestSerialMatcherAcrossWrites(t *testing.T) {
	var output bytes.Buffer
	stopped := 0
	m := serialMatcher{output: &output, marker: []byte("login:"), stop: func() { stopped++ }}
	for _, part := range []string{"boot lo", "gi", "n: ready", " more"} {
		if _, err := m.Write([]byte(part)); err != nil {
			t.Fatal(err)
		}
	}
	if !m.matched || stopped != 1 || output.String() != "boot login: ready more" {
		t.Fatalf("serial output=%q matched=%v stops=%d", output.String(), m.matched, stopped)
	}
}

func TestSerialMatcherRecordsOutputFailure(t *testing.T) {
	m := serialMatcher{output: failedWriter{}, marker: []byte("login:"), stop: func() {}}
	if _, err := m.Write([]byte("login:")); err == nil || m.writeErr == nil {
		t.Fatal("serial output error was lost")
	}
}

func TestSerialStepsRequireFreshOutput(t *testing.T) {
	stopped := 0
	m := serialMatcher{output: &bytes.Buffer{}, marker: []byte("READY"), stop: func() { stopped++ }, trigger: make(chan struct{}, 1), steps: []SerialStep{{"login:", "root\r"}, {"# ", "go\r"}}}
	_, _ = m.Write([]byte("READY old login"))
	_, _ = m.Write([]byte(":"))
	select {
	case <-m.trigger:
	default:
		t.Fatal("split login prompt missed")
	}
	var input bytes.Buffer
	if err := m.sendStep(&input); err != nil {
		t.Fatal(err)
	}
	if m.matched || stopped != 0 {
		t.Fatal("stale marker matched after first input")
	}
	_, _ = m.Write([]byte("old READY # "))
	select {
	case <-m.trigger:
	default:
		t.Fatal("shell prompt missed")
	}
	if err := m.sendStep(&input); err != nil {
		t.Fatal(err)
	}
	if m.matched || stopped != 0 {
		t.Fatal("stale marker matched after last input")
	}
	_, _ = m.Write([]byte("RE"))
	_, _ = m.Write([]byte("ADY"))
	if !m.matched || stopped != 1 || input.String() != "root\rgo\r" {
		t.Fatalf("inputs=%q matched=%v stops=%d", input.String(), m.matched, stopped)
	}
}

func TestSerialStepInputErrorDoesNotArmMarker(t *testing.T) {
	m := serialMatcher{output: &bytes.Buffer{}, marker: []byte("READY"), stop: func() {}, trigger: make(chan struct{}, 1), steps: []SerialStep{{"login:", "root\r"}}}
	_, _ = m.Write([]byte("login:"))
	<-m.trigger
	if err := m.sendStep(failedWriter{}); err == nil {
		t.Fatal("failed input accepted")
	}
	_, _ = m.Write([]byte("READY"))
	if m.matched || m.current != 0 {
		t.Fatal("failed input armed the final marker")
	}
}

func TestSerialResponseDuringInputIsNotLost(t *testing.T) {
	matched := make(chan struct{})
	m := serialMatcher{output: &bytes.Buffer{}, marker: []byte("READY"), stop: func() { close(matched) }, trigger: make(chan struct{}, 1), steps: []SerialStep{{"login:", "go\r"}}}
	_, _ = m.Write([]byte("login:"))
	<-m.trigger
	w := &blockedInput{entered: make(chan struct{}), release: make(chan struct{})}
	sent := make(chan error, 1)
	go func() { sent <- m.sendStep(w) }()
	<-w.entered
	output := make(chan error, 1)
	go func() { _, err := m.Write([]byte("READY")); output <- err }()
	close(w.release)
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	if err := <-output; err != nil {
		t.Fatal(err)
	}
	select {
	case <-matched:
	default:
		t.Fatal("concurrent guest response lost")
	}
}

func TestRunRejectsIncompleteConfig(t *testing.T) {
	if _, err := Run(context.Background(), Config{}); err == nil {
		t.Fatal("accepted empty config")
	}
}

func TestRunRejectsUnsupportedMemory(t *testing.T) {
	_, err := Run(context.Background(), Config{MemoryMiB: 1536})
	if err == nil || !strings.Contains(err.Error(), "memory") {
		t.Fatalf("unsupported memory accepted: %v", err)
	}
}

func TestRunRejectsUnsupportedSharedRAMProbe(t *testing.T) {
	resultWorker, errWorker := Run(context.Background(), Config{IndependentWorker: true})
	if !strings.Contains(resultWorker.SharedRAMCoherencyWarning, "stale translated instructions") {
		t.Fatalf("missing shared RAM coherency warning: %+v", resultWorker)
	}
	normal, _ := Run(context.Background(), Config{})
	if normal.SharedRAMCoherencyWarning != "" {
		t.Fatalf("unexpected shared RAM warning: %+v", normal)
	}
	withWarning, err := json.Marshal(resultWorker)
	if err != nil || !bytes.Contains(withWarning, []byte(`"shared_ram_coherency_warning"`)) {
		t.Fatalf("worker warning missing from JSON: %s: %v", withWarning, err)
	}
	withoutWarning, err := json.Marshal(normal)
	if err != nil || bytes.Contains(withoutWarning, []byte(`"shared_ram_coherency_warning"`)) {
		t.Fatalf("unexpected warning in normal JSON: %s: %v", withoutWarning, err)
	}
	if runtime.GOOS != "linux" {
		if errWorker == nil || !strings.Contains(errWorker.Error(), "independent worker requires Linux") {
			t.Fatalf("unsupported worker platform: %v", errWorker)
		}
	} else {
		if errWorker == nil || !strings.Contains(errWorker.Error(), "image, firmware") || !resultWorker.IndependentWorker || resultWorker.MemoryMiB != 2048 {
			t.Fatalf("independent worker defaults: %+v: %v", resultWorker, errWorker)
		}
		for _, cfg := range []Config{
			{IndependentWorker: true, MemoryMiB: 1024},
			{IndependentWorker: true, NVMeBoot: true},
			{IndependentWorker: true, smpProbe: true},
		} {
			if _, err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "independent worker requires") {
				t.Fatalf("accepted incompatible worker config: %+v: %v", cfg, err)
			}
		}
	}
	if _, err := Run(context.Background(), Config{smpDirectMSI: true}); err == nil || !strings.Contains(err.Error(), "direct MSI probe requires") {
		t.Fatalf("direct MSI without worker accepted: %v", err)
	}
	if _, err := Run(context.Background(), Config{MemoryMiB: 2048, smpProbe: true, smpSharedRAM: true, smpSharedRAMIO: true, smpExternalMSI: true, smpWorkerPump: true, smpFixedMSIX: true, smpDirectMSI: true}); err == nil || !strings.Contains(err.Error(), "direct MSI probe requires") {
		t.Fatalf("direct MSI with MSI-X accepted: %v", err)
	}
	if _, err := Run(context.Background(), Config{smpQ35MSIProbe: true, MemoryMiB: 2048}); err == nil || !strings.Contains(err.Error(), "Q35 MSI probe requires") {
		t.Fatalf("Q35 MSI probe without fixed worker accepted: %v", err)
	}
	result, err := Run(context.Background(), Config{MemoryMiB: 2048, smpProbe: true, smpSharedRAM: true, smpSharedRAMIO: true, smpExternalMSI: true, smpFixedMSIX: true, smpWorkerPump: true, smpQ35MSIProbe: true})
	if err == nil || result.CPUs != 2 || !strings.Contains(err.Error(), "image, firmware") {
		t.Fatalf("valid Q35 MSI probe rejected before artifact validation: %+v: %v", result, err)
	}
	if _, err := Run(context.Background(), Config{smpFixedMSIX: true}); err == nil || !strings.Contains(err.Error(), "fixed MSI-X probe requires") {
		t.Fatalf("fixed MSI-X without external MSI accepted: %v", err)
	}
	if _, err := Run(context.Background(), Config{smpWorkerPump: true}); err == nil || !strings.Contains(err.Error(), "worker pump probe requires") {
		t.Fatalf("worker pump without external MSI accepted: %v", err)
	}
	if _, err := Run(context.Background(), Config{smpExternalMSI: true}); err == nil || !strings.Contains(err.Error(), "external MSI probe requires") {
		t.Fatalf("external MSI without shared RAM I/O accepted: %v", err)
	}
	if _, err := Run(context.Background(), Config{smpSharedRAMIO: true}); err == nil || !strings.Contains(err.Error(), "shared RAM I/O probe requires") {
		t.Fatalf("direct shared RAM I/O without shared RAM accepted: %v", err)
	}
	for _, cfg := range []Config{
		{smpSharedRAM: true, MemoryMiB: 2048},
		{smpSharedRAM: true, smpProbe: true, smpProbeSingleThread: true, MemoryMiB: 2048},
		{smpSharedRAM: true, smpProbe: true, MemoryMiB: 1024},
		{smpSharedRAM: true, smpProbe: true, MemoryMiB: 4096},
	} {
		if _, err := Run(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "shared RAM probe") {
			t.Fatalf("unsupported shared RAM config accepted: %+v: %v", cfg, err)
		}
	}
}

func TestRunRejectsInvalidResourceDiskSize(t *testing.T) {
	for _, size := range []int{-1, 1048577} {
		if _, err := Run(context.Background(), Config{ResourceDiskMiB: size}); err == nil || !strings.Contains(err.Error(), "resource disk") {
			t.Fatalf("resource disk size %d accepted: %v", size, err)
		}
	}
}

func TestProvisioningConfiguration(t *testing.T) {
	base := Config{Image: "disk", Firmware: "firmware", QEMU: "qemu", QEMUData: "data", Plugin: "plugin", Serial: &bytes.Buffer{}, VerifyProvisioning: true}
	if _, err := Run(context.Background(), base); err == nil || !strings.Contains(err.Error(), "OVF media") {
		t.Fatalf("provisioning without media accepted: %v", err)
	}
	base.ProvisioningMedia = true
	base.VerifyGuestNetwork = true
	if _, err := Run(context.Background(), base); err == nil || !strings.Contains(err.Error(), "serial marker") {
		t.Fatalf("network check without marker accepted: %v", err)
	}
	base.VerifyGuestNetwork, base.VerifyProvisioning = false, false
	base.ExpectSerial = "login:"
	base.AssertCommands = []string{"true"}
	if _, err := Run(context.Background(), base); err == nil || !strings.Contains(err.Error(), "assertions") {
		t.Fatalf("assertions without provisioning accepted: %v", err)
	}
}

func TestKVPLogEvidenceSurvivesTruncation(t *testing.T) {
	var log boundedLog
	_, _ = log.Write([]byte("pouf KVP negotiation "))
	_, _ = log.Write([]byte("completed\n"))
	_, _ = log.Write(bytes.Repeat([]byte("x"), 20000))
	if !log.kvpNegotiated || len(log.data) != 16384 {
		t.Fatalf("lost KVP evidence: negotiated=%v log=%d", log.kvpNegotiated, len(log.data))
	}
}

func TestDiscardEvidenceDistinguishesOSAndResource(t *testing.T) {
	var log boundedLog
	_, _ = log.Write([]byte("pouf StorVSP resource discarded\n"))
	if !log.resourceDiskDiscard.found || log.syntheticDiskDiscard.found {
		t.Fatal("resource discard was attributed to the synthetic OS disk")
	}
	_, _ = log.Write(bytes.Repeat([]byte("x"), 20000))
	_, _ = log.Write([]byte("\npouf StorVSP disk disc"))
	_, _ = log.Write([]byte("arded\n"))
	if !log.syntheticDiskDiscard.found {
		t.Fatal("synthetic OS-disk discard was lost across writes or truncation")
	}
}

func TestNetworkLifecycleLogAcrossWrites(t *testing.T) {
	sequence := []byte("pouf NetVSP network opened\npouf NetVSP network closed\npouf NetVSP network opened\n")
	for split := 0; split <= len(sequence); split++ {
		var evidence boundedLog
		_, _ = evidence.Write(sequence[:split])
		_, _ = evidence.Write(sequence[split:])
		if evidence.netLifecycle.opens != 2 || evidence.netLifecycle.closes != 1 || evidence.netLifecycle.reopens != 1 {
			t.Fatalf("split %d lost lifecycle evidence: %+v", split, evidence.netLifecycle)
		}
	}
	var log boundedLog
	_, _ = log.Write([]byte("pouf NetVSP network ope"))
	_, _ = log.Write([]byte("ned\npouf NetVSP network closed\npouf NetVSP network opened\n"))
	_, _ = log.Write(bytes.Repeat([]byte("x"), 20000))
	if log.netLifecycle.opens != 2 || log.netLifecycle.closes != 1 || log.netLifecycle.reopens != 1 || len(log.data) != 16384 {
		t.Fatalf("lost network lifecycle evidence: %+v log=%d", log.netLifecycle, len(log.data))
	}
	var unordered boundedLog
	_, _ = unordered.Write([]byte("pouf NetVSP network closed\npouf NetVSP network opened\n"))
	if unordered.netLifecycle.reopens != 0 {
		t.Fatal("close before first open was counted as a reopen")
	}
}

func TestCompletionGateRequiresBothChecks(t *testing.T) {
	for _, serialFirst := range []bool{true, false} {
		stops := 0
		gate := completionGate{requireKVP: true, stop: func() { stops++ }}
		gate.mark(serialFirst)
		if stops != 0 {
			t.Fatal("stopped after only one check")
		}
		gate.mark(!serialFirst)
		gate.mark(serialFirst)
		if stops != 1 {
			t.Fatalf("stop count %d", stops)
		}
	}
	stops := 0
	gate := completionGate{stop: func() { stops++ }}
	gate.mark(true)
	if stops != 1 {
		t.Fatal("serial-only check did not complete")
	}
}

func TestCompletionGateWaitsForNetworkAndKVP(t *testing.T) {
	for _, order := range [][]int{{0, 1, 2}, {2, 0, 1}, {1, 2, 0}} {
		stops := 0
		gate := completionGate{requireKVP: true, requireNetwork: true, stop: func() { stops++ }}
		for i, action := range order {
			switch action {
			case 0:
				gate.mark(true)
			case 1:
				gate.mark(false)
			case 2:
				gate.markNetwork()
			}
			if i < 2 && stops != 0 {
				t.Fatal("stopped before all observations")
			}
		}
		gate.markNetwork()
		if stops != 1 {
			t.Fatalf("stop count %d", stops)
		}
	}
}

func TestCompletionGateWaitsForProvisioning(t *testing.T) {
	for _, serialFirst := range []bool{true, false} {
		stops := 0
		gate := completionGate{requireProvisioning: true, stop: func() { stops++ }}
		if serialFirst {
			gate.mark(true)
		} else {
			gate.markProvisioning()
		}
		if stops != 0 {
			t.Fatal("stopped before both checks finished")
		}
		if serialFirst {
			gate.markProvisioning()
		} else {
			gate.mark(true)
		}
		if stops != 1 {
			t.Fatalf("stop count %d", stops)
		}
	}
	stops := 0
	gate := completionGate{serial: true, requireProvisioning: true, stop: func() { stops++ }}
	gate.markProvisioning()
	if stops != 1 {
		t.Fatal("provisioning-only check did not complete")
	}
}

func TestCompletionGateConcurrentChecks(t *testing.T) {
	for i := 0; i < 100; i++ {
		var stopped atomic.Int32
		gate := completionGate{requireKVP: true, stop: func() { stopped.Add(1) }}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); gate.mark(true) }()
		go func() { defer wg.Done(); gate.mark(false) }()
		wg.Wait()
		if stopped.Load() != 1 {
			t.Fatalf("stop count %d", stopped.Load())
		}
	}
}

func TestKVPProbeLogAcrossWrites(t *testing.T) {
	called := 0
	log := boundedLog{onProbeDone: func() { called++ }}
	_, _ = log.Write([]byte("pouf KVP set and "))
	if log.kvpProbeDone || called != 0 {
		t.Fatal("partial KVP marker accepted")
	}
	_, _ = log.Write([]byte("delete acknowledged\n"))
	_, _ = log.Write(bytes.Repeat([]byte("x"), 20000))
	if !log.kvpProbeDone || called != 1 || len(log.data) != 16384 {
		t.Fatal("KVP probe result lost")
	}
}

func TestPluginFailureEvidenceSurvivesSplitAndTruncation(t *testing.T) {
	called := 0
	log := boundedLog{onPluginFailure: func() { called++ }}
	_, _ = log.Write([]byte("pouf VMBus probe fai"))
	if log.pluginFailed || called != 0 {
		t.Fatal("partial plugin failure marker accepted")
	}
	_, _ = log.Write([]byte("led: failed "))
	if !log.pluginFailed || called != 1 {
		t.Fatal("failure did not cancel immediately")
	}
	_, _ = log.Write([]byte("backend\n"))
	_, _ = log.Write(bytes.Repeat([]byte("x"), 20000))
	_, _ = log.Write([]byte("pouf VMBus probe failed: second failure\n"))
	if !log.pluginFailed || len(log.data) != 16384 || called != 1 || string(log.pluginFailureLine) != "pouf VMBus probe failed: failed backend" {
		t.Fatal("plugin failure evidence was lost")
	}
}

func TestPluginFailureLineIsBoundedWithoutNewline(t *testing.T) {
	log := boundedLog{}
	_, _ = log.Write([]byte("pouf VMBus probe failed:"))
	_, _ = log.Write(bytes.Repeat([]byte("x"), 2048))
	_, _ = log.Write([]byte("other output\n"))
	if !log.pluginFailed || len(log.pluginFailureLine) != 1024 || !log.pluginFailureDone {
		t.Fatalf("unbounded or missing failure: %d", len(log.pluginFailureLine))
	}
}

func TestAPWakeEvidenceSurvivesSplitAndTruncation(t *testing.T) {
	var log boundedLog
	_, _ = log.Write(bytes.Repeat([]byte("x"), 20000))
	_, _ = log.Write([]byte("\npouf experimental AP wake "))
	if log.apWake.found {
		t.Fatal("partial wake marker accepted")
	}
	_, _ = log.Write([]byte("pipe consumed\n"))
	if !log.apWake.found || len(log.data) != 16384 {
		t.Fatal("AP wake evidence was lost")
	}
}

func TestHighRAMLogEvidenceSurvivesSplitAndTruncation(t *testing.T) {
	var log boundedLog
	_, _ = log.Write([]byte("pouf guest high RAM read "))
	_, _ = log.Write([]byte("completed\npouf guest high RAM write com"))
	_, _ = log.Write([]byte("pleted\n"))
	_, _ = log.Write(bytes.Repeat([]byte("x"), 20000))
	if !log.highRAMRead.found || !log.highRAMWrite.found || len(log.data) != 16384 {
		t.Fatal("high RAM evidence was lost")
	}
}

func TestShutdownNegotiationEvidenceSurvivesSplitAndTruncation(t *testing.T) {
	var log boundedLog
	_, _ = log.Write([]byte("pouf shutdown service nego"))
	if log.shutdownNegotiated.found {
		t.Fatal("partial negotiation marker accepted")
	}
	_, _ = log.Write([]byte("tiated\n"))
	_, _ = log.Write(bytes.Repeat([]byte("x"), 20000))
	if !log.shutdownNegotiated.found || len(log.data) != 16384 {
		t.Fatal("shutdown negotiation evidence was lost")
	}
}

func TestHeartbeatEvidenceAcrossWrites(t *testing.T) {
	var log boundedLog
	_, _ = log.Write([]byte("noise\npouf guest heartbeat replies=1 monotonic_"))
	_, _ = log.Write([]byte("ns=1000000000\npouf guest heartbeat replies=2 monotonic_ns=3000000000\n"))
	_, _ = log.Write([]byte("pouf guest heartbeat replies=0 monotonic_ns=4000000000\n"))
	_, _ = log.Write([]byte("pouf guest heartbeat replies=3 monotonic_ns=2000000000\n"))
	_, _ = log.Write([]byte("pouf guest heartbeat replies=2 monotonic_ns=4000000000\n"))
	_, _ = log.Write(bytes.Repeat([]byte("x"), 20000))
	if log.heartbeat.count != 2 || log.heartbeat.first != 1000000000 || log.heartbeat.last != 3000000000 || len(log.line) > maxEvidenceLine {
		t.Fatalf("bad heartbeat evidence: %+v", log.heartbeat)
	}
}

func TestExpectedQEMUExit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix subprocess signals required")
	}
	if !expectedQEMUExit(nil, false) {
		t.Fatal("clean QEMU exit rejected")
	}
	for _, tc := range []struct {
		name, command string
		stopped, want bool
	}{
		{"runner-kill", "kill -KILL $$", true, true},
		{"unexpected-kill", "kill -KILL $$", false, false},
		{"unexpected-signal", "kill -TERM $$", true, false},
		{"plugin-error-exit", "exit 91", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := exec.Command("sh", "-c", tc.command).Run()
			if err == nil || expectedQEMUExit(err, tc.stopped) != tc.want {
				t.Fatalf("exit %v stopped=%v, want expected=%v", err, tc.stopped, tc.want)
			}
		})
	}
}

func TestBoundedLogRetainsBeginningAndEnd(t *testing.T) {
	var log boundedLog
	_, _ = log.Write([]byte("boot-start\n"))
	_, _ = log.Write(bytes.Repeat([]byte("x"), 20000))
	_, _ = log.Write([]byte("\nboot-end\n"))
	diagnostic := log.diagnostic()
	if !strings.HasPrefix(diagnostic, "boot-start\n") || !strings.Contains(diagnostic, "QEMU output truncated") || !strings.HasSuffix(diagnostic, "boot-end") {
		t.Fatalf("missing bounded boot context: %q", diagnostic)
	}
	if len(log.head) > 4096 || len(log.data) > 16384 || len(diagnostic) > 21000 {
		t.Fatalf("unbounded diagnostic: head=%d tail=%d total=%d", len(log.head), len(log.data), len(diagnostic))
	}
	var short boundedLog
	_, _ = short.Write([]byte("  ordinary output  \n"))
	if got := short.diagnostic(); got != "ordinary output" {
		t.Fatalf("short diagnostic: %q", got)
	}
}

func TestExpectedNetworkEOFOrdering(t *testing.T) {
	stop := time.Now()
	for _, tc := range []struct {
		name              string
		err               error
		observed, stopped time.Time
		want              bool
	}{
		{"after stop", io.EOF, stop.Add(time.Nanosecond), stop, true},
		{"before stop", io.EOF, stop.Add(-time.Nanosecond), stop, false},
		{"simultaneous", io.EOF, stop, stop, false},
		{"no observation", io.EOF, time.Time{}, stop, false},
		{"no stop", io.EOF, stop, time.Time{}, false},
		{"protocol error", errors.New("bad frame"), stop.Add(time.Second), stop, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := expectedNetworkEOF(tc.err, tc.observed, tc.stopped); got != tc.want {
				t.Fatalf("expected EOF classification = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestExpectedNetworkStopResetOrdering(t *testing.T) {
	stop := time.Now()
	reset := fmt.Errorf("guest network stream: %w", syscall.ECONNRESET)
	for _, tc := range []struct {
		name              string
		err               error
		observed, stopped time.Time
		want              bool
	}{
		{"reset after stop", reset, stop.Add(time.Nanosecond), stop, true},
		{"reset before stop", reset, stop.Add(-time.Nanosecond), stop, false},
		{"reset simultaneous", reset, stop, stop, false},
		{"missing stop", reset, stop, time.Time{}, false},
		{"missing observation", reset, time.Time{}, stop, false},
		{"EOF after stop", io.EOF, stop.Add(time.Nanosecond), stop, true},
		{"other error after stop", syscall.EPIPE, stop.Add(time.Nanosecond), stop, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := expectedNetworkStopError(tc.err, tc.observed, tc.stopped); got != tc.want {
				t.Fatalf("expected closure = %v, want %v", got, tc.want)
			}
		})
	}
}

// Guest-derived firmware log text must not satisfy evidence markers: the
// plugin prefixes each such line, and markers count only as complete lines.
func TestEvidenceMarkersRejectForgedFirmwareText(t *testing.T) {
	markers := []string{
		"pouf KVP set and delete acknowledged",
		"pouf KVP negotiation completed",
		"pouf Hyper-V PM S5 requested",
		"pouf shutdown request acknowledged",
		"pouf shutdown service negotiated",
		"pouf time synchronization reply received",
		"pouf StorVSP resource written",
		"pouf NetVSP network opened",
		"pouf guest heartbeat replies=1 monotonic_ns=1000000000",
	}
	seen := func(l *boundedLog) []string {
		var got []string
		for name, found := range map[string]bool{
			"kvp-probe": l.kvpProbeDone, "kvp-negotiated": l.kvpNegotiated, "pm-s5": l.pmPowerOff.found,
			"shutdown-ack": l.shutdownAcknowledged.found, "shutdown-negotiated": l.shutdownNegotiated.found,
			"time-sync": l.timeSyncReply.found, "resource-write": l.resourceDiskWrite.found,
			"network-open": l.netLifecycle.opens != 0, "heartbeat": l.heartbeat.count != 0,
		} {
			if found {
				got = append(got, name)
			}
		}
		return got
	}
	for _, forged := range []string{
		// The current plugin prefixes every firmware log line.
		firmwareLogPrefix + "%s\n",
		// Embedded in other text on the same line, as an unprefixed
		// firmware message without its own line break would be.
		"DXE: %s\n",
		"%s and more\n",
		"%s",
	} {
		var log boundedLog
		callbacks := 0
		log.onProbeDone = func() { callbacks++ }
		log.onPMPowerOff = func() { callbacks++ }
		for _, marker := range markers {
			_, _ = log.Write([]byte(fmt.Sprintf(forged, marker)))
		}
		if got := seen(&log); len(got) != 0 || callbacks != 0 {
			t.Fatalf("forged form %q satisfied %v (callbacks %d)", forged, got, callbacks)
		}
	}
	// Genuine plugin lines, including ones split across writes and following
	// prefixed firmware text, are still counted.
	var log boundedLog
	callbacks := 0
	log.onProbeDone = func() { callbacks++ }
	log.onPMPowerOff = func() { callbacks++ }
	_, _ = log.Write([]byte(firmwareLogPrefix + "firmware text\n"))
	for _, marker := range markers {
		line := marker + "\n"
		_, _ = log.Write([]byte(line[:len(line)/2]))
		_, _ = log.Write([]byte(line[len(line)/2:]))
	}
	if got := seen(&log); len(got) != len(markers) || callbacks != 2 {
		t.Fatalf("genuine markers: %v (callbacks %d)", got, callbacks)
	}
	// A marker is accepted only once its newline arrives.
	var partial boundedLog
	_, _ = partial.Write([]byte("pouf KVP set and delete acknowledged"))
	if partial.kvpProbeDone {
		t.Fatal("marker accepted before its line was complete")
	}
	_, _ = partial.Write([]byte(" by firmware\n"))
	if partial.kvpProbeDone {
		t.Fatal("marker prefix of a longer line accepted")
	}
}

// Plugin failures still stop the run immediately, even inside other text.
func TestPluginFailureDetectedInsideOtherOutput(t *testing.T) {
	called := 0
	log := boundedLog{onPluginFailure: func() { called++ }}
	_, _ = log.Write([]byte(firmwareLogPrefix + "text pouf VMBus probe failed: forged"))
	if !log.pluginFailed || called != 1 {
		t.Fatal("embedded failure marker was ignored")
	}
}

// An overlong line is bounded and never matched, and the following line is.
func TestEvidenceLineIsBounded(t *testing.T) {
	var log boundedLog
	_, _ = log.Write(bytes.Repeat([]byte("x"), 3*maxEvidenceLine))
	_, _ = log.Write([]byte("pouf KVP negotiation completed\n"))
	if log.kvpNegotiated || len(log.line) != 0 || log.lineOverflow {
		t.Fatalf("overlong line matched or retained: negotiated=%v line=%d", log.kvpNegotiated, len(log.line))
	}
	_, _ = log.Write([]byte("pouf KVP negotiation completed\n"))
	if !log.kvpNegotiated {
		t.Fatal("marker after an overlong line was lost")
	}
	_, _ = log.Write(bytes.Repeat([]byte("y"), 3*maxEvidenceLine))
	if len(log.line) > maxEvidenceLine {
		t.Fatalf("partial line is unbounded: %d", len(log.line))
	}
}
