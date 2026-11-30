// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"testing"
	"time"
	"unsafe"

	"pouf/internal/hyperv/storvsp"
	"pouf/internal/hyperv/vmbus"
	"pouf/internal/image"
)

// verifyMSVMDiskPreserved compares the complete source before and after the
// child exits, including when the child fails or times out.
func verifyMSVMDiskPreserved(t *testing.T) {
	t.Helper()
	path := os.Getenv("POUF_TEST_MSVM_LINUX_IMAGE")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	before, err := image.Digest(ctx, path)
	cancel()
	if err != nil {
		t.Fatalf("hash source image before boot: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		after, err := image.Digest(ctx, path)
		if err != nil {
			t.Errorf("hash source image after boot: %v", err)
		} else if after != before {
			t.Error("source image changed during guest boot")
		} else {
			t.Logf("source image SHA-256 unchanged: %s", before)
		}
	})
}

// This probe instruments a private copy of a known firmware image. Replacing
// every aligned HVC #1 word is useful for testing this image only: it is not a
// safe general firmware transformation or an interception mechanism for VMs.
func instrumentMSVMLegacyProbe(image []byte) int {
	count := 0
	for i := 0; i+4 <= len(image); i += 4 {
		if binary.LittleEndian.Uint32(image[i:]) == 0xd4000022 {
			binary.LittleEndian.PutUint32(image[i:], 0xd4200020)
			count++
		}
	}
	return count
}

// This test-only transformation can also modify embedded data. It must never
// be used as a general firmware conversion or production interception policy.
func instrumentMSVMSMCCCProbe(image []byte) int {
	count := 0
	for i := 0; i+4 <= len(image); i += 4 {
		if binary.LittleEndian.Uint32(image[i:]) == 0xd4000022 {
			binary.LittleEndian.PutUint32(image[i:], 0xd4000002)
			count++
		}
	}
	return count
}

type msvmLegacyProbe struct {
	fd               int
	machine          *KVMARM64Machine
	partition        *Partition
	hyperv           *KVMARM64HyperV
	runtime          *KVMARM64MSVMRuntime
	devices          []vmbus.AdapterDevice
	contacts, offers int
	forwarded        int
	standardSMCCC    int
	disk             *msvmProbeDisk
	tickMu           sync.Mutex
}

func (b *msvmLegacyProbe) tick() error {
	b.tickMu.Lock()
	defer b.tickMu.Unlock()
	if b.hyperv != nil {
		return b.hyperv.Tick(time.Now())
	}
	return b.partition.Tick(1, time.Now())
}

func (b *msvmLegacyProbe) close() error {
	if b.runtime != nil {
		return b.runtime.Close()
	}
	if b.hyperv != nil {
		return b.hyperv.Close()
	}
	if b.partition == nil {
		return nil
	}
	_, err := b.partition.Reset()
	return err
}

// Addresses observed for the specific MSVM image and 768 MiB test topology.
// This list is not exhaustive and must never be used as a VM interception
// policy: an unlisted firmware path can execute an unintercepted HVC.
var msvmExperimentalHVCAddresses = [...]uint64{0x4ac4, 0x5f4f0, 0x2f34609c, 0x2f346050, 0x2f346078}

func newMSVMLegacyProbe(m *KVMARM64Machine, fd int, vmClock *VMClock, factory storvsp.BackendFactory, extra ...vmbus.AdapterDevice) (*msvmLegacyProbe, error) {
	// KVM ARM64 debug structure size and control flags from Apache-2.0 kvm-bindings.
	debug := struct {
		control, pad uint32
		arch         [64]uint64
	}{control: 0x10001}
	if os.Getenv("POUF_TEST_MSVM_SINGLE_STEP") == "1" {
		debug.control = 3
	}
	if os.Getenv("POUF_TEST_MSVM_HW_BREAKPOINTS") == "1" {
		count, err := machineIOCTL(m.kvmFD, kvmCheckExtensionRequest, 119)
		if err != nil || count < uintptr(len(msvmExperimentalHVCAddresses)) {
			return nil, fmt.Errorf("insufficient hardware breakpoints: %d: %v", count, err)
		}
		debug.control = 0x20001
		for i, pc := range msvmExperimentalHVCAddresses {
			debug.arch[i] = 0x1e7 // enabled, EL0/EL1, all instruction bytes
			debug.arch[16+i] = pc
		}
	}
	var pin runtime.Pinner
	pin.Pin(&debug)
	defer pin.Unpin()
	if os.Getenv("POUF_TEST_MSVM_LEGACY_SMCCC") != "1" && os.Getenv("POUF_TEST_MSVM_STANDARD_SMCCC") != "1" {
		if err := machinePtr(fd, 0x4208ae9b, unsafe.Pointer(&debug)); err != nil {
			return nil, err
		}
	}
	id, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	disk := &msvmProbeDisk{data: make([]byte, 2<<20)}
	if os.Getenv("POUF_TEST_MSVM_BOOT_PROBE") == "1" {
		disk.data = msvmProbeBootDisk()
	}
	diskID, _ := vmbus.ParseGUID("12345678-1234-1234-1234-123456789abc")
	if factory == nil {
		factory = func() (storvsp.Backend, error) { return disk, nil }
	} else {
		open := factory
		factory = func() (storvsp.Backend, error) {
			backend, err := open()
			if err != nil || backend == nil {
				return backend, err
			}
			disk.opens++
			return &msvmCountedDisk{Backend: backend, counts: disk}, nil
		}
	}
	storage, err := storvsp.NewDevice(diskID, "POUF-PROBE", factory)
	if err != nil {
		return nil, err
	}
	devices := append([]vmbus.AdapterDevice{storage}, extra...)
	if os.Getenv("POUF_TEST_MSVM_STANDARD_SMCCC") == "1" {
		if vmClock == nil {
			return nil, ErrConfig
		}
		return &msvmLegacyProbe{fd: fd, machine: m, devices: devices, disk: disk}, nil
	}
	overlay, err := NewKVMSynICOverlay(context.Background(), m.Memory, m.Quiescer)
	if err != nil {
		return nil, err
	}
	p, err := NewPartition(PartitionConfig{Memory: m.Memory, Injector: m.Injector, VPCount: 1, HeartbeatInstance: id, SynICInitiallyEnabled: true, SynICPageOverlay: overlay, Devices: devices, RejectGPADLOverlayAliases: true})
	if err != nil {
		return nil, err
	}
	return &msvmLegacyProbe{fd: fd, machine: m, partition: p, disk: disk}, nil
}

// KVM already advanced PC on this exit. Its reentry consumes run's return
// field, so the legacy result must be written there as well as to registers.
func (b *msvmLegacyProbe) handleForwarded(run []byte) error {
	if len(run) < 104 || binary.LittleEndian.Uint32(run[8:]) != kvmHypercallExit || binary.LittleEndian.Uint64(run[96:]) != 0 {
		return ErrHypercallInstruction
	}
	var regs [18]uint64
	for i := range regs {
		if err := kvmARM64CoreReg(b.fd, uint64(i)*8, &regs[i], false); err != nil {
			return err
		}
	}
	if uint32(regs[0]) != uint32(binary.LittleEndian.Uint64(run[32:])) {
		return ErrHypercallInstruction
	}
	var pc, pstate uint64
	if err := kvmARM64CoreReg(b.fd, 256, &pc, false); err != nil {
		return err
	}
	if err := kvmARM64CoreReg(b.fd, 264, &pstate, false); err != nil {
		return err
	}
	validate, err := NewKVMARM64HVCValidator(b.fd, b.machine.Memory, func(KVMARM64SMCCCTrap) error { return nil })
	if err != nil {
		return err
	}
	if err := validate(KVMARM64SMCCCTrap{PC: pc, PSTATE: pstate, Function: regs[0]}); err != nil {
		return err
	}
	var kind, version uint32
	if regs[0] == CallPostMessage {
		var input [28]byte
		if err := b.machine.Memory.Read(regs[1], input[:]); err != nil {
			return err
		}
		kind, version = binary.LittleEndian.Uint32(input[16:]), binary.LittleEndian.Uint32(input[24:])
	}
	out := regs
	if regs[0]&CallFast != 0 && (regs[0]&0xffff == ARM64CallGetVPRegisters || regs[0]&0xffff == ARM64CallSetVPRegisters) {
		out, err = b.partition.ExecuteARM64FastRegisterHVC(1, 0, 1, regs)
	} else {
		var args [4]uint64
		copy(args[:], regs[:4])
		var result [4]uint64
		result, err = b.partition.ExecuteARM64HVC(1, 0, 1, args)
		copy(out[:4], result[:])
	}
	if err != nil {
		return err
	}
	for i := range out {
		if out[i] != regs[i] {
			if err := kvmARM64CoreReg(b.fd, uint64(i)*8, &out[i], true); err != nil {
				return err
			}
		}
	}
	binary.LittleEndian.PutUint64(run[88:], out[0])
	b.forwarded++
	if out[0] == 0 && kind == vmbus.InitiateContact && version == vmbus.Version {
		b.contacts++
	}
	if out[0] == 0 && kind == vmbus.RequestOffers {
		b.offers++
	}
	return b.tick()
}
func (b *msvmLegacyProbe) handle(run []byte) error {
	if len(run) < 48 || binary.LittleEndian.Uint32(run[8:]) != 4 {
		return ErrHypercallInstruction
	}
	syndrome := binary.LittleEndian.Uint32(run[32:])
	if syndrome>>26 != 0x3c || syndrome&0xffff != 1 {
		return ErrHypercallInstruction
	}
	var pc, pstate uint64
	if err := kvmARM64CoreReg(b.fd, 256, &pc, false); err != nil {
		return err
	}
	if err := kvmARM64CoreReg(b.fd, 264, &pstate, false); err != nil {
		return err
	}
	return b.handleAt(pc, pstate, 0xd4200020)
}
func (b *msvmLegacyProbe) handleAt(pc, pstate uint64, expectedOpcode uint32) error {
	// The probe assumes this firmware's identity mapping, not arbitrary guest VA.
	var opcode [4]byte
	if pstate&15 != 5 || pc%4 != 0 || pc > ^uint64(0)-4 {
		return ErrHypercallInstruction
	}
	if err := b.machine.Memory.Read(pc, opcode[:]); err != nil {
		return err
	}
	if binary.LittleEndian.Uint32(opcode[:]) != expectedOpcode {
		return ErrHypercallInstruction
	}
	var regs [18]uint64
	for i := range regs {
		if err := kvmARM64CoreReg(b.fd, uint64(i)*8, &regs[i], false); err != nil {
			return err
		}
	}
	var kind, version uint32
	if regs[0] == CallPostMessage {
		var input [28]byte
		if err := b.machine.Memory.Read(regs[1], input[:]); err != nil {
			return err
		}
		kind = binary.LittleEndian.Uint32(input[16:])
		version = binary.LittleEndian.Uint32(input[24:])
	}
	if expectedOpcode == 0xd4000022 {
		validate, err := NewKVMARM64LegacyHVCValidator(b.fd, b.machine.Memory, func(gotPC, gotPSTATE uint64) error {
			if gotPC != pc || gotPSTATE != pstate {
				return ErrHypercallInstruction
			}
			return nil // This single-vCPU probe trusts its supplied firmware.
		})
		if err != nil {
			return err
		}
		if err := HandleKVMARM64LegacyHVC(b.fd, b.partition, 1, 0, validate); err != nil {
			return err
		}
		var result uint64
		if err := kvmARM64CoreReg(b.fd, 0, &result, false); err != nil {
			return err
		}
		if result == 0 && kind == vmbus.InitiateContact && version == vmbus.Version {
			b.contacts++
		}
		if result == 0 && kind == vmbus.RequestOffers {
			b.offers++
		}
		return b.tick()
	}
	var out [18]uint64
	var err error
	if regs[0]&CallFast != 0 && (regs[0]&0xffff == ARM64CallGetVPRegisters || regs[0]&0xffff == ARM64CallSetVPRegisters) {
		out, err = b.partition.ExecuteARM64FastRegisterHVC(1, 0, 1, regs)
	} else {
		var small [4]uint64
		copy(small[:], regs[:4])
		var result [4]uint64
		result, err = b.partition.ExecuteARM64HVC(1, 0, 1, small)
		out = regs
		copy(out[:4], result[:])
	}
	if err != nil {
		return fmt.Errorf("legacy firmware hypercall %#x: %w", regs[0], err)
	}
	if out[0] == 0 && kind == vmbus.InitiateContact && version == vmbus.Version {
		b.contacts++
	}
	if out[0] == 0 && kind == vmbus.RequestOffers {
		b.offers++
	}
	for i := range out {
		if out[i] != regs[i] {
			if err := kvmARM64CoreReg(b.fd, uint64(i)*8, &out[i], true); err != nil {
				return err
			}
		}
	}
	pc += 4
	if err := kvmARM64CoreReg(b.fd, 256, &pc, true); err != nil {
		return err
	}
	return b.tick()
}

// msvmProbeDisk is an empty disposable disk; it never touches a host image.
type msvmProbeDisk struct {
	data          []byte
	reads, writes int
	opens, closes int
}

type msvmCountedDisk struct {
	storvsp.Backend
	counts *msvmProbeDisk
	closed bool
}

func (d *msvmCountedDisk) ReadAt(p []byte, offset int64) (int, error) {
	d.counts.reads++
	return d.Backend.ReadAt(p, offset)
}
func (d *msvmCountedDisk) WriteAt(p []byte, offset int64) (int, error) {
	d.counts.writes++
	return d.Backend.WriteAt(p, offset)
}
func (d *msvmCountedDisk) Close() error {
	if err := d.Backend.Close(); err != nil {
		return err
	}
	if !d.closed {
		d.closed = true
		d.counts.closes++
	}
	return nil
}

func (d *msvmProbeDisk) ReadAt(p []byte, offset int64) (int, error) {
	d.reads++
	if offset < 0 || offset >= int64(len(d.data)) {
		return 0, io.EOF
	}
	n := copy(p, d.data[offset:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}
func (d *msvmProbeDisk) WriteAt(p []byte, offset int64) (int, error) {
	d.writes++
	if offset < 0 || offset >= int64(len(d.data)) {
		return 0, io.ErrShortWrite
	}
	n := copy(d.data[offset:], p)
	if n < len(p) {
		return n, io.ErrShortWrite
	}
	return n, nil
}
func (d *msvmProbeDisk) Capacity() int64 { return int64(len(d.data)) }
func (d *msvmProbeDisk) ReadOnly() bool  { return false }
func (d *msvmProbeDisk) Sync() error     { return nil }
func (d *msvmProbeDisk) Close() error    { return nil }

func TestKVMMSVMARM64LegacyFirmwareVMBus(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_ARM64") == "" {
		t.Skip("set POUF_TEST_MSVM_ARM64 to an ARM64 MSVM.fd image")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKVMMSVMARM64ConfiguredFirmware$", "-test.v")
	cmd.Env = append(os.Environ(), "POUF_TEST_MSVM_CONFIG_CHILD=1", "POUF_TEST_MSVM_LEGACY_PROBE=1")
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil || err != nil {
		t.Fatalf("instrumented firmware probe: %v %v\n%s", ctx.Err(), err, output)
	}
	t.Logf("%s", output)
}

// TestKVMMSVMARM64InstrumentedEFIHandoff uses a private, instrumented firmware
// copy and a generated scratch disk. It proves UEFI application handoff only.
func TestKVMMSVMARM64InstrumentedEFIHandoff(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_ARM64") == "" {
		t.Skip("set POUF_TEST_MSVM_ARM64 to an ARM64 MSVM.fd image")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKVMMSVMARM64ConfiguredFirmware$", "-test.v")
	cmd.Env = append(os.Environ(), "POUF_TEST_MSVM_CONFIG_CHILD=1", "POUF_TEST_MSVM_LEGACY_PROBE=1", "POUF_TEST_MSVM_BOOT_PROBE=1")
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil || err != nil {
		t.Fatalf("instrumented EFI handoff: %v %v\n%s", ctx.Err(), err, output)
	}
	t.Logf("%s", output)
}

// TestKVMMSVMARM64InstrumentedLinuxBoot uses an explicitly supplied raw disk
// configured to send the systemd console to the MSVM PL011. The disk is mapped
// privately in the child, and firmware instrumentation remains test-only.
func TestKVMMSVMARM64InstrumentedLinuxBoot(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_ARM64") == "" || os.Getenv("POUF_TEST_MSVM_LINUX_IMAGE") == "" {
		t.Skip("set POUF_TEST_MSVM_ARM64 and POUF_TEST_MSVM_LINUX_IMAGE")
	}
	verifyMSVMDiskPreserved(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKVMMSVMARM64ConfiguredFirmware$", "-test.v")
	cmd.Env = append(os.Environ(), "POUF_TEST_MSVM_CONFIG_CHILD=1", "POUF_TEST_MSVM_LEGACY_PROBE=1", "POUF_TEST_MSVM_LINUX_PROBE=1")
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil || err != nil {
		t.Fatalf("instrumented Linux boot: %v %v\n%s", ctx.Err(), err, output)
	}
	t.Logf("%s", output)
}

// TestKVMMSVMARM64InstrumentedLinuxSerialInput waits for a serial login prompt
// and checks the guest echoes input delivered through the emulated UART.
func TestKVMMSVMARM64InstrumentedLinuxSerialInput(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_ARM64") == "" || os.Getenv("POUF_TEST_MSVM_LINUX_IMAGE") == "" {
		t.Skip("set POUF_TEST_MSVM_ARM64 and POUF_TEST_MSVM_LINUX_IMAGE")
	}
	verifyMSVMDiskPreserved(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKVMMSVMARM64ConfiguredFirmware$", "-test.v")
	cmd.Env = append(os.Environ(), "POUF_TEST_MSVM_CONFIG_CHILD=1", "POUF_TEST_MSVM_LEGACY_PROBE=1", "POUF_TEST_MSVM_LINUX_PROBE=1", "POUF_TEST_MSVM_SERIAL_PROBE=1")
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil || err != nil {
		t.Fatalf("instrumented Linux serial input: %v %v\n%s", ctx.Err(), err, output)
	}
	t.Log("guest echoed serial input")
}

func TestKVMMSVMARM64SingleStepFirstHVC(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_ARM64") == "" {
		t.Skip("set POUF_TEST_MSVM_ARM64 to an ARM64 MSVM.fd image")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKVMMSVMARM64ConfiguredFirmware$", "-test.v")
	cmd.Env = append(os.Environ(), "POUF_TEST_MSVM_CONFIG_CHILD=1", "POUF_TEST_MSVM_LEGACY_PROBE=1", "POUF_TEST_MSVM_SINGLE_STEP=1")
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil || err != nil {
		t.Fatalf("firmware single-step experiment: %v %v\n%s", ctx.Err(), err, output)
	}
	t.Logf("%s", output)
}

func TestKVMMSVMARM64HardwareBreakpointLinuxBoot(t *testing.T) {
	runMSVMHardwareBreakpointLinux(t, false)
}

func TestKVMMSVMARM64HardwareBreakpointLinuxSerialInput(t *testing.T) {
	runMSVMHardwareBreakpointLinux(t, true)
}

// This exercises the disposable disk backend used by the storage frontend,
// including its lease across firmware and OS channel lifetimes.
func TestKVMMSVMARM64PreparedDiskBoot(t *testing.T) {
	if os.Getenv("POUF_TEST_MSVM_PREPARED_DISK") != "1" || os.Getenv("POUF_TEST_MSVM_HW_PROBE") != "1" || os.Getenv("POUF_TEST_MSVM_ARM64") == "" || os.Getenv("POUF_TEST_MSVM_LINUX_IMAGE") == "" {
		t.Skip("set POUF_TEST_MSVM_PREPARED_DISK=1, POUF_TEST_MSVM_HW_PROBE=1, firmware and guest image")
	}
	verifyMSVMDiskPreserved(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKVMMSVMARM64ConfiguredFirmware$", "-test.v")
	cmd.Env = append(os.Environ(), "POUF_TEST_MSVM_CONFIG_CHILD=1", "POUF_TEST_MSVM_LEGACY_PROBE=1", "POUF_TEST_MSVM_LINUX_PROBE=1", "POUF_TEST_MSVM_HW_BREAKPOINTS=1", "POUF_TEST_MSVM_RAW_COPY_PROBE=1")
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil || err != nil {
		t.Fatalf("prepared-disk boot: %v %v\n%s", ctx.Err(), err, output)
	}
	t.Logf("%s", output)
}

func runMSVMHardwareBreakpointLinux(t *testing.T, serial bool) {
	t.Helper()
	if os.Getenv("POUF_TEST_MSVM_HW_PROBE") != "1" || os.Getenv("POUF_TEST_MSVM_ARM64") == "" || os.Getenv("POUF_TEST_MSVM_LINUX_IMAGE") == "" {
		t.Skip("set POUF_TEST_MSVM_HW_PROBE=1, POUF_TEST_MSVM_ARM64, and POUF_TEST_MSVM_LINUX_IMAGE")
	}
	verifyMSVMDiskPreserved(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKVMMSVMARM64ConfiguredFirmware$", "-test.v")
	cmd.Env = append(os.Environ(), "POUF_TEST_MSVM_CONFIG_CHILD=1", "POUF_TEST_MSVM_LEGACY_PROBE=1", "POUF_TEST_MSVM_LINUX_PROBE=1", "POUF_TEST_MSVM_HW_BREAKPOINTS=1")
	if serial {
		cmd.Env = append(cmd.Env, "POUF_TEST_MSVM_SERIAL_PROBE=1")
	}
	output, err := cmd.CombinedOutput()
	if ctx.Err() != nil || err != nil {
		t.Fatalf("hardware breakpoint firmware experiment: %v %v\n%s", ctx.Err(), err, output)
	}
	if serial {
		t.Log("guest echoed serial input with unmodified firmware")
	} else {
		t.Logf("%s", output)
	}
}
