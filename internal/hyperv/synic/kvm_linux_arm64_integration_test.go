// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"pouf/internal/hyperv/vmbus"
)

// The KVM userspace ABI is documented at:
// https://docs.kernel.org/virt/kvm/api.html
// https://docs.kernel.org/virt/kvm/devices/vm.html
// The ioctl encodings and ARM register IDs were checked against the Apache-2.0
// kvm-bindings crate. This is an instruction-level fixture, not a full VM.
const (
	kvmCreateVM       = 0xae01
	kvmCheckExtension = 0xae03
	kvmMmapSize       = 0xae04
	kvmCreateVCPU     = 0xae41
	kvmCreateDevice   = 0xc00caee0
	kvmGetAttribute   = 0x4018aee2
	kvmSetMemory      = 0x4020ae46
	kvmRun            = 0xae80
	kvmGetReg         = 0x4010aeab
	kvmSetReg         = 0x4010aeac
	kvmInitVCPU       = 0x4020aeae
	kvmTarget         = 0x8020aeaf
	kvmSetAttribute   = 0x4018aee1
	armCoreReg        = uint64(0x6030000000100000)
)

type kvmFilter struct {
	Base, Count uint32
	Action      uint8
	Padding     [15]byte
}
type kvmAttribute struct {
	Flags, Group uint32
	Attribute    uint64
	Address      uint64
}
type kvmMemoryRegion struct {
	Slot, Flags              uint32
	GuestAddress, Size, Host uint64
}
type kvmRegister struct{ ID, Address uint64 }

// This fixture uses the GIC's pending latch while all vCPUs are stopped.
// KVM rejects redistributor register access while any vCPU is running, so this
// is not suitable as a general concurrent VM interrupt injector.
type kvmPPIInjector struct {
	gic     int
	calls   int
	backend *KVMGICPendingInjector
}

func (i *kvmPPIInjector) Inject(vp uint32, vector uint8) (bool, error) {
	if vp != 0 || vector != 0x51 {
		return false, fmt.Errorf("unexpected SynIC target: vp=%d vector=%#x", vp, vector)
	}
	if i.backend != nil {
		accepted, err := i.backend.Inject(vp, vector)
		if accepted && err == nil {
			i.calls++
		}
		return accepted, err
	}
	pending := uint32(0)
	var pin runtime.Pinner
	pin.Pin(&pending)
	defer pin.Unpin()
	attr := kvmAttribute{Group: 5, Attribute: 0x10200, Address: uint64(uintptr(unsafe.Pointer(&pending)))}
	if err := kvmPtr(i.gic, kvmGetAttribute, unsafe.Pointer(&attr)); err != nil {
		return false, err
	}
	pending |= 1 << 18
	if err := kvmPtr(i.gic, kvmSetAttribute, unsafe.Pointer(&attr)); err != nil {
		return false, err
	}
	runtime.KeepAlive(&pending)
	i.calls++
	return true, nil
}

func kvmDeviceAttribute(fd int, group uint32, attribute uint64, value *uint64) error {
	attr := kvmAttribute{Group: group, Attribute: attribute}
	var pin runtime.Pinner
	if value != nil {
		pin.Pin(value)
		defer pin.Unpin()
		attr.Address = uint64(uintptr(unsafe.Pointer(value)))
	}
	err := kvmPtr(fd, kvmSetAttribute, unsafe.Pointer(&attr))
	runtime.KeepAlive(value)
	return err
}

func kvmIOCTL(fd int, request uintptr, arg uintptr) (uintptr, error) {
	r, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), request, arg)
	if errno != 0 {
		return 0, fmt.Errorf("KVM ioctl %#x: %w", request, errno)
	}
	return r, nil
}
func kvmPtr(fd int, request uintptr, ptr unsafe.Pointer) error {
	_, err := kvmIOCTL(fd, request, uintptr(ptr))
	runtime.KeepAlive(ptr)
	return err
}
func kvmReg(fd int, offset uint64, value *uint64, set bool) error {
	var pin runtime.Pinner
	pin.Pin(value)
	defer pin.Unpin()
	request := uintptr(kvmGetReg)
	if set {
		request = kvmSetReg
	}
	r := kvmRegister{ID: armCoreReg | offset/4, Address: uint64(uintptr(unsafe.Pointer(value)))}
	err := kvmPtr(fd, request, unsafe.Pointer(&r))
	runtime.KeepAlive(value)
	return err
}

func testGICPending(fd int, value *uint32, set bool) error {
	var pin runtime.Pinner
	pin.Pin(value)
	defer pin.Unpin()
	attr := kvmAttribute{Group: 5, Attribute: 0x10200, Address: uint64(uintptr(unsafe.Pointer(value)))}
	request := uintptr(kvmGetAttribute)
	if set {
		request = kvmSetAttribute
	}
	err := kvmPtr(fd, request, unsafe.Pointer(&attr))
	runtime.KeepAlive(value)
	return err
}

// TestKVMARM64SynICPost runs actual guest HVC instructions when explicitly
// enabled. The child process bounds KVM_RUN even if a host fails to exit.
func TestKVMARM64SynICPost(t *testing.T) {
	if os.Getenv("POUF_TEST_KVM_ARM64") != "1" {
		t.Skip("set POUF_TEST_KVM_ARM64=1 on a Linux/ARM64 KVM host")
	}
	if os.Getenv("POUF_TEST_KVM_ARM64_CHILD") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKVMARM64SynICPost$", "-test.v")
		cmd.Env = append(os.Environ(), "POUF_TEST_KVM_ARM64_CHILD=1")
		output, err := cmd.CombinedOutput()
		if ctx.Err() != nil || err != nil {
			t.Fatalf("KVM child failed: %v %v\n%s", ctx.Err(), err, output)
		}
		t.Logf("%s", output)
		return
	}

	mem, err := syscall.Mmap(-1, 0, 128*1024, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED|syscall.MAP_ANON)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Munmap(mem)
	dist, redist := uint64(0x08000000), uint64(0x080a0000)
	machine, err := NewKVMARM64Machine(context.Background(), KVMARM64MachineConfig{
		RAM: []KVMRAMRegion{{GPA: 0, Data: mem}}, VPs: 2,
		Distributor: dist, Redistributor: redist, SynICVector: 0x51, SynICPPI: 18,
		Interrupt: func(tid int) error { return syscall.Tgkill(syscall.Getpid(), tid, syscall.SIGURG) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := machine.Close(); err != nil {
			t.Error(err)
		}
	}()
	gic := machine.gicFD
	vcpu, run, err := machine.VCPUAccess(0)
	if err != nil {
		t.Fatal(err)
	}
	vcpu2, run2, err := machine.VCPUAccess(1)
	if err != nil {
		t.Fatal(err)
	}
	// The guest reads early features, sets its identity and SynIC, posts
	// VMBus contact, reads the response, then exits through MMIO.
	for i, op := range []uint32{
		0xd518c013, // msr vbar_el1, x19
		0xd5033fdf, // isb
		0x52800008, // mov w8, #0
		0xb90016e8, // wake redistributor
		0x52a00088, // PPI 18 bit
		0xb9008308, // group 1
		0xb9010308, // enable PPI
		0x52801008, // priority 0x80
		0x39104b08,
		0x52800248, // enable group 1 and affinity routing
		0xb90002c8,
		0xd5033f9f, // dsb sy
		0xd2800028,
		0xd518cca8, // enable system register interface
		0xd5033fdf,
		0xd2801fe8,
		0xd5184608, // priority mask
		0xd2800028,
		0xd518cce8, // enable group 1 CPU interface
		0xd5033fdf,
		0xd50342ff, // unmask IRQ
		0xd5033fdf,
		0xaa1d03e0, // vendor-hypervisor UID function
		0xd4000002, // hvc #0
		0xa9060480, // save UID words 0 and 1
		0xa9070c82, // save UID words 2 and 3
		0xaa0903e0, // SMCCC function
		0xaa1c03e1, // early Get VP Registers
		0xaa1a03e2, // discovery input
		0xaa1b03e3, // discovery output
		0xd4000002, // hvc #0
		0xf9002480, // save hypercall result
		0xf9400b68, // read privilege mask
		0xf9002888, // save privilege mask
		0xf9402b68, // read reference counter
		0xf9002c88, // save reference counter
		0xaa0903e0, // mov x0, x9: SMCCC function
		0xaa0a03e1, // mov x1, x10: set one register
		0xaa0b03e2, // mov x2, x11: identity input
		0xd4000002, // hvc #0
		0xf9000080, // str x0, [x4]
		0xaa0903e0, // mov x0, x9
		0xaa0c03e1, // mov x1, x12: set four registers
		0xaa0d03e2, // mov x2, x13: SynIC input
		0xd4000002, // hvc #0
		0xf9000480, // str x0, [x4, #8]
		0xaa0903e0, // mov x0, x9
		0xaa1003e1, // mov x1, x16: get two registers
		0xaa1103e2, // mov x2, x17: get input
		0xaa1203e3, // mov x3, x18: get output
		0xd4000002, // hvc #0
		0xf9000880, // str x0, [x4, #16]
		0xaa0903e0, // mov x0, x9
		0xaa0e03e1, // mov x1, x14: post message
		0xaa0f03e2, // mov x2, x15: contact input
		0xd4000002, // hvc #0
		0xf9000c80, // str x0, [x4, #24]
		0xb94000e8, // ldr w8, [x7]: response message type
		0xb9002088, // str w8, [x4, #32]
		0xb94008e8, // ldr w8, [x7, #8]: version result
		0xb9002488, // str w8, [x4, #36]
		0xb9400248, // ldr w8, [x18]: message-page setting
		0xb9002888, // str w8, [x4, #40]
		0xb9401248, // ldr w8, [x18, #16]: SINT setting
		0xb9002c88, // str w8, [x4, #44]
		0xb81f00ff, // clear the message slot after consuming the response
		0xb90000c5, // str w5, [x6]: first MMIO exit
		0xb94000e8, // read the next message type
		0xb9003088, // store it for the host
		0xb81f00ff, // consume and clear the offer slot
		0xb90000c5, // second MMIO exit
		0x52800028, // mov w8, #1
		0xb9003488, // announce that the vCPU is running
		0xb9403888, // poll the host release flag
		0x34ffffa8, // cbz w8, repeat running marker
		0xb90000c5, // final MMIO exit
	} {
		binary.LittleEndian.PutUint32(mem[0x10000+i*4:], op)
	}
	// The second vCPU announces that it is running, then waits for release.
	for i, op := range []uint32{0x52800028, 0xb9008088, 0xb9408488, 0x34ffffa8, 0xb90000c5} {
		binary.LittleEndian.PutUint32(mem[0x19000+i*4:], op)
	}
	// EL1h IRQ vector records the INTID, increments the count and completes it.
	for i, op := range []uint32{0xd538cc14, 0xb90002b4, 0xb94006b9, 0x11000739, 0xb90006b9, 0xd518cc34, 0xd5033fdf, 0xd69f03e0} {
		binary.LittleEndian.PutUint32(mem[0x18280+i*4:], op)
	}
	binary.LittleEndian.PutUint32(mem[0x8040:], ^uint32(0))
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint64(mem[0x8000+i*8:], ^uint64(0))
	}

	// Probe whether the host VGIC permits the VMBus PPI to be configured as
	// edge-triggered; restore its original value before running the guest.
	config := uint32(0)
	var configPin runtime.Pinner
	configPin.Pin(&config)
	defer configPin.Unpin()
	configAttr := kvmAttribute{Group: 5, Attribute: 0x10c04, Address: uint64(uintptr(unsafe.Pointer(&config)))}
	if err := kvmPtr(gic, kvmGetAttribute, unsafe.Pointer(&configAttr)); err != nil {
		t.Fatal(err)
	}
	originalConfig := config
	config ^= 1 << 5
	if err := kvmPtr(gic, kvmSetAttribute, unsafe.Pointer(&configAttr)); err != nil {
		t.Fatal(err)
	}
	if err := kvmPtr(gic, kvmGetAttribute, unsafe.Pointer(&configAttr)); err != nil {
		t.Fatal(err)
	}
	t.Logf("PPI 18 edge initially enabled: %t; trigger mode configurable: %t", originalConfig&(1<<5) != 0, (config^originalConfig)&(1<<5) != 0)
	config = originalConfig
	if err := kvmPtr(gic, kvmSetAttribute, unsafe.Pointer(&configAttr)); err != nil {
		t.Fatal(err)
	}
	runtime.KeepAlive(&config)
	// An unrelated disabled PPI is pending throughout the test. The GIC
	// injector must not overwrite its pending bit when it sets PPI 18.
	otherPending := uint32(1 << 20)
	if err := testGICPending(gic, &otherPending, true); err != nil {
		t.Fatal(err)
	}

	boot := KVMARM64BootState{SP: 0x1f000, PC: 0x10000, PSTATE: 0x3c5}
	registers := &boot.X
	registers[4], registers[5], registers[6], registers[7] = 0x8000, 0x1234, uint64(len(mem)), 0x1210
	registers[9], registers[10], registers[11] = ARM64SMCCCFunction, ARM64CallSetVPRegisters|1<<32, 0x9000
	registers[12], registers[13] = ARM64CallSetVPRegisters|4<<32, 0x9100
	registers[14], registers[15] = CallPostMessage, 0x6000
	registers[16], registers[17], registers[18] = ARM64CallGetVPRegisters|2<<32, 0x9200, 0x9300
	registers[19], registers[21], registers[22], registers[23], registers[24] = 0x18000, 0x8040, dist, redist, redist+0x10000
	registers[26], registers[27], registers[28] = 0x9400, 0x9500, ARM64CallGetVPRegisters|6<<32
	registers[29] = uint64(ARM64SMCCCVendorHypervisorUID)
	badBoot := boot
	badBoot.PC++
	if err := machine.SetBootState(0, badBoot); !errors.Is(err, ErrConfig) {
		t.Fatalf("unaligned boot PC: %v", err)
	}
	badBoot = boot
	badBoot.PSTATE = 0
	if err := machine.SetBootState(0, badBoot); !errors.Is(err, ErrConfig) {
		t.Fatalf("unprivileged boot state: %v", err)
	}
	if err := machine.SetBootState(0, boot); err != nil {
		t.Fatal(err)
	}
	secondary := KVMARM64BootState{PC: 0x19000, PSTATE: 0x3c5}
	secondary.X[4], secondary.X[5], secondary.X[6] = 0x8000, 0x1234, uint64(len(mem))
	if err := machine.SetBootState(1, secondary); err != nil {
		t.Fatal(err)
	}

	memory := machine.Memory
	injector := &kvmPPIInjector{gic: gic}
	instance, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	partition, err := NewPartition(PartitionConfig{Memory: memory, Injector: injector, VPCount: 2, HeartbeatInstance: instance, ReferenceCounter: func() (uint64, error) { return 0x123456, nil }})
	if err != nil {
		t.Fatal(err)
	}
	identity := arm64SetRequest(arm64RegValue{ARM64RegisterGuestOSID, 0x1234})
	settings := arm64SetRequest(
		arm64RegValue{ARM64RegisterMessagePage, 0x1001},
		arm64RegValue{ARM64RegisterEventPage, 0x2001},
		arm64RegValue{ARM64RegisterSINT0 + 2, 0x51},
		arm64RegValue{ARM64RegisterControl, 1},
	)
	if err := memory.Write(0x9000, identity); err != nil {
		t.Fatal(err)
	}
	if err := memory.Write(0x9100, settings); err != nil {
		t.Fatal(err)
	}
	if err := memory.Write(0x9200, arm64GetRequest(ARM64RegisterMessagePage, ARM64RegisterSINT0+2)); err != nil {
		t.Fatal(err)
	}
	if err := memory.Write(0x9400, arm64GetRequest(ARM64RegisterHypervisorVersion, ARM64RegisterPrivilegesInfo, ARM64RegisterFeaturesInfo, ARM64RegisterLimitsInfo, ARM64RegisterHardwareInfo, ARM64RegisterTimeRefCount)); err != nil {
		t.Fatal(err)
	}
	contact := hypercall(msg(vmbus.InitiateContact, 3<<16, 0, 0x3000, 0, 0x4000, 0, 0x5000, 0))
	if err := memory.Write(0x6000, contact); err != nil {
		t.Fatal(err)
	}

	// The guest's MMU is off, so the validator can inspect its HVC at PC-4
	// directly in RAM. A full VM must translate the guest virtual instruction.
	validator := func(expectedPC, expectedFunction uint64) func(KVMARM64SMCCCTrap) error {
		return func(trap KVMARM64SMCCCTrap) error {
			if trap.PC != expectedPC || trap.Function != expectedFunction || trap.PSTATE&15 != 5 || trap.PC < 4 || trap.PC > uint64(len(mem)) || binary.LittleEndian.Uint32(mem[trap.PC-4:]) != 0xd4000002 {
				return fmt.Errorf("invalid guest HVC: %+v", trap)
			}
			return nil
		}
	}
	if _, err := kvmIOCTL(vcpu, kvmRun, 0); err != nil {
		t.Fatal(err)
	}
	// Reject unsupported conduits and unprivileged callers before dispatch.
	binary.LittleEndian.PutUint64(run[96:], 1)
	if err := HandleKVMARM64SMCCC(vcpu, run, partition, 1, 0, validator(0x10060, uint64(ARM64SMCCCVendorHypervisorUID))); !errors.Is(err, ErrHypercallInstruction) {
		t.Fatalf("SMC exit accepted: %v", err)
	}
	binary.LittleEndian.PutUint64(run[96:], 0)
	var originalState uint64
	if err := kvmReg(vcpu, 264, &originalState, false); err != nil {
		t.Fatal(err)
	}
	userState := originalState &^ 15
	if err := kvmReg(vcpu, 264, &userState, true); err != nil {
		t.Fatal(err)
	}
	if err := HandleKVMARM64SMCCC(vcpu, run, partition, 1, 0, validator(0x10060, uint64(ARM64SMCCCVendorHypervisorUID))); !errors.Is(err, ErrHypercallInstruction) {
		t.Fatalf("EL0 caller accepted: %v", err)
	}
	if err := kvmReg(vcpu, 264, &originalState, true); err != nil {
		t.Fatal(err)
	}
	rejected := errors.New("caller denied")
	if err := HandleKVMARM64SMCCC(vcpu, run, partition, 1, 0, func(KVMARM64SMCCCTrap) error { return rejected }); !errors.Is(err, rejected) {
		t.Fatalf("validator did not reject call: %v", err)
	}
	if err := HandleKVMARM64SMCCC(vcpu, run, partition, 0, 0, validator(0x10060, uint64(ARM64SMCCCVendorHypervisorUID))); !errors.Is(err, vmbus.ErrStaleGeneration) {
		t.Fatalf("stale discovery accepted: %v", err)
	}
	if err := HandleKVMARM64SMCCC(vcpu, run, partition, 1, 0, validator(0x10060, uint64(ARM64SMCCCVendorHypervisorUID))); err != nil {
		t.Fatal(err)
	}
	uid, _ := ARM64SMCCCDiscovery(ARM64SMCCCVendorHypervisorUID)
	for i, want := range []uint64{6 << 32, 1 << 32, 4 << 32, 2 << 32, 0} {
		if _, err := kvmIOCTL(vcpu, kvmRun, 0); err != nil {
			t.Fatal(err)
		}
		expectedPC := []uint64{0x1007c, 0x100a0, 0x100b4, 0x100cc, 0x100e0}[i]
		if err := HandleKVMARM64SMCCC(vcpu, run, partition, 1, 0, validator(expectedPC, ARM64SMCCCFunction)); err != nil {
			t.Fatalf("Hyper-V call %d: %v", i, err)
		}
		if result := binary.LittleEndian.Uint64(run[88:]); result != want {
			t.Fatalf("Hyper-V call %d: result=%#x want=%#x", i, result, want)
		}
		if err := partition.Tick(1, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	slot := uint64(0x1000 + 2*slotSize)
	if read32(t, memory, slot+16) != vmbus.VersionResponse || read32(t, memory, slot+24) != 1 || injector.calls != 1 {
		t.Fatal("missing VMBus response or synthetic interrupt request")
	}
	if _, err := kvmIOCTL(vcpu, kvmRun, 0); err != nil {
		t.Fatal(err)
	}
	if reason, address := binary.LittleEndian.Uint32(run[8:]), binary.LittleEndian.Uint64(run[32:]); reason != 6 || address != uint64(len(mem)) || binary.LittleEndian.Uint32(run[40:]) != 0x1234 || binary.LittleEndian.Uint32(run[48:]) != 4 || run[52] != 1 {
		t.Fatalf("unexpected MMIO exit: reason=%d address=%#x", reason, address)
	}
	for j, want := range uid {
		if got := binary.LittleEndian.Uint64(mem[0x8060+j*8:]); got != want {
			t.Fatalf("guest discovery word %d: got %#x want %#x", j, got, want)
		}
	}
	if result, privileges := binary.LittleEndian.Uint64(mem[0x8048:]), binary.LittleEndian.Uint64(mem[0x8050:]); result != 6<<32 || privileges != 1<<1|1<<2|1<<6|1<<36|1<<37|1<<49 {
		t.Fatalf("guest early discovery: result=%#x privileges=%#x", result, privileges)
	}
	if got := binary.LittleEndian.Uint64(mem[0x8058:]); got != 0x123456 {
		t.Fatalf("guest reference counter %#x", got)
	}
	for i, want := range []uint64{1 << 32, 4 << 32, 2 << 32, 0} {
		if got := binary.LittleEndian.Uint64(mem[0x8000+i*8:]); got != want {
			t.Fatalf("guest observed hypercall %d result %#x, want %#x", i, got, want)
		}
	}
	if gotType, gotVersion := binary.LittleEndian.Uint32(mem[0x8020:]), binary.LittleEndian.Uint32(mem[0x8024:]); gotType != vmbus.VersionResponse || gotVersion != 1 {
		t.Fatalf("guest observed message type=%d response=%d", gotType, gotVersion)
	}
	if gotPage, gotSINT := binary.LittleEndian.Uint32(mem[0x8028:]), binary.LittleEndian.Uint32(mem[0x802c:]); gotPage != 0x1001 || gotSINT != 0x51 {
		t.Fatalf("guest read back page=%#x SINT=%#x", gotPage, gotSINT)
	}
	if got := binary.LittleEndian.Uint32(mem[0x8040:]); got != 18 {
		t.Fatalf("guest acknowledged interrupt %d, want PPI 18", got)
	}
	if got := binary.LittleEndian.Uint32(mem[0x8044:]); got != 1 {
		t.Fatalf("first IRQ count %d, want 1", got)
	}
	// Request offers through the partition after the guest has cleared its slot.
	// The resulting SynIC notification must be delivered without a held line.
	status, err := partition.PostMessage(1, hypercall(msg(vmbus.RequestOffers)))
	if err != nil || status != vmbus.Success {
		t.Fatalf("request offers: status=%v err=%v", status, err)
	}
	if err := partition.Tick(1, time.Now()); err != nil {
		t.Fatal(err)
	}
	if injector.calls != 2 {
		t.Fatalf("interrupt requests=%d, want 2", injector.calls)
	}
	if _, err := kvmIOCTL(vcpu, kvmRun, 0); err != nil {
		t.Fatal(err)
	}
	if reason, address := binary.LittleEndian.Uint32(run[8:]), binary.LittleEndian.Uint64(run[32:]); reason != 6 || address != uint64(len(mem)) {
		t.Fatalf("unexpected second MMIO exit: reason=%d address=%#x", reason, address)
	}
	if got := binary.LittleEndian.Uint32(mem[0x8030:]); got != vmbus.OfferChannel {
		t.Fatalf("guest observed second message %d, want offer", got)
	}
	if got := binary.LittleEndian.Uint32(mem[0x8044:]); got != 2 {
		t.Fatalf("second IRQ count %d, want 2", got)
	}
	// Both vCPUs execute guest code using the coordinator and latched kicks.
	probeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var tids [2]atomic.Int64
	var latch [2]*LatchedVPKick
	for i, mapping := range [][]byte{run, run2} {
		index := i
		word := (*uint32)(unsafe.Pointer(&mapping[0]))
		latch[i], err = NewLatchedVPKick(func(on bool) error {
			if on {
				atomic.OrUint32(word, 1<<8)
			} else {
				atomic.AndUint32(word, ^uint32(1<<8))
			}
			return nil
		}, func() error { return syscall.Tgkill(syscall.Getpid(), int(tids[index].Load()), syscall.SIGURG) })
		if err != nil {
			t.Fatal(err)
		}
	}
	// Hold a registered entry immediately before KVM_RUN, kick it, then let it
	// enter the kernel. The immediate-exit flag must prevent guest execution.
	beforeEntry, allowEntry, preDone := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		tids[0].Store(int64(syscall.Gettid()))
		preDone <- latch[0].Run(func() error { close(beforeEntry); <-allowEntry; _, err := kvmIOCTL(vcpu, kvmRun, 0); return err })
	}()
	<-beforeEntry
	if err := latch[0].Kick(); err != nil {
		close(allowEntry)
		t.Fatal(err)
	}
	close(allowEntry)
	if err := <-preDone; !errors.Is(err, syscall.EINTR) {
		t.Fatalf("pre-entry immediate exit: %v", err)
	}
	if atomic.LoadUint32((*uint32)(unsafe.Pointer(&mem[0x8034]))) != 0 {
		t.Fatal("guest entered despite pre-entry kick")
	}
	// Use the machine-owned run loops and shared quiescer.
	runners, quiescer := machine.VCPUs, machine.Quiescer
	// A kick before a coordinated entry is retained without entering KVM.
	if err := runners[0].Kick(); err != nil {
		t.Fatal(err)
	}
	if err := runners[0].Run(probeCtx, quiescer); !errors.Is(err, ErrVPKicked) {
		t.Fatalf("latched early kick: %v", err)
	}
	if atomic.LoadUint32((*uint32)(unsafe.Pointer(&mem[0x8034]))) != 0 {
		t.Fatal("guest entered despite early kick")
	}
	launch := func(_ int, vp uint32) (<-chan int, <-chan error) {
		ready, done := make(chan int, 1), make(chan error, 1)
		go func() { ready <- 1; done <- runners[vp].Run(probeCtx, quiescer) }()
		return ready, done
	}
	tidCh, running := launch(vcpu, 0)
	tidCh2, running2 := launch(vcpu2, 1)
	<-tidCh
	<-tidCh2
	started := (*uint32)(unsafe.Pointer(&mem[0x8034]))
	release := (*uint32)(unsafe.Pointer(&mem[0x8038]))
	started2 := (*uint32)(unsafe.Pointer(&mem[0x8080]))
	release2 := (*uint32)(unsafe.Pointer(&mem[0x8084]))
	releaseAll := func() { atomic.StoreUint32(release, 1); atomic.StoreUint32(release2, 1) }
	waitStarted := func() bool {
		deadline := time.Now().Add(3 * time.Second)
		for (atomic.LoadUint32(started) == 0 || atomic.LoadUint32(started2) == 0) && time.Now().Before(deadline) {
			runtime.Gosched()
		}
		return atomic.LoadUint32(started) != 0 && atomic.LoadUint32(started2) != 0
	}
	if !waitStarted() {
		releaseAll()
		t.Fatal("both vCPUs did not enter running handshake")
	}
	if err := machine.SetBootState(0, boot); !errors.Is(err, ErrConfig) {
		releaseAll()
		t.Fatalf("reset running vCPU: %v", err)
	}
	if err := machine.Close(); !errors.Is(err, ErrConfig) {
		releaseAll()
		t.Fatalf("closed a running machine: %v", err)
	}
	_, injectionErr := injector.Inject(0, 0x51)
	if !errors.Is(injectionErr, syscall.EBUSY) {
		releaseAll()
		t.Fatalf("running-vCPU injection: got %v, want EBUSY", injectionErr)
	}
	if err := runners[0].Kick(); err != nil {
		releaseAll()
		t.Fatal(err)
	}
	if err := <-running; !errors.Is(err, syscall.EINTR) {
		releaseAll()
		t.Fatalf("stopping target vCPU: %v", err)
	}
	_, injectionErr = injector.Inject(0, 0x51)
	if !errors.Is(injectionErr, syscall.EBUSY) {
		releaseAll()
		t.Fatalf("injection while second vCPU runs: got %v, want EBUSY", injectionErr)
	}
	atomic.StoreUint32(started, 0)
	tidCh, running = launch(vcpu, 0)
	<-tidCh
	if !waitStarted() {
		releaseAll()
		t.Fatal("target vCPU did not resume")
	}
	// The production injector performs its own stop-the-world operation.
	injector.backend = machine.Injector
	if err := partition.EOM(1, 0); err != nil {
		releaseAll()
		t.Fatal(err)
	}
	if got := read32(t, memory, slot+16); got != vmbus.AllOffersDelivered {
		releaseAll()
		t.Fatalf("third VMBus message %d, want all-offers-delivered", got)
	}
	pendingAfter := uint32(0)
	if err := testGICPending(gic, &pendingAfter, false); err != nil {
		releaseAll()
		t.Fatal(err)
	}
	if pendingAfter&(1<<20) == 0 || pendingAfter&(1<<18) == 0 {
		releaseAll()
		t.Fatalf("GIC pending bits lost: %#x", pendingAfter)
	}
	if injector.calls != 3 {
		releaseAll()
		t.Fatalf("interrupt requests=%d, want 3", injector.calls)
	}
	if err := <-running; !errors.Is(err, syscall.EINTR) {
		releaseAll()
		t.Fatalf("quiescing target vCPU: %v", err)
	}
	if err := <-running2; !errors.Is(err, syscall.EINTR) {
		releaseAll()
		t.Fatalf("quiescing second vCPU: %v", err)
	}
	_, running = launch(vcpu, 0)
	_, running2 = launch(vcpu2, 1)
	irqCount := (*uint32)(unsafe.Pointer(&mem[0x8044]))
	deadline := time.Now().Add(3 * time.Second)
	for atomic.LoadUint32(irqCount) < 3 && time.Now().Before(deadline) {
		runtime.Gosched()
	}
	count := atomic.LoadUint32(irqCount)
	releaseAll()
	if err := <-running; err != nil {
		t.Fatal(err)
	}
	if err := <-running2; err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("third IRQ count %d, want 3", count)
	}
	if reason, address := binary.LittleEndian.Uint32(run[8:]), binary.LittleEndian.Uint64(run[32:]); reason != 6 || address != uint64(len(mem)) {
		t.Fatalf("unexpected final MMIO exit: reason=%d address=%#x", reason, address)
	}
	if reason, address := binary.LittleEndian.Uint32(run2[8:]), binary.LittleEndian.Uint64(run2[32:]); reason != 6 || address != uint64(len(mem)) {
		t.Fatalf("unexpected second vCPU exit: reason=%d address=%#x", reason, address)
	}
	// Verify the VP-to-redistributor affinity is used for a second target.
	if accepted, err := injector.backend.Inject(1, 0x51); err != nil || !accepted {
		t.Fatalf("second-VP GIC injection: accepted=%v err=%v", accepted, err)
	}
	secondPending := uint32(0)
	var secondPin runtime.Pinner
	secondPin.Pin(&secondPending)
	defer secondPin.Unpin()
	secondAttr := kvmAttribute{Group: 5, Attribute: uint64(1)<<32 | 0x10200, Address: uint64(uintptr(unsafe.Pointer(&secondPending)))}
	if err := kvmPtr(gic, kvmGetAttribute, unsafe.Pointer(&secondAttr)); err != nil {
		t.Fatal(err)
	}
	runtime.KeepAlive(&secondPending)
	if secondPending&(1<<18) == 0 {
		t.Fatalf("second-VP PPI not pending: %#x", secondPending)
	}
	if err := machine.Close(); err != nil {
		t.Fatalf("machine close: %v", err)
	}
	if accepted, err := machine.Injector.Inject(0, 0x51); accepted || !errors.Is(err, ErrConfig) {
		t.Fatalf("inject after close: accepted=%v err=%v", accepted, err)
	}
	if err := machine.VCPUs[0].Kick(); !errors.Is(err, ErrConfig) {
		t.Fatalf("kick after close: %v", err)
	}
	if err := machine.VCPUs[0].Run(context.Background(), machine.Quiescer); !errors.Is(err, ErrConfig) {
		t.Fatalf("run after close: %v", err)
	}
	if _, _, err := machine.VCPUAccess(0); !errors.Is(err, ErrConfig) {
		t.Fatalf("access after close: %v", err)
	}
	if !partition.Snapshot().Bus.Connected {
		t.Fatal("guest hypercall did not connect VMBus")
	}
}

func TestKVMVCPUInvalidConfiguration(t *testing.T) {
	signal := func(int) error { return nil }
	for _, tc := range []struct {
		kvm, vcpu int
		vp        uint32
		mapping   []byte
		signal    func(int) error
	}{
		{-1, 0, 0, make([]byte, 8), signal},
		{0, -1, 0, make([]byte, 8), signal},
		{0, 0, 256, make([]byte, 8), signal},
		{0, 0, 0, nil, signal},
		{0, 0, 0, make([]byte, 8), nil},
	} {
		if _, err := NewKVMVCPU(tc.kvm, tc.vcpu, tc.vp, tc.mapping, tc.signal); !errors.Is(err, ErrConfig) {
			t.Fatalf("invalid setup accepted: %v", err)
		}
	}
}

func TestKVMGICPendingInjectorValidation(t *testing.T) {
	q, err := NewVPQuiescer([]func() error{func() error { return nil }, func() error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		ctx        context.Context
		fd         int
		q          *VPQuiescer
		vector     uint8
		ppi        uint32
		affinities []uint32
	}{
		{nil, 0, q, 0x51, 18, []uint32{0, 1}},
		{context.Background(), -1, q, 0x51, 18, []uint32{0, 1}},
		{context.Background(), 0, nil, 0x51, 18, []uint32{0, 1}},
		{context.Background(), 0, q, 15, 18, []uint32{0, 1}},
		{context.Background(), 0, q, 0x51, 32, []uint32{0, 1}},
		{context.Background(), 0, q, 0x51, 18, []uint32{0}},
		{context.Background(), 0, q, 0x51, 18, []uint32{0, 0}},
	} {
		if _, err := NewKVMGICPendingInjector(tc.ctx, tc.fd, tc.q, tc.vector, tc.ppi, tc.affinities); !errors.Is(err, ErrConfig) {
			t.Fatalf("invalid GIC injector accepted: %v", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	injector, err := NewKVMGICPendingInjector(ctx, 0, q, 0x51, 18, []uint32{0, 1})
	if err != nil {
		t.Fatal(err)
	}
	if accepted, err := injector.Inject(0, 0x51); accepted || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled injection: accepted=%v err=%v", accepted, err)
	}
	if accepted, err := injector.Inject(2, 0x51); accepted || !errors.Is(err, ErrConfig) {
		t.Fatalf("bad VP: accepted=%v err=%v", accepted, err)
	}
	if accepted, err := injector.Inject(0, 0x52); accepted || !errors.Is(err, ErrConfig) {
		t.Fatalf("bad vector: accepted=%v err=%v", accepted, err)
	}
}

func TestKVMARM64SMCCCExitValidation(t *testing.T) {
	p, _ := arm64Fixture(t)
	run := make([]byte, 104)
	validate := func(KVMARM64SMCCCTrap) error { t.Error("validator called for invalid exit"); return nil }
	if err := HandleKVMARM64SMCCC(-1, run, p, 1, 0, validate); !errors.Is(err, ErrConfig) {
		t.Fatalf("negative fd: %v", err)
	}
	if err := HandleKVMARM64SMCCC(0, run[:20], p, 1, 0, validate); !errors.Is(err, ErrConfig) {
		t.Fatalf("short mapping: %v", err)
	}
	if err := HandleKVMARM64SMCCC(0, run, p, 1, 0, nil); !errors.Is(err, ErrConfig) {
		t.Fatalf("missing validator: %v", err)
	}
	if err := HandleKVMARM64SMCCC(0, run, p, 1, 0, validate); !errors.Is(err, ErrHypercallInstruction) {
		t.Fatalf("non-hypercall exit: %v", err)
	}
	binary.LittleEndian.PutUint32(run[8:], 3)
	binary.LittleEndian.PutUint64(run[32:], ARM64SMCCCFunction)
	binary.LittleEndian.PutUint64(run[96:], 2)
	if err := HandleKVMARM64SMCCC(0, run, p, 1, 0, validate); !errors.Is(err, ErrHypercallInstruction) {
		t.Fatalf("AArch32 exit: %v", err)
	}
	binary.LittleEndian.PutUint64(run[96:], 0)
	binary.LittleEndian.PutUint64(run[32:], 0xdeadbeef)
	if err := HandleKVMARM64SMCCC(0, run, p, 1, 0, validate); !errors.Is(err, ErrHypercallInstruction) {
		t.Fatalf("unknown function: %v", err)
	}
}
