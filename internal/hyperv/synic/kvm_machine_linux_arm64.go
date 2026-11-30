// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	kvmAPIVersionRequest      = 0xae00
	kvmCreateVMRequest        = 0xae01
	kvmVCPUMmapSizeRequest    = 0xae04
	kvmCreateVCPURequest      = 0xae41
	kvmSetMemoryRequest       = 0x4020ae46
	kvmCreateDeviceRequest    = 0xc00caee0
	kvmPreferredTargetRequest = 0x8020aeaf
	kvmVCPUInitRequest        = 0x4020aeae
	kvmARM64MPIDR             = uint64(0x603000000013c005)
)

type kvmMachineMemoryRegion struct {
	slot, flags       uint32
	guest, size, host uint64
}
type kvmMachineDevice struct{ kind, fd, flags uint32 }
type kvmMachineSMCCCFilter struct {
	base, count uint32
	action      uint8
	padding     [15]byte
}

// KVMARM64MachineConfig describes the fixed RAM and interrupt-controller
// topology for the initial ARM64 KVM backend. RAM is borrowed and must be
// writable mmap-backed memory; the caller retains ownership. The signal
// callback must reliably interrupt the given pinned vCPU thread. The owner
// supplies firmware, boot registers, exit handling, virtual clock and devices.
type KVMARM64MachineConfig struct {
	RAM []KVMRAMRegion
	// RemappableRAM, when supplied, must be the sole GPA-zero RAM region.
	// Its owner retains it until the machine and overlay users have stopped.
	RemappableRAM              *KVMRemappableRAM
	VPs                        uint32
	Distributor, Redistributor uint64
	SynICVector                uint8
	SynICPPI                   uint32
	// Timer PPIs are GIC interrupt IDs. Set both to match the guest's
	// firmware tables, or leave both zero to use KVM's defaults.
	VirtualTimerPPI, PhysicalTimerPPI uint32
	Interrupt                         func(tid int) error
	// LegacySMCCCControls forwards the limited legacy ABI controls. The caller
	// must pair this with the corresponding dispatcher and compatible firmware.
	LegacySMCCCControls bool
	// PSCI enables PSCI 0.2 and leaves secondary vCPUs powered off until
	// the guest starts them with CPU_ON. It does not schedule those vCPUs.
	PSCI bool
}

// KVMARM64Machine owns its KVM descriptors and run mappings, but not guest RAM.
// Its owner must prevent new runs, stop all vCPUs and quiesce devices and
// callbacks before Close. Borrowed fds and mappings must not be closed or
// unmapped by callers. This type does not implement firmware or a boot loader.
type KVMARM64Machine struct {
	Memory                     *KVMGuestMemory
	VCPUs                      []*KVMVCPU
	Quiescer                   *VPQuiescer
	Injector                   *KVMGICPendingInjector
	kvmFD, vmFD, gicFD         int
	distributor, redistributor uint64
	vcpuFDs                    []int
	runMappings                [][]byte
	ramPins                    runtime.Pinner
	closed                     bool
	legacySMCCC                bool
	psci                       bool
	remappableRAM              *KVMRemappableRAM
}

func machineIOCTL(fd int, request, arg uintptr) (uintptr, error) {
	result, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), request, arg)
	if errno != 0 {
		return 0, fmt.Errorf("KVM ioctl %#x: %w", request, errno)
	}
	return result, nil
}
func machinePtr(fd int, request uintptr, ptr unsafe.Pointer) error {
	_, err := machineIOCTL(fd, request, uintptr(ptr))
	runtime.KeepAlive(ptr)
	return err
}
func machineDeviceAttr(fd int, group uint32, attr uint64, value *uint64) error {
	a := kvmGICAttribute{group: group, attribute: attr}
	var pin runtime.Pinner
	if value != nil {
		pin.Pin(value)
		defer pin.Unpin()
		a.address = uint64(uintptr(unsafe.Pointer(value)))
	}
	err := machinePtr(fd, kvmSetDeviceAttributeRequest, unsafe.Pointer(&a))
	runtime.KeepAlive(value)
	return err
}
func machineTimerPPI(fd int, attr uint64, ppi uint32) error {
	var pin runtime.Pinner
	pin.Pin(&ppi)
	defer pin.Unpin()
	a := kvmGICAttribute{group: 1, attribute: attr, address: uint64(uintptr(unsafe.Pointer(&ppi)))}
	err := machinePtr(fd, kvmSetDeviceAttributeRequest, unsafe.Pointer(&a))
	runtime.KeepAlive(&ppi)
	return err
}
func machineSMCCCFilter(fd int, function uint32) error {
	filter := kvmMachineSMCCCFilter{base: function, count: 1, action: 2}
	var pin runtime.Pinner
	pin.Pin(&filter)
	defer pin.Unpin()
	attr := kvmGICAttribute{address: uint64(uintptr(unsafe.Pointer(&filter)))}
	err := machinePtr(fd, kvmSetDeviceAttributeRequest, unsafe.Pointer(&attr))
	runtime.KeepAlive(&filter)
	return err
}
func machineGetMPIDR(fd int) (uint64, error) {
	var value uint64
	var pin runtime.Pinner
	pin.Pin(&value)
	defer pin.Unpin()
	reg := kvmOneRegister{id: kvmARM64MPIDR, address: uint64(uintptr(unsafe.Pointer(&value)))}
	err := machinePtr(fd, kvmGetOneRegister, unsafe.Pointer(&reg))
	runtime.KeepAlive(&value)
	return value, err
}

// MPIDR returns the architectural affinity of a stopped vCPU for firmware
// topology tables. The owner must serialize this with vCPU and VM operations.
func (m *KVMARM64Machine) MPIDR(vp uint32) (uint64, error) {
	if m == nil || m.closed || vp >= uint32(len(m.VCPUs)) || m.VCPUs[vp].running.Load() {
		return 0, ErrConfig
	}
	return machineGetMPIDR(m.vcpuFDs[vp])
}
func overlaps(a, sizeA, b, sizeB uint64) bool { return a < b+sizeB && b < a+sizeA }

// NewKVMARM64Machine creates a KVM VM, registers its fixed RAM, enables the two
// Hyper-V SMCCC filters, initializes all vCPUs and a GICv3, and wires the vCPU
// coordinator and fixed-vector PPI injector. Failure closes created KVM objects;
// it never unmaps the caller's RAM. All vCPUs start stopped. This setup exposes
// no guest firmware or VMBus device discovery on its own. ctx is used for
// injector cancellation; canceling it does not stop running vCPUs.
func NewKVMARM64Machine(ctx context.Context, c KVMARM64MachineConfig) (_ *KVMARM64Machine, err error) {
	if ctx == nil || c.VPs == 0 || c.VPs > 256 || c.Interrupt == nil || c.SynICVector < 16 || c.SynICPPI < 16 || c.SynICPPI > 31 || c.Distributor%65536 != 0 || c.Redistributor%65536 != 0 {
		return nil, ErrConfig
	}
	if c.VirtualTimerPPI != 0 || c.PhysicalTimerPPI != 0 {
		if c.VirtualTimerPPI < 16 || c.VirtualTimerPPI > 31 || c.PhysicalTimerPPI < 16 || c.PhysicalTimerPPI > 31 || c.VirtualTimerPPI == c.PhysicalTimerPPI || c.VirtualTimerPPI == c.SynICPPI || c.PhysicalTimerPPI == c.SynICPPI {
			return nil, ErrConfig
		}
	}
	const distSize = uint64(65536)
	redistSize := uint64(c.VPs) * 131072
	if c.Distributor > ^uint64(0)-distSize || c.Redistributor > ^uint64(0)-redistSize || overlaps(c.Distributor, distSize, c.Redistributor, redistSize) {
		return nil, ErrConfig
	}
	memory, err := NewKVMGuestMemory(c.RAM)
	if err != nil {
		return nil, err
	}
	if c.RemappableRAM != nil {
		owned := c.RemappableRAM.Bytes()
		if len(memory.regions) != 1 || memory.regions[0].GPA != 0 || len(owned) == 0 || len(owned) != len(memory.regions[0].Data) || &owned[0] != &memory.regions[0].Data[0] {
			return nil, ErrConfig
		}
	}
	for _, r := range memory.regions {
		size := uint64(len(r.Data))
		if overlaps(r.GPA, size, c.Distributor, distSize) || overlaps(r.GPA, size, c.Redistributor, redistSize) {
			return nil, ErrConfig
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m := &KVMARM64Machine{Memory: memory, kvmFD: -1, vmFD: -1, gicFD: -1, distributor: c.Distributor, redistributor: c.Redistributor, psci: c.PSCI, remappableRAM: c.RemappableRAM}
	defer func() {
		if err != nil {
			_ = m.Close()
		}
	}()
	m.kvmFD, err = syscall.Open("/dev/kvm", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	version, err := machineIOCTL(m.kvmFD, kvmAPIVersionRequest, 0)
	if err != nil {
		return nil, err
	}
	if version != 12 {
		return nil, fmt.Errorf("unsupported KVM API version %d", version)
	}
	slots, err := machineIOCTL(m.kvmFD, kvmCheckExtensionRequest, 10)
	if err != nil {
		return nil, err
	}
	if slots == 0 || uint64(len(memory.regions)) > uint64(slots) {
		return nil, fmt.Errorf("KVM memory slots unavailable: %w", ErrConfig)
	}
	raw, err := machineIOCTL(m.kvmFD, kvmCreateVMRequest, 0)
	if err != nil {
		return nil, err
	}
	m.vmFD = int(raw)
	filters := []uint32{uint32(ARM64SMCCCFunction), ARM64SMCCCVendorHypervisorUID}
	if c.LegacySMCCCControls {
		filters = append(filters, legacySMCCCControls[:]...)
		m.legacySMCCC = true
	}
	for _, id := range filters {
		if err = machineSMCCCFilter(m.vmFD, id); err != nil {
			return nil, err
		}
	}
	for i, r := range memory.regions {
		m.ramPins.Pin(&r.Data[0])
		region := kvmMachineMemoryRegion{slot: uint32(i), guest: r.GPA, size: uint64(len(r.Data)), host: uint64(uintptr(unsafe.Pointer(&r.Data[0])))}
		if err = machinePtr(m.vmFD, kvmSetMemoryRequest, unsafe.Pointer(&region)); err != nil {
			return nil, err
		}
		runtime.KeepAlive(r.Data)
	}
	device := kvmMachineDevice{kind: 7}
	if err = machinePtr(m.vmFD, kvmCreateDeviceRequest, unsafe.Pointer(&device)); err != nil {
		return nil, err
	}
	m.gicFD = int(device.fd)
	dist, redist := c.Distributor, c.Redistributor
	if err = machineDeviceAttr(m.gicFD, 0, 2, &dist); err != nil {
		return nil, err
	}
	if err = machineDeviceAttr(m.gicFD, 0, 3, &redist); err != nil {
		return nil, err
	}
	var target [8]uint32
	if err = machinePtr(m.vmFD, kvmPreferredTargetRequest, unsafe.Pointer(&target)); err != nil {
		return nil, err
	}
	size, err := machineIOCTL(m.kvmFD, kvmVCPUMmapSizeRequest, 0)
	if err != nil {
		return nil, err
	}
	if size < 104 || size > 16<<20 {
		return nil, fmt.Errorf("invalid KVM run mapping size %d", size)
	}
	affinities := make([]uint32, c.VPs)
	for vp := uint32(0); vp < c.VPs; vp++ {
		raw, e := machineIOCTL(m.vmFD, kvmCreateVCPURequest, uintptr(vp))
		if e != nil {
			return nil, e
		}
		fd := int(raw)
		m.vcpuFDs = append(m.vcpuFDs, fd)
		vcpuTarget := target
		if c.PSCI {
			vcpuTarget[1] |= 1 << 2 // KVM_ARM_VCPU_PSCI_0_2
			if vp != 0 {
				vcpuTarget[1] |= 1 << 0 // KVM_ARM_VCPU_POWER_OFF
			}
		}
		if e = machinePtr(fd, kvmVCPUInitRequest, unsafe.Pointer(&vcpuTarget)); e != nil {
			return nil, e
		}
		mpidr, e := machineGetMPIDR(fd)
		if e != nil {
			return nil, e
		}
		affinities[vp] = uint32(mpidr&0xffffff) | uint32((mpidr>>8)&0xff000000)
		mapping, e := syscall.Mmap(fd, 0, int(size), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
		if e != nil {
			return nil, e
		}
		m.runMappings = append(m.runMappings, mapping)
		vcpu, e := NewKVMVCPU(m.kvmFD, fd, vp, mapping, c.Interrupt)
		if e != nil {
			return nil, e
		}
		m.VCPUs = append(m.VCPUs, vcpu)
	}
	if c.VirtualTimerPPI != 0 {
		if err = machineTimerPPI(m.vcpuFDs[0], 0, c.VirtualTimerPPI); err != nil {
			return nil, fmt.Errorf("configure virtual timer PPI: %w", err)
		}
		if err = machineTimerPPI(m.vcpuFDs[0], 1, c.PhysicalTimerPPI); err != nil {
			return nil, fmt.Errorf("configure physical timer PPI: %w", err)
		}
	}
	if err = machineDeviceAttr(m.gicFD, 4, 0, nil); err != nil {
		return nil, err
	}
	kicks := make([]func() error, len(m.VCPUs))
	for i, v := range m.VCPUs {
		kicks[i] = v.Kick
	}
	m.Quiescer, err = NewVPQuiescer(kicks)
	if err != nil {
		return nil, err
	}
	m.Injector, err = NewKVMGICPendingInjector(ctx, m.gicFD, m.Quiescer, c.SynICVector, c.SynICPPI, affinities)
	if err != nil {
		return nil, err
	}
	return m, nil
}

// VCPUAccess returns a borrowed vCPU fd and run mapping for register setup and
// exit handling. The owner must use them only while that vCPU is stopped.
func (m *KVMARM64Machine) VCPUAccess(vp uint32) (int, []byte, error) {
	if m.closed || vp >= uint32(len(m.vcpuFDs)) {
		return -1, nil, ErrConfig
	}
	return m.vcpuFDs[vp], m.runMappings[vp], nil
}

// Close releases machine-owned resources. The caller must quiesce all users
// first; Close is idempotent but not concurrent with any other machine method.
func (m *KVMARM64Machine) Close() error {
	if m == nil || m.closed {
		return nil
	}
	for _, vp := range m.VCPUs {
		if vp.running.Load() {
			return fmt.Errorf("vCPU still active: %w", ErrConfig)
		}
	}
	m.closed = true
	if m.Injector != nil {
		m.Injector.closed.Store(true)
	}
	for _, vp := range m.VCPUs {
		vp.closed.Store(true)
	}
	var result error
	for _, mapping := range m.runMappings {
		result = errors.Join(result, syscall.Munmap(mapping))
	}
	for _, fd := range m.vcpuFDs {
		result = errors.Join(result, syscall.Close(fd))
	}
	if m.gicFD >= 0 {
		result = errors.Join(result, syscall.Close(m.gicFD))
	}
	if m.vmFD >= 0 {
		result = errors.Join(result, syscall.Close(m.vmFD))
	}
	if m.kvmFD >= 0 {
		result = errors.Join(result, syscall.Close(m.kvmFD))
	}
	m.ramPins.Unpin()
	return result
}
