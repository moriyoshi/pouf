// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"errors"

	"pouf/internal/hyperv/vmbus"
)

// ARM64 virtual-register and rep-call formats:
// https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/hypercalls/hvcallsetvpregisters
// https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/hypercalls/hvcallgetvpregisters
// https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/datatypes/hv_register_name
const (
	ARM64CallGetVPRegisters        uint64 = 0x50
	ARM64CallSetVPRegisters        uint64 = 0x51
	ARM64RegisterHypervisorVersion uint32 = 0x00000100
	ARM64RegisterPrivilegesInfo    uint32 = 0x00000200
	ARM64RegisterFeaturesInfo      uint32 = 0x00000201
	ARM64RegisterLimitsInfo        uint32 = 0x00000202
	ARM64RegisterHardwareInfo      uint32 = 0x00000203
	ARM64RegisterGuestOSID         uint32 = 0x00090002
	ARM64RegisterVPIndex           uint32 = 0x00090003
	ARM64RegisterTimeRefCount      uint32 = 0x00090004
	ARM64RegisterSINT0             uint32 = 0x000a0000
	ARM64RegisterControl           uint32 = 0x000a0010
	ARM64RegisterVersion           uint32 = 0x000a0011
	ARM64RegisterEventPage         uint32 = 0x000a0012
	ARM64RegisterMessagePage       uint32 = 0x000a0013
	ARM64RegisterEOM               uint32 = 0x000a0014
	ARM64RegisterStimer0Config     uint32 = 0x000b0000
	ARM64RegisterStimer3Count      uint32 = 0x000b0007

	// HV_STATUS values from the TLFS datatypes/hv_status table.
	arm64StatusAccessDenied     uint64 = 6
	arm64StatusInvalidPartition uint64 = 13
	arm64StatusInvalidVP        uint64 = 14
	arm64StatusInvalidSynIC     uint64 = 0x18
	arm64StatusInvalidRegister  uint64 = 0x50
	arm64SelfVP                 uint32 = 0xfffffffe
)

// ARM64Hypercall dispatches the bounded memory-based ARM64 register calls and
// the existing VMBus calls. The frontend must validate the HVC instruction,
// caller privilege and partition privileges, supply the correct guest VP and
// serialize guest mapping changes. Rep results include the total completed
// elements in bits 32..43. Register writes take effect in order; a later
// invalid element does not roll back earlier ones. Only VTL0 and the current
// partition are implemented. Fast calls use ExecuteARM64FastRegisterHVC. This
// interface is separate from the x64 hypercall overlay.
//
// Guest-caused rejections are returned as Hyper-V statuses: an input or
// output block outside guest RAM yields HV_STATUS_INVALID_PARAMETER, and a
// message-page change refused while a VMBus open reply is still in the old
// slot yields HV_STATUS_INVALID_SYNIC_STATE, so the guest can consume it and
// retry. Errors remain reserved for backend and lifecycle failures, including
// a failed access to memory that was validated as guest RAM.
func (p *Partition) ARM64Hypercall(generation uint64, caller uint32, control, input, output uint64) (uint64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.check(generation); err != nil {
		return 0, err
	}
	if caller >= p.vpCount || p.overlay != nil {
		return 0, ErrConfig
	}
	code := control & 0xffff
	if code != ARM64CallGetVPRegisters && code != ARM64CallSetVPRegisters {
		if p.guestOSID == 0 {
			return arm64StatusAccessDenied, nil
		}
		if size, ok := slowHypercallInput(control, input); ok && p.sink.memory.Validate(input, size) != nil {
			return uint64(vmbus.InvalidParameter), nil
		}
		status, err := p.hypercallLocked(generation, caller, control, input)
		return uint64(status), err
	}
	const repMask = uint64(0xfff)<<32 | uint64(0xfff)<<48
	if control & ^(uint64(0xffff)|repMask) != 0 {
		return uint64(vmbus.InvalidHypercallInput), nil
	}
	count, start := (control>>32)&0xfff, (control>>48)&0xfff
	if count == 0 || start >= count {
		return uint64(vmbus.InvalidHypercallInput), nil
	}
	itemSize := uint64(4)
	if code == ARM64CallSetVPRegisters {
		itemSize = 32
	}
	inputSize := uint64(16) + count*itemSize
	outputSize := uint64(0)
	if code == ARM64CallGetVPRegisters {
		outputSize = count * 16
	}
	if !arm64HypercallRange(input, inputSize) || (outputSize != 0 && !arm64HypercallRange(output, outputSize)) {
		return uint64(StatusInvalidAlignment), nil
	}
	if p.sink.memory.Validate(input, inputSize) != nil || (outputSize != 0 && p.sink.memory.Validate(output, outputSize) != nil) {
		return uint64(vmbus.InvalidParameter), nil
	}
	data := make([]byte, inputSize)
	if err := p.sink.memory.Read(input, data); err != nil {
		return 0, errors.Join(ErrHypercallMemory, err)
	}
	if binary.LittleEndian.Uint64(data) != ^uint64(0) {
		return arm64StatusInvalidPartition, nil
	}
	target := binary.LittleEndian.Uint32(data[8:])
	if target == arm64SelfVP {
		target = caller
	}
	if target >= p.vpCount {
		return arm64StatusInvalidVP, nil
	}
	if binary.LittleEndian.Uint32(data[12:]) != 0 {
		return uint64(vmbus.InvalidParameter), nil
	}
	completed := start
	for i := start; i < count; i++ {
		entry := data[16+i*itemSize:]
		name := binary.LittleEndian.Uint32(entry)
		if code == ARM64CallSetVPRegisters {
			if binary.LittleEndian.Uint32(entry[4:]) != 0 || binary.LittleEndian.Uint64(entry[8:]) != 0 || binary.LittleEndian.Uint64(entry[24:]) != 0 {
				return arm64StatusInvalidRegister | completed<<32, nil
			}
			status, err := p.arm64WriteRegisterLocked(generation, caller, target, name, binary.LittleEndian.Uint64(entry[16:]))
			if err != nil {
				return 0, err
			}
			if status != 0 {
				return status | completed<<32, nil
			}
		} else {
			value, status, err := p.arm64ReadRegisterLocked(generation, target, name)
			if err != nil {
				return 0, err
			}
			if status != 0 {
				return status | completed<<32, nil
			}
			var result [16]byte
			binary.LittleEndian.PutUint64(result[:], value)
			if err := p.sink.memory.Write(output+i*16, result[:]); err != nil {
				return 0, errors.Join(ErrHypercallMemory, err)
			}
		}
		completed++
	}
	return completed << 32, nil
}

// arm64ReadRegisterLocked and arm64WriteRegisterLocked share the same access
// checks between memory-based and fast register calls. p.mu must be held.
func (p *Partition) arm64ReadRegisterLocked(generation uint64, target uint32, name uint32) (uint64, uint64, error) {
	if p.guestOSID == 0 && name != ARM64RegisterGuestOSID && !arm64EarlyFeatureRegister(name) {
		return 0, arm64StatusAccessDenied, nil
	}
	switch name {
	case ARM64RegisterHypervisorVersion:
		return uint64(10<<16)<<32 | 17763, 0, nil
	case ARM64RegisterPrivilegesInfo:
		value := uint64(1<<2 | 1<<6 | 1<<36 | 1<<37 | 1<<49)
		if p.referenceCounter != nil {
			value |= 1 << 1
		}
		return value, 0, nil
	case ARM64RegisterFeaturesInfo:
		return uint64(0xffffffff) << 32, 0, nil
	case ARM64RegisterLimitsInfo:
		return uint64(p.vpCount), 0, nil
	case ARM64RegisterHardwareInfo:
		return 0, 0, nil
	case ARM64RegisterTimeRefCount:
		if p.referenceCounter == nil {
			return 0, arm64StatusInvalidRegister, nil
		}
		value, err := p.readReferenceCounter()
		return value, 0, err
	case ARM64RegisterGuestOSID:
		return p.guestOSID, 0, nil
	case ARM64RegisterVPIndex:
		return uint64(target), 0, nil
	default:
		msr, ok := arm64SynICMSR(name)
		if !ok || arm64TimerRegister(name) && !p.syntheticTimers {
			return 0, arm64StatusInvalidRegister, nil
		}
		value, err := p.readMSRLocked(generation, target, msr)
		return value, 0, err
	}
}
func (p *Partition) arm64WriteRegisterLocked(generation uint64, caller, target uint32, name uint32, value uint64) (uint64, error) {
	if p.guestOSID == 0 && name != ARM64RegisterGuestOSID {
		return arm64StatusAccessDenied, nil
	}
	if name == ARM64RegisterTimeRefCount && p.referenceCounter != nil {
		return uint64(vmbus.InvalidParameter), nil
	}
	if name == ARM64RegisterGuestOSID {
		if caller != 0 || target != 0 {
			return arm64StatusAccessDenied, nil
		}
		p.guestOSID = value
		return 0, nil
	}
	msr, ok := arm64SynICMSR(name)
	if !ok || arm64TimerRegister(name) && !p.syntheticTimers {
		return arm64StatusInvalidRegister, nil
	}
	// Direct delivery uses x86 APIC vectors; only message delivery is
	// implemented by this ARM64 interface.
	if arm64TimerRegister(name) && (name-ARM64RegisterStimer0Config)%2 == 0 && value&(timerDirect|timerVectorMask) != 0 {
		return arm64StatusInvalidRegister, nil
	}
	if err := p.writeMSRLocked(generation, target, msr, value); err != nil {
		switch {
		case errors.Is(err, ErrConfig):
			return arm64StatusInvalidRegister, nil
		case errors.Is(err, vmbus.ErrOpenReceiptPending):
			// The adapter is not failed; the guest must consume the
			// reply in its current message slot before moving the page.
			return arm64StatusInvalidSynIC, nil
		}
		return 0, err
	}
	return 0, nil
}

func arm64EarlyFeatureRegister(name uint32) bool {
	switch name {
	case ARM64RegisterHypervisorVersion, ARM64RegisterPrivilegesInfo, ARM64RegisterFeaturesInfo, ARM64RegisterLimitsInfo, ARM64RegisterHardwareInfo, ARM64RegisterTimeRefCount:
		return true
	default:
		return false
	}
}

func arm64HypercallRange(address, size uint64) bool {
	return address%8 == 0 && size > 0 && size <= pageSize && address <= ^uint64(0)-(size-1) && address%pageSize <= pageSize-size
}

func arm64TimerRegister(name uint32) bool {
	return name >= ARM64RegisterStimer0Config && name <= ARM64RegisterStimer3Count
}

func arm64SynICMSR(name uint32) (uint32, bool) {
	if arm64TimerRegister(name) {
		return MSRSTimer0Config + name - ARM64RegisterStimer0Config, true
	}
	if name >= ARM64RegisterSINT0 && name < ARM64RegisterSINT0+sintCount {
		return MSRSINT0 + name - ARM64RegisterSINT0, true
	}
	switch name {
	case ARM64RegisterControl:
		return MSRControl, true
	case ARM64RegisterVersion:
		return MSRVersion, true
	case ARM64RegisterEventPage:
		return MSREventPage, true
	case ARM64RegisterMessagePage:
		return MSRMessagePage, true
	case ARM64RegisterEOM:
		return MSREOM, true
	default:
		return 0, false
	}
}
