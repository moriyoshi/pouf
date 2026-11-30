// SPDX-License-Identifier: MIT OR Apache-2.0

// Package lapic defines an opt-in xAPIC compatibility policy for reproducing
// one observed EC2 m6a BSP firmware state. It is not a complete local APIC.
package lapic

// The values below are xAPIC register offsets and bit fields. The policy is
// based on the user's m6a observations recorded in
// .agents/docs/LTM/nitro-lapic-handoff-and-uefi-chainloader.md; it
// deliberately chooses deterministic dropping of the observed unreliable
// INIT/SIPI path.
// It does not claim to describe all Nitro instances or all interrupt modes.
const (
	SVR            uint32 = 0x0f0
	ICRLow         uint32 = 0x300
	LVTCMCI        uint32 = 0x2f0
	LVTTimer       uint32 = 0x320
	LVTThermal     uint32 = 0x330
	LVTPerformance uint32 = 0x340
	LVTLINT0       uint32 = 0x350
	LVTLINT1       uint32 = 0x360
	LVTError       uint32 = 0x370

	SoftwareEnable uint32 = 1 << 8
	LVTMask        uint32 = 1 << 16
	DeliveryBusy   uint32 = 1 << 12
	HandoffSVR     uint32 = 0xff
)

type WriteAction uint8

const (
	// Forward writes Value through the ordinary xAPIC implementation.
	Forward WriteAction = iota
	// SuppressICR latches Value as an idle ICR without dispatching an IPI or
	// introducing an ESR error. The backend must provide matching readback.
	SuppressICR
)

type Decision struct {
	Action WriteAction
	Value  uint32
	// MaskImplementedLVT requests masking every LVT implemented by the backend.
	// It is part of the same serialized operation as the SVR write.
	MaskImplementedLVT bool
}

// Handoff is applied to the BSP at the actual selected guest handoff point,
// after firmware has finished initializing its APIC. The VMM must apply the
// SVR and LVT updates atomically with respect to vCPUs and interrupt routing.
// A reset clears backend state; the VMM must invoke Handoff again at the next
// handoff rather than assuming the value survives firmware execution.
func Handoff() Decision {
	return Decision{Action: Forward, Value: HandoffSVR, MaskImplementedLVT: true}
}

func isLVT(offset uint32) bool {
	switch offset {
	case LVTCMCI, LVTTimer, LVTThermal, LVTPerformance, LVTLINT0, LVTLINT1, LVTError:
		return true
	default:
		return false
	}
}

// Write filters an xAPIC register write. bsp is true only for the bootstrap
// processor. currentSVR must be read from the backend immediately before this
// call under the same lock as the eventual write and interrupt delivery.
// All AP writes pass through. Other APIC behavior remains backend-owned.
func Write(bsp bool, offset, value, currentSVR uint32) Decision {
	result := Decision{Action: Forward, Value: value}
	if !bsp {
		return result
	}
	if offset == SVR {
		result.MaskImplementedLVT = value&SoftwareEnable == 0
		return result
	}
	if currentSVR&SoftwareEnable != 0 {
		return result
	}
	if isLVT(offset) {
		result.Value |= LVTMask
		return result
	}
	if offset == ICRLow {
		mode := (value >> 8) & 7
		if mode == 5 || mode == 6 { // INIT or STARTUP
			result.Action = SuppressICR
			result.Value &^= DeliveryBusy
		}
	}
	return result
}

// AcceptFixed reports whether a fixed interrupt addressed to this VP may be
// handed to the backend. On the disabled BSP the compatibility policy rejects
// it rather than queueing it for later delivery. NMI and other delivery modes
// are intentionally outside this observation-based subset.
func AcceptFixed(bsp bool, currentSVR uint32) bool {
	return !bsp || currentSVR&SoftwareEnable != 0
}
