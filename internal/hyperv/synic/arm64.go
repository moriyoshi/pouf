// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

// ARM64 hypercall register conventions:
// https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/hypercall-interface
const ARM64SMCCCFunction uint64 = 0x46000001

// DecodeARM64HVC maps the first four guest registers at a trapped HVC to
// the control and first input values. Use DecodeARM64HVCRegisters when a
// hypercall also has an output parameter block.
func DecodeARM64HVC(immediate uint16, registers [4]uint64) (control, input uint64, err error) {
	control, input, _, err = DecodeARM64HVCRegisters(immediate, registers)
	return control, input, err
}

// DecodeARM64HVCRegisters decodes the SMCCC HVC #0 and legacy HVC #1
// conventions. The frontend must verify the actual instruction, caller
// privilege, and partition privileges, and handle result registers and
// guest exceptions. ARM64Hypercall enforces its supported guest identity rules.
func DecodeARM64HVCRegisters(immediate uint16, registers [4]uint64) (control, input, output uint64, err error) {
	switch immediate {
	case 0:
		if registers[0] != ARM64SMCCCFunction {
			return 0, 0, 0, ErrHypercallInstruction
		}
		return registers[1], registers[2], registers[3], nil
	case 1:
		return registers[0], registers[1], registers[2], nil
	default:
		return 0, 0, 0, ErrHypercallInstruction
	}
}

// ARM64SMCCCVendorHypervisorUID is the SMCCC vendor-hypervisor UID query.
// ARM DEN0028 specifies this 32-bit fast-call function identifier; Microsoft's
// feature-discovery documentation specifies the returned Hyper-V identity.
const ARM64SMCCCVendorHypervisorUID uint32 = 0x8600ff01

// ARM64SMCCCDiscovery handles the vendor-hypervisor UID query. The frontend
// must validate the guest's SMCCC conduit, privilege and HVC immediate before
// calling it, and return all four values in X0-X3. Unrecognized function IDs
// are left to the frontend's other SMCCC handlers.
func ARM64SMCCCDiscovery(function uint32) (result [4]uint64, handled bool) {
	if function != ARM64SMCCCVendorHypervisorUID {
		return result, false
	}
	return [4]uint64{0x4d32ba58, 0xcd244764, 0x8eef6c75, 0x16597024}, true
}

// ExecuteARM64HVC handles the supported HVC conventions and returns updated
// X0-X3. The frontend must validate the instruction and caller privilege, and
// must route other SMCCC services elsewhere. Hypercall failures leave the input
// register values untouched; a Hyper-V status is returned in X0 on success.
func (p *Partition) ExecuteARM64HVC(generation uint64, vp uint32, immediate uint16, registers [4]uint64) ([4]uint64, error) {
	if immediate == 0 && uint32(registers[0]) == ARM64SMCCCVendorHypervisorUID {
		p.mu.Lock()
		defer p.mu.Unlock()
		if err := p.check(generation); err != nil {
			return registers, err
		}
		if vp >= p.vpCount || p.overlay != nil {
			return registers, ErrConfig
		}
		result, _ := ARM64SMCCCDiscovery(uint32(registers[0]))
		return result, nil
	}
	control, input, output, err := DecodeARM64HVCRegisters(immediate, registers)
	if err != nil {
		return registers, err
	}
	result, err := p.ARM64Hypercall(generation, vp, control, input, output)
	if err != nil {
		return registers, err
	}
	registers[0] = result
	return registers, nil
}
