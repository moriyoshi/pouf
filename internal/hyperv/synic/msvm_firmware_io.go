// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import "fmt"

// MSVMFirmwareIOBase is the x86 MSVM firmware's selector port. The data
// register is four ports later. The firmware platform defines 32-bit accesses.
// Reference: Microsoft mu_msvm, BSD-2-Clause-Patent, MsvmPkgX64.dsc and
// MsvmPkg/Library/BiosDeviceLib/BiosDeviceLibCore.c.
const MSVMFirmwareIOBase uint16 = 0x28

// MSVMFirmwareIO adapts x86 I/O-port transactions to the shared firmware
// services. The VM owner must serialize the vCPUs and device work; individual
// port accesses do not make a selector/data pair atomic. This is a protocol
// component, not an x86 firmware execution backend.
type MSVMFirmwareIO struct {
	firmware     *MSVMFirmwareMMIO
	bootFinalize func(physicalAddressBits uint32) error
}

func NewMSVMFirmwareIO(firmware *MSVMFirmwareMMIO) (*MSVMFirmwareIO, error) {
	if firmware == nil {
		return nil, ErrConfig
	}
	return &MSVMFirmwareIO{firmware: firmware}, nil
}

// NewMSVMFirmwareIOWithBootFinalize enables the x86-only boot-finalization
// command. The callback must configure the VM's MTRRs for the supplied
// physical-address width, or return an error. It must not reenter this device.
// A failed or partially applied callback requires the VM owner to stop the VM.
func NewMSVMFirmwareIOWithBootFinalize(firmware *MSVMFirmwareMMIO, finalize func(uint32) error) (*MSVMFirmwareIO, error) {
	if finalize == nil {
		return nil, ErrConfig
	}
	port, err := NewMSVMFirmwareIO(firmware)
	if err != nil {
		return nil, err
	}
	port.bootFinalize = finalize
	return port, nil
}

// Access routes one complete 32-bit I/O operation. It updates data on reads.
// Unexpected ports and access sizes fail without changing the selected command.
func (p *MSVMFirmwareIO) Access(port uint16, data []byte, write bool) error {
	if p == nil || p.firmware == nil || len(data) != 4 {
		return ErrConfig
	}
	switch port {
	case MSVMFirmwareIOBase:
		return p.firmware.access(MSVMFirmwareMMIOBase, data, write, p.bootFinalize)
	case MSVMFirmwareIOBase + 4:
		return p.firmware.access(MSVMFirmwareMMIOBase+4, data, write, p.bootFinalize)
	default:
		return fmt.Errorf("invalid MSVM firmware I/O port %#x", port)
	}
}
