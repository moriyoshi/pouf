// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"fmt"
)

// These project-owned bootstrap programs initialize the single-vCPU PC
// diagnostic's paging and MTRRs before entering the MSVM SEC image.
//
//go:embed msvm_x64_bootstrap/64.bin
var msvmX64Bootstrap64 []byte

//go:embed msvm_x64_bootstrap/256.bin
var msvmX64Bootstrap256 []byte

//go:embed msvm_x64_bootstrap/1024.bin
var msvmX64Bootstrap1024 []byte

//go:embed msvm_x64_bootstrap/2048.bin
var msvmX64Bootstrap2048 []byte

//go:embed msvm_x64_bootstrap/3072.bin
var msvmX64Bootstrap3072 []byte

//go:embed msvm_x64_bootstrap/4096.bin
var msvmX64Bootstrap4096 []byte

//go:embed msvm_x64_bootstrap/2048-q35-probe.bin
var msvmX64BootstrapQ35Probe []byte

//go:embed msvm_x64_bootstrap/1024-q35-probe.bin
var msvmX64BootstrapQ35Probe1024 []byte

//go:embed msvm_x64_bootstrap/3072-q35-probe.bin
var msvmX64BootstrapQ35Probe3072 []byte

//go:embed msvm_x64_bootstrap/4096-q35-probe.bin
var msvmX64BootstrapQ35Probe4096 []byte

//go:embed msvm_x64_bootstrap/6144-q35-probe.bin
var msvmX64BootstrapQ35Probe6144 []byte

//go:embed msvm_x64_bootstrap/8192-q35-probe.bin
var msvmX64BootstrapQ35Probe8192 []byte

// BuildMSVMX64PCBootstrap returns a private, bootable bootstrap image for the
// single-vCPU PC diagnostic. layout must come from InspectMSVMX64Firmware for
// the actual firmware being loaded. The VM owner must match its RAM, CPU and
// device configuration to the bootstrap and firmware configuration, and check
// the bootstrap's MTRR initialization outcome. This does not start a VM or
// provide a general Azure firmware loader.
func BuildMSVMX64PCBootstrap(layout MSVMX64FirmwareLayout, memoryMiB uint32) ([]byte, error) {
	return buildMSVMX64PCBootstrap(layout, memoryMiB, false)
}

// BuildMSVMX64Q35ProbeBootstrap is restricted to the single-vCPU Q35 PCIe
// experiment. It maps the 2..4 GiB PCI hole uncached; 3/4/6/8 GiB use split RAM.
func BuildMSVMX64Q35ProbeBootstrap(layout MSVMX64FirmwareLayout, memoryMiB uint32) ([]byte, error) {
	if memoryMiB != 1024 && memoryMiB != 2048 && memoryMiB != 3072 && memoryMiB != 4096 && memoryMiB != 6144 && memoryMiB != 8192 {
		return nil, fmt.Errorf("unsupported x64 MSVM Q35 memory: %w", ErrConfig)
	}
	return buildMSVMX64PCBootstrap(layout, memoryMiB, true)
}

func buildMSVMX64PCBootstrap(layout MSVMX64FirmwareLayout, memoryMiB uint32, q35Probe bool) ([]byte, error) {
	if layout.ImageBase != MSVMX64FirmwareBase || (layout.ImageSize != 6<<20 && layout.ImageSize != 8<<20) {
		return nil, fmt.Errorf("invalid x64 MSVM firmware layout: %w", ErrConfig)
	}
	end := layout.ImageBase + layout.ImageSize
	if layout.BootFV != end-(128<<10) || layout.SECImageBase < layout.BootFV || layout.SECImageBase >= end || layout.SECEntry < layout.SECImageBase || layout.SECEntry >= end {
		return nil, fmt.Errorf("invalid x64 MSVM SEC bounds: %w", ErrConfig)
	}
	var template []byte
	switch memoryMiB {
	case 64:
		template = msvmX64Bootstrap64
	case 256:
		template = msvmX64Bootstrap256
	case 1024:
		template = msvmX64Bootstrap1024
		if q35Probe {
			template = msvmX64BootstrapQ35Probe1024
		}
	case 2048:
		template = msvmX64Bootstrap2048
		if q35Probe {
			template = msvmX64BootstrapQ35Probe
		}
	case 3072:
		template = msvmX64Bootstrap3072
		if q35Probe {
			template = msvmX64BootstrapQ35Probe3072
		}
	case 4096:
		template = msvmX64Bootstrap4096
		if q35Probe {
			template = msvmX64BootstrapQ35Probe4096
		}
	case 6144, 8192:
		if !q35Probe {
			return nil, fmt.Errorf("unsupported x64 MSVM PC memory: %w", ErrConfig)
		}
		if memoryMiB == 6144 {
			template = msvmX64BootstrapQ35Probe6144
		} else {
			template = msvmX64BootstrapQ35Probe8192
		}
	default:
		return nil, fmt.Errorf("unsupported x64 MSVM PC memory: %w", ErrConfig)
	}
	wantSize := 1536
	if q35Probe && memoryMiB == 8192 {
		wantSize = 2048
	}
	if len(template) != wantSize || template[510] != 0x55 || template[511] != 0xaa {
		return nil, fmt.Errorf("invalid x64 MSVM bootstrap template")
	}
	image := bytes.Clone(template)
	for _, value := range []struct{ marker, address uint64 }{
		{0x1122334455667788, layout.BootFV},
		{0x8877665544332211, layout.SECEntry},
	} {
		var marker [8]byte
		binary.LittleEndian.PutUint64(marker[:], value.marker)
		if bytes.Count(image, marker[:]) != 1 {
			return nil, fmt.Errorf("invalid x64 MSVM bootstrap marker")
		}
		binary.LittleEndian.PutUint64(image[bytes.Index(image, marker[:]):], value.address)
	}
	return image, nil
}
