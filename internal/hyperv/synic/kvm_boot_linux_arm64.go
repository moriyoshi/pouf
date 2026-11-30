// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux && arm64

package synic

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	kvmARM64TTBR0EL1 = uint64(0x603000000013c100)
	kvmARM64TCREL1   = uint64(0x603000000013c102)
	kvmARM64MAIREL1  = uint64(0x603000000013c510)
	kvmARM64SCTLREL1 = uint64(0x603000000013c080)
)

// KVMARM64BootState is an explicit vCPU handoff state. When SystemRegisters
// is true, the caller is responsible for constructing valid translation tables
// and selecting system-register values that match its firmware and host CPU.
type KVMARM64BootState struct {
	X                                   [31]uint64
	SP, PC, PSTATE                      uint64
	SystemRegisters                     bool
	TTBR0EL1, TCREL1, MAIREL1, SCTLREL1 uint64
}

func kvmARM64SetRegister(fd int, id uint64, value uint64) error {
	var pin runtime.Pinner
	pin.Pin(&value)
	defer pin.Unpin()
	reg := kvmOneRegister{id: id, address: uint64(uintptr(unsafe.Pointer(&value)))}
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), kvmSetOneRegister, uintptr(unsafe.Pointer(&reg)))
	runtime.KeepAlive(&reg)
	runtime.KeepAlive(&value)
	if errno != 0 {
		return fmt.Errorf("set ARM64 register %#x: %w", id, errno)
	}
	return nil
}

// SetBootState installs an explicit state on a stopped vCPU. The VM owner
// must prevent concurrent entry or register access during the call. A failed
// KVM write can leave a partially updated state, so the owner must keep the
// vCPU stopped and discard or completely reinitialize it before execution.
func (m *KVMARM64Machine) SetBootState(vp uint32, s KVMARM64BootState) error {
	if m == nil || m.closed || vp >= uint32(len(m.VCPUs)) || m.VCPUs[vp].running.Load() || s.PC&3 != 0 || (s.PSTATE&15 != 4 && s.PSTATE&15 != 5) {
		return ErrConfig
	}
	fd := m.vcpuFDs[vp]
	for i, value := range s.X {
		if err := kvmARM64SetRegister(fd, kvmARM64CoreRegister|uint64(i)*2, value); err != nil {
			return err
		}
	}
	for _, r := range []struct{ offset, value uint64 }{{248, s.SP}, {256, s.PC}, {264, s.PSTATE}} {
		if err := kvmARM64SetRegister(fd, kvmARM64CoreRegister|r.offset/4, r.value); err != nil {
			return err
		}
	}
	if s.SystemRegisters {
		for _, r := range []struct{ id, value uint64 }{{kvmARM64TTBR0EL1, s.TTBR0EL1}, {kvmARM64TCREL1, s.TCREL1}, {kvmARM64MAIREL1, s.MAIREL1}, {kvmARM64SCTLREL1, s.SCTLREL1}} {
			if err := kvmARM64SetRegister(fd, r.id, r.value); err != nil {
				return err
			}
		}
	}
	return nil
}
