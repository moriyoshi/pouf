// SPDX-License-Identifier: MIT OR Apache-2.0

package gvnic

// Register interface reference: DPDK gVNIC base definitions, MIT:
// https://github.com/DPDK/dpdk/blob/main/drivers/net/gve/base/gve_register.h

import "errors"

const (
	RegDeviceStatus      = 0x00
	RegDriverStatus      = 0x04
	RegMaxTXQueues       = 0x08
	RegMaxRXQueues       = 0x0c
	RegAdminPFN          = 0x10
	RegAdminDoorbell     = 0x14
	RegAdminEventCounter = 0x18
	RegDriverVersion     = 0x1f
	RegAdminBaseHigh     = 0x20
	RegAdminBaseLow      = 0x24
	RegAdminLength       = 0x28

	DeviceStatusLink  = 1 << 2
	DeviceStatusReset = 1 << 4
	DriverStatusRun   = 1 << 0
	DriverStatusReset = 1 << 1
)

var ErrRegister = errors.New("invalid gVNIC register operation")

// Registers models the big-endian BAR0 control interface, with a revision-0
// PFN path and a revision-1 address/length path. Values passed to Read32 and
// Write32 are host-order numbers; a PCI transport must use big-endian MMIO.
// The caller must serialize register, admin, reset, and DMA operations.
// Queue limits depend on MSI-X vectors and the page budget; the device remains
// experimental and does not implement the full gVNIC interface.
type Registers struct {
	mem               AdminMemory
	pageLimit         uint32
	mac               [6]byte
	admin             *AdminQueue
	base              uint64
	pfn, driverStatus uint32
	length            uint16
	driverVersion     uint8
	linkUp, reset     bool
	gqiVectors        uint32
	qplOnly           bool
}

// SetQPLOnly restricts queue negotiation to page-list addressing. It must be
// set before the admin queue is activated and persists across device resets.
func (r *Registers) SetQPLOnly() error {
	if r.admin != nil {
		return ErrRegister
	}
	r.qplOnly = true
	return nil
}

// EnableGQI opts in to the packet queue admin commands. A transport must
// implement their doorbell indices, MSI-X delivery and checked guest DMA.
func (r *Registers) EnableGQI(vectors uint32) error {
	if r.admin != nil || r.gqiVectors != 0 || vectors < 3 || vectors > 2048 || r.pageLimit < 3 {
		return ErrRegister
	}
	r.gqiVectors = vectors
	return nil
}

// GQI returns current queue state for the serialized transport, if enabled.
func (r *Registers) GQI() *GQIManager {
	if r.admin == nil {
		return nil
	}
	return r.admin.gqi
}

func NewRegisters(mem AdminMemory, pageLimit uint32, mac [6]byte) (*Registers, error) {
	if mem == nil || pageLimit == 0 || pageLimit > maxPages || mac == [6]byte{} || mac[0]&1 != 0 {
		return nil, ErrRegister
	}
	return &Registers{mem: mem, pageLimit: pageLimit, mac: mac, linkUp: true, reset: true}, nil
}

// SetLink updates the status bit and reports whether it changed. The
// transport is responsible for notifying the guest of a change.
func (r *Registers) SetLink(up bool) bool {
	changed := r.linkUp != up
	r.linkUp = up
	return changed
}

// Reset revokes all device-owned admin and page-list state. The transport must
// quiesce DMA and packet processing before calling it.
func (r *Registers) Reset() {
	if r.admin != nil {
		r.admin.Reset()
	}
	r.admin = nil
	r.base, r.pfn, r.driverStatus, r.length, r.driverVersion = 0, 0, 0, 0, 0
	r.reset = true
}

func (r *Registers) activate(base uint64) error {
	if r.admin != nil {
		return ErrRegister
	}
	q, err := NewAdminQueue(r.mem, r.pageLimit, base)
	if err != nil {
		return err
	}
	if err := q.EnableDiscovery(r.mac); err != nil {
		return err
	}
	q.qplOnly = r.qplOnly
	if r.gqiVectors != 0 {
		if _, err := q.EnableGQI(r.gqiVectors); err != nil {
			return err
		}
	}
	r.admin, r.reset = q, false
	return nil
}

func (r *Registers) Read32(offset uint32) (uint32, error) {
	switch offset {
	case RegDeviceStatus:
		var value uint32
		if r.linkUp {
			value |= DeviceStatusLink
		}
		if r.reset {
			value |= DeviceStatusReset
		}
		return value, nil
	case RegDriverStatus:
		return r.driverStatus, nil
	case RegMaxTXQueues, RegMaxRXQueues:
		if r.gqiVectors == 0 {
			return queueLimit(0), nil
		}
		return queueLimitForPages(r.gqiVectors, r.pageLimit), nil
	case RegAdminPFN:
		return r.pfn, nil
	case RegAdminEventCounter:
		if r.admin != nil {
			return r.admin.EventCounter(), nil
		}
		return 0, nil
	case RegAdminBaseHigh:
		return uint32(r.base >> 32), nil
	case RegAdminBaseLow:
		return uint32(r.base), nil
	default:
		return 0, ErrRegister
	}
}

func (r *Registers) Write32(offset, value uint32) error {
	switch offset {
	case RegAdminPFN:
		if value == 0 {
			r.Reset()
			return nil
		}
		if r.admin != nil {
			return ErrRegister
		}
		base := uint64(value) * PageSize
		if err := r.activate(base); err != nil {
			return err
		}
		r.pfn = value
		return nil
	case RegAdminBaseHigh, RegAdminBaseLow:
		if r.admin != nil {
			return ErrRegister
		}
		if offset == RegAdminBaseHigh {
			r.base = r.base&0xffffffff | uint64(value)<<32
		} else {
			r.base = r.base&0xffffffff00000000 | uint64(value)
		}
		return nil
	case RegDriverStatus:
		switch value {
		case DriverStatusReset:
			r.Reset()
			return nil
		case DriverStatusRun:
			if r.length != PageSize {
				return ErrRegister
			}
			if err := r.activate(r.base); err != nil {
				return err
			}
			r.driverStatus = value
			return nil
		default:
			return ErrRegister
		}
	case RegAdminDoorbell:
		if r.admin == nil {
			return ErrRegister
		}
		if err := r.admin.Doorbell(value); err != nil {
			return err
		}
		_, err := r.admin.Process(AdminRingDepth - 1)
		return err
	default:
		return ErrRegister
	}
}

func (r *Registers) Read16(offset uint32) (uint16, error) {
	if offset != RegAdminLength {
		return 0, ErrRegister
	}
	return r.length, nil
}

func (r *Registers) Write16(offset uint32, value uint16) error {
	if offset != RegAdminLength || r.admin != nil {
		return ErrRegister
	}
	r.length = value
	return nil
}

func (r *Registers) Read8(offset uint32) (uint8, error) {
	if offset != RegDriverVersion {
		return 0, ErrRegister
	}
	return r.driverVersion, nil
}

func (r *Registers) Write8(offset uint32, value uint8) error {
	if offset != RegDriverVersion {
		return ErrRegister
	}
	r.driverVersion = value
	return nil
}
