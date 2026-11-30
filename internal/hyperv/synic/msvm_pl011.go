// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"fmt"
	"sync"
	"time"
)

const MSVMPL011ConsoleBase uint64 = 0xeffec000
const MSVMPL011SecondBase uint64 = 0xeffeb000

// These are absolute GIC interrupt IDs, not SPI indices.
const MSVMPL011ConsoleInterrupt uint32 = 33
const MSVMPL011SecondInterrupt uint32 = 34

// MSVMPL011 provides a bounded, interrupt-driven PL011-compatible serial port.
// TX is delivered synchronously to transmit; RX is fed by Receive. Callbacks
// must be bounded and must not reenter the device. The owner must stop the VM
// on callback errors and schedule Poll at the returned receive-timeout deadline.
// DMA and modem-status changes are not implemented.
type MSVMPL011 struct {
	mu                                   sync.Mutex
	base                                 uint64
	transmit                             func(byte) error
	interrupt                            func(bool) error
	now                                  func() time.Time
	clockHz                              uint64
	rx                                   []byte
	ibrd, fbrd, pendingIBRD, pendingFBRD uint32
	ilpr, lcr, control, ifls, mask, raw  uint32
	overrun, irq                         bool
	rxDeadline                           time.Time
	timerArmed                           bool
}

func NewMSVMPL011(base uint64, clockHz uint64, now func() time.Time, transmit func(byte) error, interrupt func(bool) error) (*MSVMPL011, error) {
	if base%4096 != 0 || base > ^uint64(0)-4096 || clockHz == 0 || clockHz > ^uint64(0)/64 || now == nil || transmit == nil || interrupt == nil {
		return nil, ErrConfig
	}
	// The Hyper-V platform initializes UARTs for SBSA console use.
	return &MSVMPL011{base: base, clockHz: clockHz, now: now, transmit: transmit, interrupt: interrupt, lcr: 0x10, control: 0x301, ifls: 0x12}, nil
}
func (u *MSVMPL011) capacity() int {
	if u.lcr&0x10 != 0 {
		return 32
	}
	return 1
}
func (u *MSVMPL011) rxThreshold() int {
	if u.lcr&0x10 == 0 {
		return 1
	}
	v := (u.ifls >> 3) & 7
	return [...]int{4, 8, 16, 24, 28, 16, 16, 16}[v]
}
func (u *MSVMPL011) updateIRQ() error {
	level := u.raw&u.mask != 0
	if level == u.irq {
		return nil
	}
	if err := u.interrupt(level); err != nil {
		return err
	}
	u.irq = level
	return nil
}
func (u *MSVMPL011) armRX() {
	if len(u.rx) == 0 {
		u.timerArmed = false
		u.raw &^= 0x40
		return
	}
	divisor := uint64(u.ibrd)*64 + uint64(u.fbrd)
	var duration time.Duration
	if divisor == 0 {
		duration = time.Millisecond
	} else {
		ns := (uint64(512) * divisor * uint64(time.Second)) / (64 * u.clockHz)
		if ns == 0 {
			ns = 1
		}
		duration = time.Duration(ns)
	}
	u.rxDeadline = u.now().Add(duration)
	u.timerArmed = true
}
func (u *MSVMPL011) updateRX() {
	if len(u.rx) >= u.rxThreshold() {
		u.raw |= 0x10
	} else {
		u.raw &^= 0x10
	}
}

// Receive places bytes into the RX FIFO and returns the number accepted. Bytes
// beyond capacity are dropped and set the overrun interrupt until cleared.
func (u *MSVMPL011) Receive(data []byte) (int, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.receive(data)
}

// ReceiveBuffered accepts only available FIFO space without indicating an
// overrun. The caller retains and retries the remaining bytes while the VM
// runs; unlike Receive, this models a flow-controlled host input queue.
func (u *MSVMPL011) ReceiveBuffered(data []byte) (int, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.control&0x201 != 0x201 {
		return 0, nil
	}
	return u.receive(data[:min(len(data), u.capacity()-len(u.rx))])
}
func (u *MSVMPL011) receive(data []byte) (int, error) {
	if u.control&0x201 != 0x201 {
		return 0, nil
	}
	n := min(len(data), u.capacity()-len(u.rx))
	u.rx = append(u.rx, data[:n]...)
	if n < len(data) {
		u.overrun = true
		u.raw |= 0x400
	}
	if n > 0 {
		u.armRX()
	}
	u.updateRX()
	return n, u.updateIRQ()
}

// Deadline and Poll are driven by VM time, including while the guest is idle.
func (u *MSVMPL011) Deadline() (time.Time, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.rxDeadline, u.timerArmed
}
func (u *MSVMPL011) Poll() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.timerArmed && !u.now().Before(u.rxDeadline) {
		u.timerArmed = false
		if len(u.rx) > 0 {
			u.raw |= 0x40
		}
	}
	return u.updateIRQ()
}

// Access handles aligned 1-, 2-, or 4-byte register accesses in the port's
// 4 KiB aperture. Reads zero-extend and writes use the low-order bits.
func (u *MSVMPL011) Access(addr uint64, data []byte, write bool) error {
	if (len(data) != 1 && len(data) != 2 && len(data) != 4) || addr < u.base || addr >= u.base+4096 || (addr-u.base)%4 != 0 {
		return fmt.Errorf("invalid PL011 access: %w", ErrConfig)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	offset := addr - u.base
	var value uint32
	if write {
		for i, b := range data {
			value |= uint32(b) << uint(8*i)
		}
		switch offset {
		case 0:
			if u.control&0x101 == 0x101 {
				if u.control&0x80 != 0 {
					_, err := u.receive([]byte{byte(value)})
					if err != nil {
						return err
					}
				} else if err := u.transmit(byte(value)); err != nil {
					return err
				}
				u.raw |= 0x20
			}
		case 4:
			u.overrun = false
		case 0x20:
			u.ilpr = value & 0xff
		case 0x24:
			u.pendingIBRD = value & 0xffff
		case 0x28:
			u.pendingFBRD = value & 0x3f
		case 0x2c:
			u.lcr = value & 0xff
			u.ibrd = u.pendingIBRD
			u.fbrd = u.pendingFBRD
			if len(u.rx) > u.capacity() {
				u.rx = u.rx[:u.capacity()]
			}
			u.updateRX()
			u.armRX()
		case 0x30:
			u.control = value & 0xff87
		case 0x34:
			u.ifls = value & 0x3f
			u.updateRX()
		case 0x38:
			u.mask = value & 0x7ff
		case 0x44:
			u.raw &^= value & 0x7ff
			if value&0x400 != 0 {
				u.overrun = false
			}
		case 0x48:
			if value&7 != 0 {
				return fmt.Errorf("PL011 DMA unsupported: %w", ErrConfig)
			}
		default:
			return fmt.Errorf("unsupported PL011 register write %#x: %w", offset, ErrConfig)
		}
		return u.updateIRQ()
	}
	switch offset {
	case 0:
		if len(u.rx) > 0 {
			value = uint32(u.rx[0])
			u.rx = u.rx[1:]
			u.updateRX()
			// A partial read does not clear an asserted receive timeout or
			// restart the no-receive timer. Emptying the FIFO clears it.
			if len(u.rx) == 0 {
				u.armRX()
			}
		}
	case 4:
		if u.overrun {
			value = 8
		}
	case 0x18:
		value = 0x87
		if len(u.rx) == 0 {
			value |= 0x10
		}
		if len(u.rx) >= u.capacity() {
			value |= 0x40
		}
	case 0x20:
		value = u.ilpr
	case 0x24:
		value = u.ibrd
	case 0x28:
		value = u.fbrd
	case 0x2c:
		value = u.lcr
	case 0x30:
		value = u.control
	case 0x34:
		value = u.ifls
	case 0x38:
		value = u.mask
	case 0x3c:
		value = u.raw
	case 0x40:
		value = u.raw & u.mask
	case 0x48:
		value = 0
	case 0xfe0, 0xfe4, 0xfe8, 0xfec:
		value = [...]uint32{0x11, 0x10, 0x34, 0}[(offset-0xfe0)/4]
	case 0xff0, 0xff4, 0xff8, 0xffc:
		value = [...]uint32{0x0d, 0xf0, 0x05, 0xb1}[(offset-0xff0)/4]
	default:
		return fmt.Errorf("unsupported PL011 register read %#x: %w", offset, ErrConfig)
	}
	var raw [4]byte
	binary.LittleEndian.PutUint32(raw[:], value)
	copy(data, raw[:])
	return u.updateIRQ()
}
