// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// MSVMWatchdog implements firmware watchdog registers. The caller must arrange
// Poll at Deadline even when all vCPUs are stopped; now must use VM time, so a
// paused VM does not consume the timer. The timeout callback should stop or
// reset the VM, must not reenter this object, and any error must stop the VM.
type MSVMWatchdog struct {
	mu                             sync.Mutex
	now                            func() time.Time
	timeout                        func() error
	config, count, configuredCount uint32
	deadline                       time.Time
	armed                          bool
}

func NewMSVMWatchdog(now func() time.Time, timeout func() error) (*MSVMWatchdog, error) {
	if now == nil || timeout == nil {
		return nil, errors.New("watchdog requires VM clock and timeout callback")
	}
	return &MSVMWatchdog{now: now, timeout: timeout, count: 120, configuredCount: 120}, nil
}

func (w *MSVMWatchdog) ReadFirmwareWatchdog(reg uint32) (uint32, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch reg {
	case 0x27:
		return w.config, nil
	case 0x28:
		return 1, nil
	case 0x29:
		return w.count, nil
	default:
		return 0, fmt.Errorf("invalid watchdog register %#x", reg)
	}
}
func (w *MSVMWatchdog) WriteFirmwareWatchdog(reg, value uint32) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch reg {
	case 0x27:
		if value & ^uint32(0x113) != 0 {
			return errors.New("unsupported watchdog config bits")
		}
		config := value & ^uint32(0x100)
		if value&0x100 == 0 {
			config |= w.config & 0x100
		}
		if config&3 == 3 && w.count == 0 {
			return errors.New("cannot start watchdog with zero count")
		}
		w.config = config
		if config&1 == 0 {
			w.count = 0
		}
		if config&3 == 3 {
			w.deadline = w.now().Add(time.Duration(w.count) * time.Second)
			w.count = w.configuredCount
			w.armed = true
		} else {
			w.armed = false
		}
		return nil
	case 0x29:
		w.count = value
		w.configuredCount = value
		return nil
	case 0x28:
		return errors.New("watchdog resolution is read-only")
	default:
		return fmt.Errorf("invalid watchdog register %#x", reg)
	}
}

// Deadline reports the armed VM-time deadline. Recompute after every register
// write, reset, or poll, and cancel any previously scheduled host timer.
func (w *MSVMWatchdog) Deadline() (time.Time, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.deadline, w.armed
}

// Poll executes the timeout action once if VM time reached the deadline.
func (w *MSVMWatchdog) Poll() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.armed || w.now().Before(w.deadline) {
		return nil
	}
	w.armed = false
	w.config &^= 3
	return w.timeout()
}

// Reset cancels the timer and restores register defaults.
func (w *MSVMWatchdog) Reset() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.config = 0
	w.count = 120
	w.configuredCount = 120
	w.armed = false
}
