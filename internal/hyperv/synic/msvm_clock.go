// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"errors"
	"sync"
	"time"

	"pouf/internal/hyperv/vmbus"
)

// MSVMClock implements ARM MSVM firmware GetTime and SetTime. SetTime affects
// only this clock instance; callers must persist its state separately if they
// need guest clock settings to survive VM destruction.
type MSVMClock struct {
	mu                  sync.Mutex
	memory              vmbus.Memory
	now                 func() time.Time
	hostBase, guestBase time.Time
	set                 bool
	timezone            int16
	daylight            byte
}

// NewMSVMClock takes a clock source that must be safe to call while the VM is
// running. time.Now is suitable and preserves elapsed monotonic time after Set.
func NewMSVMClock(memory vmbus.Memory, now func() time.Time) (*MSVMClock, error) {
	if memory == nil || now == nil {
		return nil, errors.New("MSVM clock requires memory and a clock source")
	}
	return &MSVMClock{memory: memory, now: now}, nil
}

// GetTime writes a packed VM_EFI_TIME response to guest RAM.
func (c *MSVMClock) GetTime(gpa uint64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if c.set {
		now = c.guestBase.Add(now.Sub(c.hostBase))
	}
	now = now.UTC()
	var p [24]byte
	if now.Year() < 1900 || now.Year() > 9999 {
		binary.LittleEndian.PutUint64(p[:], 1<<63|nvDevice)
		return c.memory.Write(gpa, p[:])
	}
	binary.LittleEndian.PutUint16(p[8:], uint16(now.Year()))
	p[10] = byte(now.Month())
	p[11] = byte(now.Day())
	p[12] = byte(now.Hour())
	p[13] = byte(now.Minute())
	p[14] = byte(now.Second())
	binary.LittleEndian.PutUint32(p[16:], uint32(now.Nanosecond()))
	binary.LittleEndian.PutUint16(p[20:], uint16(c.timezone))
	p[22] = c.daylight
	return c.memory.Write(gpa, p[:])
}

// SetTime validates the guest's EFI_TIME and writes its EFI status back.
func (c *MSVMClock) SetTime(gpa uint64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var p [24]byte
	if err := c.memory.Read(gpa, p[:]); err != nil {
		return err
	}
	year := int(binary.LittleEndian.Uint16(p[8:]))
	month, day := int(p[10]), int(p[11])
	hour, minute, second := int(p[12]), int(p[13]), int(p[14])
	ns := binary.LittleEndian.Uint32(p[16:])
	zone := int16(binary.LittleEndian.Uint16(p[20:]))
	daylight := p[22]
	valid := year >= 1900 && year <= 9999 && month >= 1 && month <= 12 && day >= 1 && day <= 31 && hour <= 23 && minute <= 59 && second <= 59 && ns < 1_000_000_000 && ((zone >= -1440 && zone <= 1440) || zone == 2047) && daylight&^byte(3) == 0
	if valid {
		guest := time.Date(year, time.Month(month), day, hour, minute, second, int(ns), time.UTC)
		valid = guest.Year() == year && int(guest.Month()) == month && guest.Day() == day
		if valid {
			c.guestBase = guest
			c.hostBase = c.now()
			c.set = true
			c.timezone = zone
			c.daylight = daylight
		}
	}
	status := uint64(0)
	if !valid {
		status = 1<<63 | nvInvalid
	}
	binary.LittleEndian.PutUint64(p[:], status)
	return c.memory.Write(gpa, p[:])
}
