// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"sync"
	"time"
)

// VMClock tracks elapsed host monotonic time while the VM is running. It
// starts paused at the source's initial wall time. The owner must stop vCPUs
// and device workers before Pause, and call Resume before starting them; it
// must also serialize these transitions with VM lifecycle operations. The
// source must provide monotonic elapsed time (as time.Now does) and must not
// reenter this clock. This is a device clock, not the KVM architectural timer.
type VMClock struct {
	mu        sync.Mutex
	source    func() time.Time
	current   time.Time
	origin    time.Time
	anchor    time.Time
	running   bool
	lastTicks uint64
	ticksRead bool
}

func NewVMClock(source func() time.Time) (*VMClock, error) {
	if source == nil {
		return nil, ErrConfig
	}
	now := source()
	return &VMClock{source: source, current: now, origin: now, anchor: now}, nil
}

// NewVMClockAt is NewVMClock with virtual time starting at start instead of
// the source's initial wall time, for a pinned guest clock. Virtual time then
// advances from start by the source's elapsed time while running, exactly as
// NewVMClock's does from its initial reading; the reference counter still
// starts at zero.
func NewVMClockAt(source func() time.Time, start time.Time) (*VMClock, error) {
	if source == nil || start.IsZero() {
		return nil, ErrConfig
	}
	return &VMClock{source: source, current: start, origin: start, anchor: source()}, nil
}

func (c *VMClock) advance() {
	if !c.running {
		return
	}
	now := c.source()
	// A faulty or adjustable source must not move device time backwards or
	// count the same interval twice after a backwards step.
	if delta := now.Sub(c.anchor); delta > 0 {
		c.current = c.current.Add(delta)
		c.anchor = now
	}
}

// Now returns the current virtual time. Calls are safe across device workers.
func (c *VMClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.advance()
	return c.current
}

// Running reports whether Resume has started virtual time.
func (c *VMClock) Running() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.running
}

// ReferenceCounter returns partition-relative 100 ns ticks. While running,
// consecutive reads advance at least one tick even when the source resolution
// is coarser; while paused, reads do not advance. The VM owner must prevent
// guest reads while paused and preserve this clock across partition resets.
func (c *VMClock) ReferenceCounter() (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.advance()
	ticks := uint64(c.current.Sub(c.origin) / (100 * time.Nanosecond))
	if c.ticksRead && ticks <= c.lastTicks {
		ticks = c.lastTicks
		if c.running {
			if ticks == ^uint64(0) {
				return 0, ErrConfig
			}
			ticks++
		}
	}
	c.lastTicks, c.ticksRead = ticks, true
	return ticks, nil
}

// Resume starts advancing virtual time; repeated calls leave it running.
func (c *VMClock) Resume() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.running {
		c.anchor = c.source()
		c.running = true
	}
}

// Pause freezes time after accounting for the last running interval.
func (c *VMClock) Pause() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running {
		c.advance()
		c.running = false
	}
}
