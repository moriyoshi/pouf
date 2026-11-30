// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"errors"

	"pouf/internal/hyperv/vmbus"
)

// Synthetic timer MSRs and message-mode layout: Microsoft Hyper-V TLFS,
// https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/timers
const (
	MSRSTimer0Config    uint32 = 0x400000b0
	MSRSTimer3Count     uint32 = 0x400000b7
	timerEnable         uint64 = 1
	timerPeriodic       uint64 = 2
	timerLazy           uint64 = 4
	timerAutoEnable     uint64 = 8
	timerVectorMask     uint64 = 0xff << 4
	timerDirect         uint64 = 1 << 12
	timerSINTMask       uint64 = 15 << 16
	timerAllowed               = timerEnable | timerPeriodic | timerLazy | timerAutoEnable | timerVectorMask | timerDirect | timerSINTMask
	timerExpiredMessage uint32 = 0x80000010
)

type syntheticTimer struct {
	config, count, due uint64
	armed              bool
	beyondWrap         bool
	deferred           bool
}

// writeSyntheticTimer runs with the partition locked. Lazy mode is accepted
// only when the owner supplies the per-VP availability contract.
func (p *Partition) writeSyntheticTimer(vp, reg uint32, value uint64) error {
	t := p.registers[vp].timers[(reg-MSRSTimer0Config)/2]
	if (reg-MSRSTimer0Config)%2 == 0 {
		if value & ^uint64(timerAllowed) != 0 || value&timerLazy != 0 && p.lazyTimerVPAvailable == nil {
			return ErrConfig
		}
		if value&timerEnable != 0 && value&timerDirect != 0 && (value&timerVectorMask)>>4 < 16 {
			return ErrConfig
		}
		t.config = value
		if value&timerEnable != 0 && value&timerDirect == 0 && value&timerSINTMask == 0 {
			t.config &^= timerEnable
		}
	} else {
		if value != 0 && t.config&timerAutoEnable != 0 && t.config&timerDirect != 0 && (t.config&timerVectorMask)>>4 < 16 {
			return ErrConfig
		}
		t.count = value
		if value == 0 {
			t.config &^= timerEnable
		} else if t.config&timerAutoEnable != 0 {
			t.config |= timerEnable
		}
		if t.config&timerEnable != 0 && t.config&timerDirect == 0 && t.config&timerSINTMask == 0 {
			t.config &^= timerEnable
		}
	}
	t.armed = t.config&timerEnable != 0 && t.count != 0
	t.beyondWrap = false
	t.deferred = false
	if t.armed {
		t.due = t.count
		if t.config&timerPeriodic != 0 {
			now, err := p.sampleReferenceCounter()
			if err != nil {
				return err
			}
			t.due = now + t.count
			t.beyondWrap = t.due < now
		}
	}
	p.registers[vp].timers[(reg-MSRSTimer0Config)/2] = t
	return nil
}

func (p *Partition) tickSyntheticTimers() error {
	active := false
	for vp := range p.registers {
		for i := range p.registers[vp].timers {
			active = active || p.registers[vp].timers[i].armed
		}
	}
	if !active {
		return nil
	}
	now, err := p.sampleReferenceCounter()
	if err != nil {
		return err
	}
	for vp := range p.registers {
		r := &p.registers[vp]
		availability := -1 // sample at most once per VP in this tick
		for i := range r.timers {
			t := &r.timers[i]
			if !t.armed || t.beyondWrap || now < t.due {
				continue
			}
			// A one-shot is architecturally disabled when its deadline
			// expires, even if the interrupt or message cannot yet be
			// delivered. Keep the pending expiration armed internally so
			// backpressure does not lose it.
			if t.config&timerPeriodic == 0 {
				t.config &^= timerEnable
			}
			if t.config&timerLazy != 0 {
				if availability < 0 {
					available, availabilityErr := p.lazyTimerVPAvailable(uint32(vp))
					if availabilityErr != nil {
						return availabilityErr
					}
					availability = 0
					if available {
						availability = 1
					}
				}
				if availability == 0 {
					t.deferred = true
					continue
				}
				if t.deferred && t.config&timerPeriodic != 0 {
					// TLFS allows a deferred periodic signal to be skipped when
					// the next period is close. Use the final eighth of a period.
					next := t.count - (now-t.due)%t.count
					if t.count >= 8 && next <= t.count/8 {
						t.due = now + next
						t.beyondWrap = t.due < now
						t.deferred = false
						continue
					}
				}
				t.deferred = false
			}
			var accepted bool
			if t.config&timerDirect != 0 {
				accepted, err = p.sink.injectDirect(uint32(vp), uint8((t.config&timerVectorMask)>>4))
			} else {
				sint := uint8((t.config & timerSINTMask) >> 16)
				if r.control&1 == 0 || r.message&1 == 0 || r.sint[sint]&sintMask != 0 {
					continue
				}
				var payload [24]byte
				binary.LittleEndian.PutUint32(payload[:], uint32(i))
				binary.LittleEndian.PutUint64(payload[8:], t.due)
				binary.LittleEndian.PutUint64(payload[16:], now)
				accepted, err = p.sink.TryMessage(vmbus.Message{VP: uint32(vp), SINT: sint, Type: timerExpiredMessage, Payload: payload[:]})
			}
			if err != nil {
				return err
			}
			if !accepted {
				continue
			}
			if t.config&timerPeriodic != 0 {
				// Keep the original period phase while skipping missed signals.
				next := t.count - (now-t.due)%t.count
				t.due = now + next
				t.beyondWrap = t.due < now
			} else {
				t.armed = false
				t.config &^= timerEnable
			}
		}
	}
	return nil
}

// NextSyntheticTimerDeadline returns the earliest representable armed deadline,
// in the same partition-relative 100 ns units as ReferenceCounter. An armed
// periodic timer whose next deadline exceeds the counter range has no
// representable deadline. The owner must call
// Tick at or after it, including while a vCPU is halted. Recompute after every
// timer-register write, Tick, reset or VM-clock change. A due timer may remain
// pending because its SINT or interrupt sink is blocked; avoid a busy loop and
// retry when that condition changes. Other VMBus deadlines still require their
// own scheduling. A one-shot awaiting delivery remains in this deadline
// query after its guest-visible enable bit has cleared. For an unavailable VP,
// a due lazy timer remains pending; wake and call Tick when the owner reports
// that VP available again.
func (p *Partition) NextSyntheticTimerDeadline(generation uint64) (uint64, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.check(generation); err != nil {
		return 0, false, err
	}
	if !p.syntheticTimers {
		return 0, false, ErrConfig
	}
	due, armed := p.nextSyntheticTimerDeadlineLocked()
	return due, armed, nil
}

func (p *Partition) nextSyntheticTimerDeadlineLocked() (uint64, bool) {
	var earliest uint64
	found := false
	for vp := range p.registers {
		for _, timer := range p.registers[vp].timers {
			if timer.armed && !timer.beyondWrap && (!found || timer.due < earliest) {
				earliest, found = timer.due, true
			}
		}
	}
	return earliest, found
}

// NextSyntheticTimerWake returns a partition-clock wake deadline in 100 ns
// ticks. Call after Tick and after each timer write, reset, clock change, or
// interrupt/VP-availability change. maxPoll bounds polling for other VMBus
// work; retry bounds retries of an already-due timer after a completed Tick.
// Both are positive and retry must not exceed maxPoll. A due timer is retried
// after retry ticks to avoid spinning on a masked SINT, unavailable VP or
// blocked injector; the owner must also wake promptly on state changes.
// Schedule against the same pausable VM clock, including when vCPUs halt.
// The bool reports a representable armed timer, not other VMBus work. This
// query does not itself schedule a wake or advertise timer capability.
func (p *Partition) NextSyntheticTimerWake(generation, maxPoll, retry uint64) (uint64, bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.check(generation); err != nil {
		return 0, false, err
	}
	if !p.syntheticTimers || maxPoll == 0 || retry == 0 || retry > maxPoll {
		return 0, false, ErrConfig
	}
	now, err := p.sampleReferenceCounter()
	if err != nil {
		return 0, false, err
	}
	if now == ^uint64(0) {
		return 0, false, errors.New("partition reference counter exhausted")
	}
	due, armed := p.nextSyntheticTimerDeadlineLocked()
	delay := maxPoll
	if armed {
		if due <= now {
			delay = retry
		} else if due-now < delay {
			delay = due - now
		}
	}
	if delay > ^uint64(0)-now {
		return ^uint64(0), armed, nil
	}
	return now + delay, armed, nil
}
