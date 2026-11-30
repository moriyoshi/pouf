// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"pouf/internal/hyperv/vmbus"
)

func timerFixture(t *testing.T) (*Partition, *testRAM, *testInjector, *uint64) {
	t.Helper()
	m := &testRAM{data: make([]byte, 128*1024)}
	inj := &testInjector{}
	id, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	ticks := uint64(100)
	p, err := NewPartition(PartitionConfig{Memory: m, Injector: inj, VPCount: 2, HeartbeatInstance: id, HypercallOverlay: &overlayFixture{}, ReferenceCounter: func() (uint64, error) { return ticks, nil }, SyntheticTimers: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []struct {
		reg uint32
		val uint64
	}{{MSRMessagePage, 0x1001}, {MSRSINT0 + 2, 0x51}, {MSRControl, 1}} {
		if err := p.WriteMSR(1, 0, r.reg, r.val); err != nil {
			t.Fatal(err)
		}
	}
	return p, m, inj, &ticks
}
func TestSyntheticTimerOneShotAndBusySlot(t *testing.T) {
	p, m, inj, ticks := timerFixture(t)
	if err := p.WriteMSR(1, 0, MSRSTimer0Config, (2<<16)|timerAutoEnable); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 0, MSRSTimer0Config+1, 103); err != nil {
		t.Fatal(err)
	}
	slot := uint64(0x1000 + 2*slotSize)
	if err := m.Store32(slot, 77); err != nil {
		t.Fatal(err)
	}
	*ticks = 102
	if err := p.Tick(1, time.Unix(0, 1)); err != nil {
		t.Fatal(err)
	}
	if got := read32(t, m, slot); got != 77 {
		t.Fatalf("early delivery %#x", got)
	}
	*ticks = 103
	if err := p.Tick(1, time.Unix(0, 2)); err != nil {
		t.Fatal(err)
	}
	if read32(t, m, slot) != 77 || read32(t, m, slot+4)&pendingBit == 0 || len(inj.events) != 0 {
		t.Fatal("busy timer not retained")
	}
	if got, _ := p.ReadMSR(1, 0, MSRSTimer0Config); got&timerEnable != 0 {
		t.Fatal("expired timer remained enabled while delivery was blocked")
	}
	if due, pending, err := p.NextSyntheticTimerDeadline(1); err != nil || !pending || due != 103 {
		t.Fatalf("blocked expiration missing from scheduler: due=%d pending=%t err=%v", due, pending, err)
	}
	if err := m.Store32(slot, 0); err != nil {
		t.Fatal(err)
	}
	if err := p.EOM(1, 0); err != nil {
		t.Fatal(err)
	}
	*ticks = 104
	if err := p.Tick(1, time.Unix(0, 3)); err != nil {
		t.Fatal(err)
	}
	var payload [24]byte
	if err := m.Read(slot+16, payload[:]); err != nil {
		t.Fatal(err)
	}
	if read32(t, m, slot) != timerExpiredMessage || binary.LittleEndian.Uint32(payload[:]) != 0 || binary.LittleEndian.Uint64(payload[8:]) != 103 || binary.LittleEndian.Uint64(payload[16:]) != 104 || len(inj.events) != 1 {
		t.Fatalf("timer message %x IRQs=%+v", payload, inj.events)
	}
	if got, _ := p.ReadMSR(1, 0, MSRSTimer0Config); got&timerEnable != 0 {
		t.Fatal("one-shot remained enabled")
	}
	*ticks = 105
	if err := p.Tick(1, time.Unix(0, 4)); err != nil || len(inj.events) != 1 {
		t.Fatalf("one-shot redelivery: %v", err)
	}
}

// Reprogramming a one-shot after its expiration must not deliver its old
// blocked interrupt as though it belonged to the new deadline.
func TestSyntheticTimerRearmReplacesBlockedExpiration(t *testing.T) {
	p, _, inj, ticks := timerFixture(t)
	config := uint64(timerDirect | timerAutoEnable | 0x61<<4)
	if err := p.WriteMSR(1, 0, MSRSTimer0Config, config); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 0, MSRSTimer0Config+1, 103); err != nil {
		t.Fatal(err)
	}
	inj.blocked = true
	*ticks = 103
	if err := p.Tick(1, time.Unix(0, 1)); err != nil {
		t.Fatal(err)
	}
	if got, err := p.ReadMSR(1, 0, MSRSTimer0Config); err != nil || got&timerEnable != 0 {
		t.Fatalf("expired timer config %#x: %v", got, err)
	}
	if err := p.WriteMSR(1, 0, MSRSTimer0Config+1, 110); err != nil {
		t.Fatal(err)
	}
	inj.blocked = false
	*ticks = 104
	if err := p.Tick(1, time.Unix(0, 2)); err != nil || len(inj.events) != 0 {
		t.Fatalf("old expiration delivered after rearm: %+v %v", inj.events, err)
	}
	*ticks = 110
	if err := p.Tick(1, time.Unix(0, 3)); err != nil || len(inj.events) != 1 {
		t.Fatalf("new expiration not delivered: %+v %v", inj.events, err)
	}
}

func TestSyntheticTimerPeriodicAndReset(t *testing.T) {
	p, m, inj, ticks := timerFixture(t)
	if err := p.WriteMSR(1, 0, MSRSTimer0Config, 2<<16|timerPeriodic|timerAutoEnable); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 0, MSRSTimer0Config+1, 5); err != nil {
		t.Fatal(err)
	}
	*ticks = 104
	if err := p.Tick(1, time.Unix(0, 1)); err != nil {
		t.Fatal(err)
	}
	if len(inj.events) != 0 {
		t.Fatal("early periodic timer")
	}
	*ticks = 107
	if err := p.Tick(1, time.Unix(0, 2)); err != nil {
		t.Fatal(err)
	}
	if len(inj.events) != 1 {
		t.Fatal("missing periodic timer")
	}
	slot := uint64(0x1000 + 2*slotSize)
	var payload [24]byte
	if err := m.Read(slot+16, payload[:]); err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint64(payload[8:]) != 105 || binary.LittleEndian.Uint64(payload[16:]) != 107 {
		t.Fatalf("periodic payload %x", payload)
	}
	if err := m.Store32(slot, 0); err != nil {
		t.Fatal(err)
	}
	*ticks = 109
	if err := p.Tick(1, time.Unix(0, 3)); err != nil {
		t.Fatal(err)
	}
	if len(inj.events) != 1 {
		t.Fatal("periodic timer delivered before next period")
	}
	*ticks = 110
	if err := p.Tick(1, time.Unix(0, 4)); err != nil {
		t.Fatal(err)
	}
	if len(inj.events) != 2 {
		t.Fatal("second periodic timer missing")
	}
	if _, err := p.Reset(); err != nil {
		t.Fatal(err)
	}
	if got, err := p.ReadMSR(2, 0, MSRSTimer0Config); err != nil || got != 0 {
		t.Fatalf("config after reset %d %v", got, err)
	}
	if got, err := p.ReadMSR(2, 0, MSRSTimer0Config+1); err != nil || got != 0 {
		t.Fatalf("count after reset %d %v", got, err)
	}
}
func TestSyntheticTimerValidation(t *testing.T) {
	p, _, _, _ := timerFixture(t)
	for _, bad := range []uint64{4, 1 << 13, 1 << 20, timerDirect | timerEnable | 15<<4} {
		if err := p.WriteMSR(1, 0, MSRSTimer0Config, bad); !errors.Is(err, ErrConfig) {
			t.Fatalf("unsupported timer config %#x: %v", bad, err)
		}
	}
	if err := p.WriteMSR(1, 0, MSRSTimer0Config, timerEnable); err != nil {
		t.Fatal(err)
	}
	if got, _ := p.ReadMSR(1, 0, MSRSTimer0Config); got&timerEnable != 0 {
		t.Fatal("SINT zero left enabled")
	}
	if err := p.WriteMSR(1, 0, MSRSTimer0Config, 2<<16|timerEnable); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 0, MSRSTimer0Config+1, 0); err != nil {
		t.Fatal(err)
	}
	if got, _ := p.ReadMSR(1, 0, MSRSTimer0Config); got&timerEnable != 0 {
		t.Fatal("zero count did not disable")
	}
	id, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	if _, err := NewPartition(PartitionConfig{Memory: &testRAM{data: make([]byte, 8192)}, Injector: &testInjector{}, VPCount: 1, HeartbeatInstance: id, SyntheticTimers: true}); !errors.Is(err, ErrConfig) {
		t.Fatalf("missing timer backend: %v", err)
	}
}

func TestSyntheticTimerPerVPAndMasked(t *testing.T) {
	p, m, inj, ticks := timerFixture(t)
	for _, r := range []struct {
		reg uint32
		val uint64
	}{{MSRMessagePage, 0x3001}, {MSRSINT0 + 4, 0x52 | sintMask}, {MSRControl, 1}} {
		if err := p.WriteMSR(1, 1, r.reg, r.val); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.WriteMSR(1, 0, MSRSTimer0Config, 2<<16|timerAutoEnable); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 0, MSRSTimer0Config+1, 103); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 1, MSRSTimer0Config+6, 4<<16|timerAutoEnable); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 1, MSRSTimer3Count, 103); err != nil {
		t.Fatal(err)
	}
	*ticks = 103
	if err := p.Tick(1, time.Unix(0, 1)); err != nil {
		t.Fatal(err)
	}
	if read32(t, m, 0x1000+2*slotSize) != timerExpiredMessage || read32(t, m, 0x3000+4*slotSize) != 0 || len(inj.events) != 1 || inj.events[0].vp != 0 {
		t.Fatalf("VP isolation: %+v", inj.events)
	}
	if got, _ := p.ReadMSR(1, 1, MSRSTimer0Config+6); got&timerEnable != 0 {
		t.Fatal("expired masked VP timer remained enabled")
	}
	if err := p.WriteMSR(1, 1, MSRSINT0+4, 0x52); err != nil {
		t.Fatal(err)
	}
	*ticks = 104
	if err := p.Tick(1, time.Unix(0, 2)); err != nil {
		t.Fatal(err)
	}
	var payload [24]byte
	if err := m.Read(0x3000+4*slotSize+16, payload[:]); err != nil {
		t.Fatal(err)
	}
	if read32(t, m, 0x3000+4*slotSize) != timerExpiredMessage || binary.LittleEndian.Uint32(payload[:]) != 3 || binary.LittleEndian.Uint64(payload[8:]) != 103 || len(inj.events) != 2 || inj.events[1].vp != 1 {
		t.Fatalf("masked VP delivery: %x %+v", payload, inj.events)
	}
}

func TestSyntheticTimerDirect(t *testing.T) {
	p, m, inj, ticks := timerFixture(t)
	// VP 1 has no SynIC pages or SINT configured; direct mode bypasses them.
	config := uint64(timerDirect | timerAutoEnable | 0x61<<4)
	if err := p.WriteMSR(1, 1, MSRSTimer0Config+2, config); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 1, MSRSTimer0Config+3, 102); err != nil {
		t.Fatal(err)
	}
	*ticks = 101
	if err := p.Tick(1, time.Unix(0, 1)); err != nil {
		t.Fatal(err)
	}
	if len(inj.events) != 0 {
		t.Fatal("early interrupt")
	}
	inj.blocked = true
	*ticks = 102
	if err := p.Tick(1, time.Unix(0, 2)); err != nil {
		t.Fatal(err)
	}
	if got, _ := p.ReadMSR(1, 1, MSRSTimer0Config+2); got&timerEnable != 0 {
		t.Fatal("expired blocked timer remained enabled")
	}
	inj.blocked = false
	*ticks = 103
	if err := p.Tick(1, time.Unix(0, 3)); err != nil {
		t.Fatal(err)
	}
	if len(inj.events) != 1 || inj.events[0].vp != 1 || inj.events[0].vector != 0x61 {
		t.Fatalf("direct interrupts: %+v", inj.events)
	}
	if got := read32(t, m, 0x1000+2*slotSize); got != 0 {
		t.Fatalf("unexpected message: %#x", got)
	}
	if got, _ := p.ReadMSR(1, 1, MSRSTimer0Config+2); got&timerEnable != 0 {
		t.Fatal("one-shot remained enabled")
	}
	*ticks = 104
	if err := p.Tick(1, time.Unix(0, 4)); err != nil || len(inj.events) != 1 {
		t.Fatalf("redelivery: %v", err)
	}
}

func TestSyntheticTimerDirectPeriodicAndValidation(t *testing.T) {
	p, _, inj, ticks := timerFixture(t)
	config := uint64(timerDirect | timerPeriodic | timerAutoEnable | 0x62<<4)
	if err := p.WriteMSR(1, 1, MSRSTimer0Config, config); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 1, MSRSTimer0Config+1, 5); err != nil {
		t.Fatal(err)
	}
	*ticks = 105
	if err := p.Tick(1, time.Unix(0, 1)); err != nil {
		t.Fatal(err)
	}
	*ticks = 109
	if err := p.Tick(1, time.Unix(0, 2)); err != nil {
		t.Fatal(err)
	}
	if len(inj.events) != 1 {
		t.Fatalf("periodic interrupts: %+v", inj.events)
	}
	*ticks = 110
	if err := p.Tick(1, time.Unix(0, 3)); err != nil {
		t.Fatal(err)
	}
	if len(inj.events) != 2 {
		t.Fatalf("periodic interrupts: %+v", inj.events)
	}
	invalid := uint64(timerDirect | timerAutoEnable)
	if err := p.WriteMSR(1, 1, MSRSTimer0Config+2, invalid); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 1, MSRSTimer0Config+3, 1); !errors.Is(err, ErrConfig) {
		t.Fatalf("invalid vector auto-enable: %v", err)
	}
	if got, _ := p.ReadMSR(1, 1, MSRSTimer0Config+3); got != 0 {
		t.Fatalf("invalid write changed count: %d", got)
	}
}

func TestSyntheticTimerDirectInjectionFailure(t *testing.T) {
	p, _, inj, ticks := timerFixture(t)
	failure := errors.New("injection failed")
	inj.failure = failure
	if err := p.WriteMSR(1, 1, MSRSTimer0Config, timerDirect|timerAutoEnable|0x61<<4); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 1, MSRSTimer0Config+1, 101); err != nil {
		t.Fatal(err)
	}
	*ticks = 101
	if err := p.Tick(1, time.Unix(0, 1)); !errors.Is(err, ErrFault) || !errors.Is(err, failure) {
		t.Fatalf("injection failure: %v", err)
	}
	inj.failure = nil
	*ticks = 102
	if err := p.Tick(1, time.Unix(0, 2)); !errors.Is(err, ErrFault) || !errors.Is(err, failure) {
		t.Fatalf("failure not retained: %v", err)
	}
}

func TestSyntheticTimerNeverFiresEarly(t *testing.T) {
	p, _, inj, ticks := timerFixture(t)
	const direct = timerDirect | timerAutoEnable | 0x61<<4
	// An absolute expiration more than 2^63 ticks away is still in the future.
	if err := p.WriteMSR(1, 1, MSRSTimer0Config, direct); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 1, MSRSTimer0Config+1, 1<<63+500); err != nil {
		t.Fatal(err)
	}
	*ticks = 101
	if err := p.Tick(1, time.Unix(0, 1)); err != nil {
		t.Fatal(err)
	}
	if len(inj.events) != 0 {
		t.Fatal("far-future one-shot fired early")
	}
	// A periodic deadline beyond the representable clock range must not wrap
	// into the near future while the reference clock rejects wrapping.
	if err := p.WriteMSR(1, 1, MSRSTimer0Config+2, direct|timerPeriodic); err != nil {
		t.Fatal(err)
	}
	*ticks = 102
	if err := p.WriteMSR(1, 1, MSRSTimer0Config+3, ^uint64(0)-50); err != nil {
		t.Fatal(err)
	}
	*ticks = 103
	if err := p.Tick(1, time.Unix(0, 2)); err != nil {
		t.Fatal(err)
	}
	if len(inj.events) != 0 {
		t.Fatal("wrapped periodic timer fired early")
	}
}

func TestSyntheticTimerPeriodicRetainsPhaseAfterMissedPeriods(t *testing.T) {
	p, _, inj, ticks := timerFixture(t)
	if err := p.WriteMSR(1, 1, MSRSTimer0Config, timerDirect|timerPeriodic|timerAutoEnable|0x61<<4); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 1, MSRSTimer0Config+1, 5); err != nil {
		t.Fatal(err)
	}
	*ticks = 117 // periods at 105, 110, and 115 were missed.
	if err := p.Tick(1, time.Unix(0, 1)); err != nil {
		t.Fatal(err)
	}
	*ticks = 119
	if err := p.Tick(1, time.Unix(0, 2)); err != nil {
		t.Fatal(err)
	}
	if len(inj.events) != 1 {
		t.Fatalf("unexpected early signal: %+v", inj.events)
	}
	*ticks = 120
	if err := p.Tick(1, time.Unix(0, 3)); err != nil {
		t.Fatal(err)
	}
	if len(inj.events) != 2 {
		t.Fatalf("lost timer phase: %+v", inj.events)
	}
}

func TestSyntheticTimerPeriodicDeadlineBeyondCounterRange(t *testing.T) {
	p, _, inj, ticks := timerFixture(t)
	if err := p.WriteMSR(1, 1, MSRSTimer0Config, timerDirect|timerPeriodic|timerAutoEnable|0x61<<4); err != nil {
		t.Fatal(err)
	}
	*ticks = ^uint64(0) - 8
	if err := p.WriteMSR(1, 1, MSRSTimer0Config+1, 5); err != nil {
		t.Fatal(err)
	}
	*ticks = ^uint64(0) - 2
	if err := p.Tick(1, time.Unix(0, 1)); err != nil {
		t.Fatal(err)
	}
	*ticks = ^uint64(0)
	if err := p.Tick(1, time.Unix(0, 2)); err != nil {
		t.Fatal(err)
	}
	if len(inj.events) != 1 {
		t.Fatalf("timer fired beyond representable deadline: %+v", inj.events)
	}
}

func TestSyntheticTimerClockSamplingDoesNotConsumeGuestReads(t *testing.T) {
	p, _, inj, ticks := timerFixture(t)
	if got, err := p.ReadMSR(1, 0, MSRTimeRefCount); err != nil || got != 100 {
		t.Fatalf("first guest read: %d %v", got, err)
	}
	*ticks = 101
	if err := p.WriteMSR(1, 1, MSRSTimer0Config, timerDirect|timerPeriodic|timerAutoEnable|0x61<<4); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 1, MSRSTimer0Config+1, 2); err != nil {
		t.Fatal(err)
	}
	if err := p.Tick(1, time.Unix(0, 1)); err != nil {
		t.Fatal(err)
	}
	if err := p.Tick(1, time.Unix(0, 2)); err != nil {
		t.Fatal(err)
	}
	if got, err := p.ReadMSR(1, 1, MSRTimeRefCount); err != nil || got != 101 {
		t.Fatalf("guest read after timer sampling: %d %v", got, err)
	}
	if len(inj.events) != 0 {
		t.Fatal("timer fired early")
	}
	*ticks = 103
	if err := p.Tick(1, time.Unix(0, 3)); err != nil || len(inj.events) != 1 {
		t.Fatalf("timer expiration: %v %+v", err, inj.events)
	}
	*ticks = 102
	if err := p.Tick(1, time.Unix(0, 4)); err == nil {
		t.Fatal("regressing timer clock accepted")
	}
}

func TestSyntheticTimerDeadline(t *testing.T) {
	p, _, _, ticks := timerFixture(t)
	if due, active, err := p.NextSyntheticTimerDeadline(1); err != nil || active || due != 0 {
		t.Fatalf("unarmed: %d %v %v", due, active, err)
	}
	if err := p.WriteMSR(1, 0, MSRSTimer0Config, 2<<16|timerAutoEnable); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 0, MSRSTimer0Config+1, 110); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 1, MSRSTimer0Config+2, timerDirect|timerAutoEnable|0x61<<4); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 1, MSRSTimer0Config+3, 105); err != nil {
		t.Fatal(err)
	}
	if due, active, err := p.NextSyntheticTimerDeadline(1); err != nil || !active || due != 105 {
		t.Fatalf("earliest: %d %v %v", due, active, err)
	}
	*ticks = 105
	if err := p.Tick(1, time.Unix(0, 1)); err != nil {
		t.Fatal(err)
	}
	if due, active, err := p.NextSyntheticTimerDeadline(1); err != nil || !active || due != 110 {
		t.Fatalf("remaining: %d %v %v", due, active, err)
	}
	if err := p.WriteMSR(1, 0, MSRSTimer0Config+1, 0); err != nil {
		t.Fatal(err)
	}
	if due, active, err := p.NextSyntheticTimerDeadline(1); err != nil || active || due != 0 {
		t.Fatalf("disarmed: %d %v %v", due, active, err)
	}
	if _, err := p.Reset(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.NextSyntheticTimerDeadline(1); !errors.Is(err, vmbus.ErrStaleGeneration) {
		t.Fatalf("stale generation: %v", err)
	}
	if due, active, err := p.NextSyntheticTimerDeadline(2); err != nil || active || due != 0 {
		t.Fatalf("reset: %d %v %v", due, active, err)
	}
}

func TestSyntheticTimerDeadlineBackpressureAndWrap(t *testing.T) {
	p, _, inj, ticks := timerFixture(t)
	if err := p.WriteMSR(1, 1, MSRSTimer0Config, timerDirect|timerAutoEnable|0x61<<4); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 1, MSRSTimer0Config+1, 102); err != nil {
		t.Fatal(err)
	}
	inj.blocked = true
	*ticks = 102
	if err := p.Tick(1, time.Unix(0, 1)); err != nil {
		t.Fatal(err)
	}
	if due, active, err := p.NextSyntheticTimerDeadline(1); err != nil || !active || due != 102 {
		t.Fatalf("blocked timer: %d %v %v", due, active, err)
	}
	inj.blocked = false
	*ticks = 103
	if err := p.Tick(1, time.Unix(0, 2)); err != nil {
		t.Fatal(err)
	}
	if due, active, err := p.NextSyntheticTimerDeadline(1); err != nil || active || due != 0 {
		t.Fatalf("delivered timer: %d %v %v", due, active, err)
	}
	*ticks = ^uint64(0) - 2
	if err := p.WriteMSR(1, 1, MSRSTimer0Config+2, timerDirect|timerPeriodic|timerAutoEnable|0x61<<4); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 1, MSRSTimer0Config+3, 5); err != nil {
		t.Fatal(err)
	}
	if due, active, err := p.NextSyntheticTimerDeadline(1); err != nil || active || due != 0 {
		t.Fatalf("deadline beyond counter range: %d %v %v", due, active, err)
	}
}

func TestLazyPeriodicTimerDefersAndCoalesces(t *testing.T) {
	p, memory, injector, ticks := timerFixture(t)
	available := false
	calls := 0
	p.lazyTimerVPAvailable = func(vp uint32) (bool, error) {
		calls++
		if vp != 0 {
			t.Fatalf("unexpected VP %d", vp)
		}
		return available, nil
	}
	config := uint64(2<<16) | timerLazy | timerPeriodic | timerAutoEnable
	if err := p.WriteMSR(1, 0, MSRSTimer0Config, config); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 0, MSRSTimer0Config+1, 20); err != nil {
		t.Fatal(err)
	}
	*ticks = 119
	if err := p.Tick(1, time.Unix(0, 1)); err != nil || calls != 0 {
		t.Fatalf("early timer: %d %v", calls, err)
	}
	*ticks = 120
	if err := p.Tick(1, time.Unix(0, 2)); err != nil || len(injector.events) != 0 {
		t.Fatalf("unavailable VP: %v", err)
	}
	if due, active, err := p.NextSyntheticTimerDeadline(1); err != nil || !active || due != 120 {
		t.Fatalf("pending deadline: %d %v %v", due, active, err)
	}
	if wake, armed, err := p.NextSyntheticTimerWake(1, 20, 3); err != nil || !armed || wake != 123 {
		t.Fatalf("unavailable VP retry: %d %v %v", wake, armed, err)
	}
	available = true
	*ticks = 125
	if err := p.Tick(1, time.Unix(0, 3)); err != nil || len(injector.events) != 1 {
		t.Fatalf("deferred delivery: %v", err)
	}
	slot := uint64(0x1000 + 2*slotSize)
	var payload [24]byte
	if err := memory.Read(slot+16, payload[:]); err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint64(payload[8:]) != 120 || binary.LittleEndian.Uint64(payload[16:]) != 125 {
		t.Fatalf("payload: %x", payload)
	}
	if due, active, err := p.NextSyntheticTimerDeadline(1); err != nil || !active || due != 140 {
		t.Fatalf("phase: %d %v %v", due, active, err)
	}
	if err := memory.Store32(slot, 0); err != nil {
		t.Fatal(err)
	}
	available = false
	*ticks = 140
	if err := p.Tick(1, time.Unix(0, 4)); err != nil {
		t.Fatal(err)
	}
	available = true
	*ticks = 159 // final eighth of the next period: skip the stale signal
	if err := p.Tick(1, time.Unix(0, 5)); err != nil || len(injector.events) != 1 {
		t.Fatalf("coalescing: %v", err)
	}
	if due, active, err := p.NextSyntheticTimerDeadline(1); err != nil || !active || due != 160 {
		t.Fatalf("coalesced deadline: %d %v %v", due, active, err)
	}
	*ticks = 160
	if err := p.Tick(1, time.Unix(0, 6)); err != nil || len(injector.events) != 2 {
		t.Fatalf("next period: %v", err)
	}
}

func TestLazyOneShotDoesNotBlockOtherVP(t *testing.T) {
	p, _, injector, ticks := timerFixture(t)
	available := false
	p.lazyTimerVPAvailable = func(vp uint32) (bool, error) { return vp != 0 || available, nil }
	for _, tc := range []struct {
		vp     uint32
		config uint64
	}{
		{0, timerDirect | timerLazy | timerAutoEnable | 0x61<<4},
		{1, timerDirect | timerAutoEnable | 0x62<<4},
	} {
		if err := p.WriteMSR(1, tc.vp, MSRSTimer0Config, tc.config); err != nil {
			t.Fatal(err)
		}
		if err := p.WriteMSR(1, tc.vp, MSRSTimer0Config+1, 102); err != nil {
			t.Fatal(err)
		}
	}
	*ticks = 102
	if err := p.Tick(1, time.Unix(0, 1)); err != nil || len(injector.events) != 1 || injector.events[0].vp != 1 {
		t.Fatalf("nonlazy VP: %+v %v", injector.events, err)
	}
	available = true
	*ticks = 103
	if err := p.Tick(1, time.Unix(0, 2)); err != nil || len(injector.events) != 2 || injector.events[1].vp != 0 {
		t.Fatalf("lazy VP: %+v %v", injector.events, err)
	}
	if cfg, err := p.ReadMSR(1, 0, MSRSTimer0Config); err != nil || cfg&timerEnable != 0 {
		t.Fatalf("one-shot state: %#x %v", cfg, err)
	}
}

func TestLazyTimerAvailabilityErrorAndReprogram(t *testing.T) {
	p, _, injector, ticks := timerFixture(t)
	want := errors.New("availability failed")
	p.lazyTimerVPAvailable = func(uint32) (bool, error) { return false, want }
	if err := p.WriteMSR(1, 0, MSRSTimer0Config, timerDirect|timerLazy|timerAutoEnable|0x61<<4); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 0, MSRSTimer0Config+1, 101); err != nil {
		t.Fatal(err)
	}
	*ticks = 101
	if err := p.Tick(1, time.Unix(0, 1)); !errors.Is(err, want) || len(injector.events) != 0 {
		t.Fatalf("availability error: %v", err)
	}
	p.lazyTimerVPAvailable = func(uint32) (bool, error) { return false, nil }
	if err := p.Tick(1, time.Unix(0, 2)); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 0, MSRSTimer0Config+1, 0); err != nil {
		t.Fatal(err)
	}
	if due, active, err := p.NextSyntheticTimerDeadline(1); err != nil || active || due != 0 {
		t.Fatalf("reprogrammed timer: %d %v %v", due, active, err)
	}
}

func TestSyntheticTimerNextWake(t *testing.T) {
	p, _, inj, ticks := timerFixture(t)
	if next, armed, err := p.NextSyntheticTimerWake(1, 20, 3); err != nil || armed || next != 120 {
		t.Fatalf("idle: %d %v %v", next, armed, err)
	}
	if err := p.WriteMSR(1, 1, MSRSTimer0Config, timerDirect|timerAutoEnable|0x61<<4); err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 1, MSRSTimer0Config+1, 105); err != nil {
		t.Fatal(err)
	}
	if next, armed, err := p.NextSyntheticTimerWake(1, 20, 3); err != nil || !armed || next != 105 {
		t.Fatalf("future: %d %v %v", next, armed, err)
	}
	inj.blocked = true
	*ticks = 105
	if err := p.Tick(1, time.Unix(0, 1)); err != nil {
		t.Fatal(err)
	}
	if next, armed, err := p.NextSyntheticTimerWake(1, 20, 3); err != nil || !armed || next != 108 {
		t.Fatalf("backpressure: %d %v %v", next, armed, err)
	}
	inj.blocked = false
	if err := p.Tick(1, time.Unix(0, 2)); err != nil {
		t.Fatal(err)
	}
	if next, armed, err := p.NextSyntheticTimerWake(1, 20, 3); err != nil || armed || next != 125 {
		t.Fatalf("delivered: %d %v %v", next, armed, err)
	}
	for _, bounds := range [][2]uint64{{0, 1}, {10, 0}, {10, 11}} {
		if _, _, err := p.NextSyntheticTimerWake(1, bounds[0], bounds[1]); !errors.Is(err, ErrConfig) {
			t.Fatalf("invalid bounds %v: %v", bounds, err)
		}
	}
	if _, _, err := p.NextSyntheticTimerWake(2, 20, 3); !errors.Is(err, vmbus.ErrStaleGeneration) {
		t.Fatalf("stale: %v", err)
	}
	*ticks = ^uint64(0) - 1
	if next, _, err := p.NextSyntheticTimerWake(1, 20, 3); err != nil || next != ^uint64(0) {
		t.Fatalf("saturation: %d %v", next, err)
	}
	*ticks = ^uint64(0)
	if _, _, err := p.NextSyntheticTimerWake(1, 20, 3); err == nil {
		t.Fatal("exhausted clock accepted")
	}
}
