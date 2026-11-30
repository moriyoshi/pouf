// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"errors"
	"testing"

	"pouf/internal/hyperv/vmbus"
)

type autoEOIRecorder struct {
	blocked           bool
	normal, automatic []injection
}

func (i *autoEOIRecorder) Inject(vp uint32, vector uint8) (bool, error) {
	if i.blocked {
		return false, nil
	}
	i.normal = append(i.normal, injection{vp, vector})
	return true, nil
}
func (i *autoEOIRecorder) InjectAutoEOI(vp uint32, vector uint8) (bool, error) {
	if i.blocked {
		return false, nil
	}
	i.automatic = append(i.automatic, injection{vp, vector})
	return true, nil
}

func TestPartitionAutoEOIDeliveryAndRetry(t *testing.T) {
	m := &testRAM{data: make([]byte, 128*1024)}
	inj := &autoEOIRecorder{}
	id, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	p, err := NewPartition(PartitionConfig{Memory: m, Injector: inj, VPCount: 1, HeartbeatInstance: id})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []struct {
		reg   uint32
		value uint64
	}{{MSRMessagePage, 0x1001}, {MSREventPage, 0x2001}, {MSRSINT0 + 2, 0x51 | sintAutoEOI}, {MSRControl, 1}} {
		if err := p.WriteMSR(1, 0, r.reg, r.value); err != nil {
			t.Fatalf("register %#x: %v", r.reg, err)
		}
	}
	if value, err := p.ReadMSR(1, 0, MSRSINT0+2); err != nil || value != 0x51|sintAutoEOI {
		t.Fatalf("SINT readback %#x %v", value, err)
	}
	inj.blocked = true
	if err := p.sink.Signal(vmbus.Event{VP: 0, SINT: 2, Flag: 5}); err != nil {
		t.Fatal(err)
	}
	if got := read32(t, m, 0x2000+2*slotSize); got != 1<<5 {
		t.Fatalf("event flag %#x", got)
	}
	if len(inj.automatic) != 0 || len(inj.normal) != 0 {
		t.Fatal("blocked injection was delivered")
	}
	inj.blocked = false
	if err := p.sink.Retry(0); err != nil {
		t.Fatal(err)
	}
	if len(inj.automatic) != 1 || inj.automatic[0] != (injection{0, 0x51}) || len(inj.normal) != 0 {
		t.Fatalf("auto delivery: %+v", inj)
	}
	// AutoEOI delivery must allow a second interrupt without guest EOI.
	if err := m.Store32(0x2000+2*slotSize, 0); err != nil {
		t.Fatal(err)
	}
	if err := p.sink.Signal(vmbus.Event{VP: 0, SINT: 2, Flag: 5}); err != nil {
		t.Fatal(err)
	}
	if len(inj.automatic) != 2 {
		t.Fatalf("second automatic delivery: %+v", inj.automatic)
	}
	if err := p.WriteMSR(1, 0, MSRSINT0+2, 0x52); err != nil {
		t.Fatal(err)
	}
	if err := p.sink.Signal(vmbus.Event{VP: 0, SINT: 2, Flag: 6}); err != nil {
		t.Fatal(err)
	}
	if len(inj.normal) != 1 || inj.normal[0] != (injection{0, 0x52}) {
		t.Fatalf("normal delivery: %+v", inj.normal)
	}
	if _, err := p.Reset(); err != nil {
		t.Fatal(err)
	}
	if value, err := p.ReadMSR(2, 0, MSRSINT0+2); err != nil || value != sintMask {
		t.Fatalf("reset SINT: %#x %v", value, err)
	}
}

func TestAutoEOIRequiresCapableBackend(t *testing.T) {
	m := &testRAM{data: make([]byte, 128*1024)}
	id, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	p, err := NewPartition(PartitionConfig{Memory: m, Injector: &testInjector{}, VPCount: 1, HeartbeatInstance: id})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.WriteMSR(1, 0, MSRSINT0+2, 0x51|sintAutoEOI); !errors.Is(err, ErrConfig) {
		t.Fatalf("unsupported AutoEOI: %v", err)
	}
	if value, err := p.ReadMSR(1, 0, MSRSINT0+2); err != nil || value != sintMask {
		t.Fatalf("rejected write changed SINT: %#x %v", value, err)
	}
}
