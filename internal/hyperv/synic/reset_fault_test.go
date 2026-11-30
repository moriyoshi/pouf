// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"pouf/internal/hyperv/vmbus"
)

// singleVectorInjector models a backend such as the KVM GIC pending-latch
// injector that can deliver only one vector. filter selects whether it also
// advertises that limit through VectorInjector.
type singleVectorInjector struct {
	vector  uint8
	blocked bool
	failure error
	events  []injection
}

func (i *singleVectorInjector) Inject(vp uint32, vector uint8) (bool, error) {
	if i.failure != nil {
		return false, i.failure
	}
	if vector != i.vector {
		return false, ErrConfig
	}
	if i.blocked {
		return false, nil
	}
	i.events = append(i.events, injection{vp, vector})
	return true, nil
}

type filteringInjector struct{ singleVectorInjector }

func (i *filteringInjector) CanInject(vector uint8) bool { return vector == i.vector }

type pageChange struct{ oldMessage, oldEvent, newMessage, newEvent uint64 }

type recordingPageOverlay struct {
	changes []pageChange
	fail    error
}

func (o *recordingPageOverlay) SetSynICPages(_ uint32, oldMessage, oldEvent, newMessage, newEvent uint64) error {
	if o.fail != nil {
		return o.fail
	}
	o.changes = append(o.changes, pageChange{oldMessage, oldEvent, newMessage, newEvent})
	return nil
}

func faultFixture(t *testing.T, injector Injector, overlay SynICPageOverlay) *Partition {
	t.Helper()
	var ticks uint64
	p, err := NewPartition(PartitionConfig{
		Memory: &testRAM{data: make([]byte, 1<<20)}, Injector: injector, SynICPageOverlay: overlay,
		VPCount: 1, SynICInitiallyEnabled: true, SyntheticTimers: true, HeartbeatInstance: vmbus.GUID{1},
		ReferenceCounter: func() (uint64, error) { ticks += 10; return ticks, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func mustWriteMSR(t *testing.T, p *Partition, generation uint64, reg uint32, value uint64) {
	t.Helper()
	if err := p.WriteMSR(generation, 0, reg, value); err != nil {
		t.Fatalf("write %#x=%#x: %v", reg, value, err)
	}
}

// A guest-selected SINT vector the backend cannot inject faults the sink on
// first delivery. Reset must still remove the overlays and recover.
func TestPartitionResetAfterSinkFault(t *testing.T) {
	overlay := &recordingPageOverlay{}
	p := faultFixture(t, &singleVectorInjector{vector: 0x12}, overlay)
	mustWriteMSR(t, p, 1, MSRMessagePage, 0x2000|1)
	mustWriteMSR(t, p, 1, MSRSINT0+1, 0x20)
	mustWriteMSR(t, p, 1, MSRSTimer0Config, 1|1<<16)
	mustWriteMSR(t, p, 1, MSRSTimer0Config+1, 1)
	if err := p.Tick(1, time.Now()); !errors.Is(err, ErrFault) {
		t.Fatalf("undeliverable vector did not fault the sink: %v", err)
	}
	generation, err := p.Reset()
	if err != nil || generation != 2 {
		t.Fatalf("reset after sink fault: generation=%d err=%v", generation, err)
	}
	if last := overlay.changes[len(overlay.changes)-1]; last != (pageChange{0x2000, 0, 0, 0}) {
		t.Fatalf("message overlay not removed: %+v", overlay.changes)
	}
	if got, err := p.ReadMSR(2, 0, MSRMessagePage); err != nil || got != 0 {
		t.Fatalf("message page after reset: %#x %v", got, err)
	}
	mustWriteMSR(t, p, 2, MSRMessagePage, 0x3000|1)
	mustWriteMSR(t, p, 2, MSRSINT0+1, 0x12)
}

// A fault in the flush that follows an overlay change leaves the partition's
// register mirror behind the sink. Reset must remove the overlay the sink
// actually installed.
func TestPartitionResetRemovesOverlayInstalledBeforeFault(t *testing.T) {
	overlay := &recordingPageOverlay{}
	injector := &singleVectorInjector{vector: 0x12, blocked: true}
	p := faultFixture(t, injector, overlay)
	mustWriteMSR(t, p, 1, MSRMessagePage, 0x2000|1)
	mustWriteMSR(t, p, 1, MSRSINT0+1, 0x12)
	mustWriteMSR(t, p, 1, MSRSTimer0Config, 1|1<<16)
	mustWriteMSR(t, p, 1, MSRSTimer0Config+1, 1)
	if err := p.Tick(1, time.Now()); err != nil {
		t.Fatal(err)
	}
	// The message interrupt stays pending while the injector is busy. A
	// backend injection failure then faults the flush that runs only after
	// the event-page overlay was installed.
	injector.failure = errors.New("injector failed")
	if err := p.WriteMSR(1, 0, MSREventPage, 0x4000|1); !errors.Is(err, ErrFault) {
		t.Fatalf("event page enable did not fault: %v", err)
	}
	if p.registers[0].event != 0 {
		t.Fatalf("register mirror updated despite failure: %#x", p.registers[0].event)
	}
	if _, err := p.Reset(); err != nil {
		t.Fatalf("reset: %v", err)
	}
	if last := overlay.changes[len(overlay.changes)-1]; last != (pageChange{0x2000, 0x4000, 0, 0}) {
		t.Fatalf("installed overlays not removed: %+v", overlay.changes)
	}
}

// Overlay failures during reset stay retryable and keep the generation.
func TestPartitionResetOverlayFailureRetries(t *testing.T) {
	overlay := &recordingPageOverlay{}
	p := faultFixture(t, &singleVectorInjector{vector: 0x12}, overlay)
	mustWriteMSR(t, p, 1, MSRMessagePage, 0x2000|1)
	overlay.fail = errors.New("overlay busy")
	if generation, err := p.Reset(); !errors.Is(err, overlay.fail) || generation != 1 {
		t.Fatalf("failed reset: generation=%d err=%v", generation, err)
	}
	overlay.fail = nil
	if generation, err := p.Reset(); err != nil || generation != 2 {
		t.Fatalf("retried reset: generation=%d err=%v", generation, err)
	}
	if last := overlay.changes[len(overlay.changes)-1]; last != (pageChange{0x2000, 0, 0, 0}) {
		t.Fatalf("message overlay not removed: %+v", overlay.changes)
	}
}

// A backend that advertises its deliverable vectors rejects other vectors at
// register-write time, so the guest sees an error instead of a sink fault.
func TestSINTRejectsUndeliverableVector(t *testing.T) {
	injector := &filteringInjector{singleVectorInjector{vector: 0x12}}
	p := faultFixture(t, injector, nil)
	if err := p.WriteMSR(1, 0, MSRSINT0+1, 0x20); !errors.Is(err, ErrConfig) {
		t.Fatalf("undeliverable unmasked vector: %v", err)
	}
	if got, _ := p.ReadMSR(1, 0, MSRSINT0+1); got != sintMask {
		t.Fatalf("rejected SINT changed: %#x", got)
	}
	// A masked line is never delivered, so its vector is not constrained
	// until it is unmasked.
	mustWriteMSR(t, p, 1, MSRSINT0+1, 0x20|sintMask)
	if err := p.WriteMSR(1, 0, MSRSINT0+1, 0x20); !errors.Is(err, ErrConfig) {
		t.Fatalf("unmasking undeliverable vector: %v", err)
	}
	mustWriteMSR(t, p, 1, MSRMessagePage, 0x2000|1)
	mustWriteMSR(t, p, 1, MSRSINT0+1, 0x12)
	mustWriteMSR(t, p, 1, MSRSTimer0Config, 1|1<<16)
	mustWriteMSR(t, p, 1, MSRSTimer0Config+1, 1)
	if err := p.Tick(1, time.Now()); err != nil || len(injector.events) != 1 {
		t.Fatalf("deliverable vector: events=%v err=%v", injector.events, err)
	}
}

func TestARM64SINTRejectsUndeliverableVector(t *testing.T) {
	m := &testRAM{data: make([]byte, 128*1024)}
	p, err := NewPartition(PartitionConfig{Memory: m, Injector: &filteringInjector{singleVectorInjector{vector: 0x12}}, VPCount: 1, HeartbeatInstance: vmbus.GUID{1}})
	if err != nil {
		t.Fatal(err)
	}
	set := arm64SetRequest(
		arm64RegValue{ARM64RegisterGuestOSID, 0x1234},
		arm64RegValue{ARM64RegisterSINT0 + 1, 0x12},
		arm64RegValue{ARM64RegisterSINT0 + 2, 0x20},
	)
	if err := m.Write(0x6000, set); err != nil {
		t.Fatal(err)
	}
	result, err := p.ARM64Hypercall(1, 0, ARM64CallSetVPRegisters|3<<32, 0x6000, 0)
	if err != nil || result != arm64StatusInvalidRegister|2<<32 {
		t.Fatalf("undeliverable ARM64 SINT vector: %#x %v", result, err)
	}
	if got, _ := p.ReadMSR(1, 0, MSRSINT0+2); got != sintMask {
		t.Fatalf("rejected SINT changed: %#x", got)
	}
	if got, _ := p.ReadMSR(1, 0, MSRSINT0+1); got != 0x12 {
		t.Fatalf("earlier SINT element: %#x", got)
	}
}

// Invalid guest GPAs in memory-based ARM64 calls are guest errors and must
// return a Hyper-V status rather than stopping the VM.
func TestARM64InvalidGuestAddressesReturnStatus(t *testing.T) {
	p, m := arm64Fixture(t)
	set := arm64SetRequest(arm64RegValue{ARM64RegisterGuestOSID, 0x1234})
	if err := m.Write(0x6000, set); err != nil {
		t.Fatal(err)
	}
	if result, err := p.ARM64Hypercall(1, 0, ARM64CallSetVPRegisters|1<<32, 0x6000, 0); err != nil || result != 1<<32 {
		t.Fatalf("identity: %#x %v", result, err)
	}
	const outside = 0x100000 // beyond the 128 KiB fixture RAM, page aligned
	for _, tc := range []struct {
		name                   string
		control, input, output uint64
	}{
		{"set_input", ARM64CallSetVPRegisters | 1<<32, outside, 0},
		{"get_input", ARM64CallGetVPRegisters | 1<<32, outside, 0x7000},
		{"get_output", ARM64CallGetVPRegisters | 1<<32, 0x6000, outside},
		{"post_message", CallPostMessage, outside, 0},
		{"slow_signal_event", CallSignalEvent, outside, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "get_output" {
				if err := m.Write(0x6000, arm64GetRequest(ARM64RegisterVPIndex)); err != nil {
					t.Fatal(err)
				}
			}
			result, err := p.ARM64Hypercall(1, 0, tc.control, tc.input, tc.output)
			if err != nil || result != uint64(vmbus.InvalidParameter) {
				t.Fatalf("result %#x err %v", result, err)
			}
		})
	}
	// The partition remains usable.
	if err := m.Write(0x6000, arm64GetRequest(ARM64RegisterGuestOSID)); err != nil {
		t.Fatal(err)
	}
	if result, err := p.ARM64Hypercall(1, 0, ARM64CallGetVPRegisters|1<<32, 0x6000, 0x7000); err != nil || result != 1<<32 {
		t.Fatalf("after rejections: %#x %v", result, err)
	}
	// Backend failures on validated guest RAM stay fatal.
	m.fail = true
	if _, err := p.ARM64Hypercall(1, 0, ARM64CallGetVPRegisters|1<<32, 0x6000, 0x7000); !errors.Is(err, ErrHypercallMemory) {
		t.Fatalf("backend read failure: %v", err)
	}
	if _, err := p.ARM64Hypercall(1, 0, CallPostMessage, 0x6000, 0); !errors.Is(err, ErrHypercallMemory) {
		t.Fatalf("backend PostMessage read failure: %v", err)
	}
}

// Moving the message page while an open reply is still in its slot is a
// recoverable guest condition on ARM64, not a VM-stopping error.
func TestARM64MessagePageChangeWithPendingOpenReceipt(t *testing.T) {
	memory := &testRAM{data: make([]byte, 256*1024)}
	id, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	device := &directGuardDevice{}
	p, err := NewPartition(PartitionConfig{
		Memory: memory, Injector: &testInjector{}, VPCount: 1, HeartbeatInstance: id,
		Devices: []vmbus.AdapterDevice{device}, SynICPageOverlay: &cpuidPageOverlay{}, RejectGPADLOverlayAliases: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	setRegisters := func(values ...arm64RegValue) uint64 {
		t.Helper()
		if err := memory.Write(0x30000, arm64SetRequest(values...)); err != nil {
			t.Fatal(err)
		}
		result, err := p.ARM64Hypercall(1, 0, ARM64CallSetVPRegisters|uint64(len(values))<<32, 0x30000, 0)
		if err != nil {
			t.Fatalf("set registers: %v", err)
		}
		return result
	}
	if result := setRegisters(
		arm64RegValue{ARM64RegisterGuestOSID, 0x1234},
		arm64RegValue{ARM64RegisterMessagePage, 0x1001},
		arm64RegValue{ARM64RegisterEventPage, 0x2001},
		arm64RegValue{ARM64RegisterSINT0 + 2, 0x51},
		arm64RegValue{ARM64RegisterControl, 1},
	); result != 5<<32 {
		t.Fatalf("setup: %#x", result)
	}
	post := func(payload []byte) {
		t.Helper()
		if status, err := p.PostMessage(1, hypercall(payload)); err != nil || status != vmbus.Success {
			t.Fatalf("control %d: %v %v", binary.LittleEndian.Uint32(payload), status, err)
		}
	}
	drain := func() {
		t.Helper()
		for i := 0; i < 16; i++ {
			if err := memory.Store32(0x1000+2*slotSize, 0); err != nil {
				t.Fatal(err)
			}
			if err := p.EOM(1, 0); err != nil {
				t.Fatal(err)
			}
			if p.Snapshot().PendingMessages == 0 {
				if err := memory.Store32(0x1000+2*slotSize, 0); err != nil {
					t.Fatal(err)
				}
				if err := p.EOM(1, 0); err != nil {
					t.Fatal(err)
				}
				return
			}
		}
		t.Fatal("control messages did not drain")
	}
	post(msg(vmbus.InitiateContact, 3<<16, 0, 0x3000, 0, 0x4000, 0, 0x5000, 0))
	drain()
	post(msg(vmbus.RequestOffers))
	drain()
	gpadl := testGPADLHeader(100, 20, 21, 22, 23)
	binary.LittleEndian.PutUint32(gpadl[8:], 2)
	post(gpadl)
	drain()
	open := make([]byte, 148)
	binary.LittleEndian.PutUint32(open, vmbus.OpenChannel)
	binary.LittleEndian.PutUint32(open[8:], 2)
	binary.LittleEndian.PutUint32(open[12:], 42)
	binary.LittleEndian.PutUint32(open[16:], 100)
	binary.LittleEndian.PutUint32(open[24:], 2)
	post(open)
	if err := p.Tick(1, time.Now()); err != nil || read32(t, memory, 0x1000+2*slotSize+16) != vmbus.OpenResult {
		t.Fatalf("open result not published: %v", err)
	}
	if result := setRegisters(arm64RegValue{ARM64RegisterMessagePage, 0}); result != arm64StatusInvalidSynIC {
		t.Fatalf("page change with pending open reply: %#x", result)
	}
	if got, err := p.ReadMSR(1, 0, MSRMessagePage); err != nil || got != 0x1001 {
		t.Fatalf("message page after refusal: %#x %v", got, err)
	}
	if err := memory.Store32(0x1000+2*slotSize, 0); err != nil {
		t.Fatal(err)
	}
	if result := setRegisters(arm64RegValue{ARM64RegisterMessagePage, 0}); result != 1<<32 {
		t.Fatalf("page change after consuming reply: %#x", result)
	}
}
