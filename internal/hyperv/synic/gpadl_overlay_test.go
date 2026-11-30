// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"pouf/internal/hyperv/vmbus"
)

type directGuardDevice struct {
	bus  *vmbus.Bus
	read bool
	last *vmbus.DirectBuffer
}

func (d *directGuardDevice) Offer() vmbus.Offer {
	typ, _ := vmbus.ParseGUID("12345678-1234-1234-1234-123456789abc")
	id, _ := vmbus.ParseGUID("87654321-4321-4321-4321-cba987654321")
	return vmbus.Offer{Type: typ, Instance: id}
}
func (d *directGuardDevice) Open(bus *vmbus.Bus, _ vmbus.ChannelInfo) (vmbus.AdapterDeviceService, error) {
	d.bus = bus
	return d, nil
}
func (d *directGuardDevice) Step() ([]vmbus.Event, error) {
	if !d.read {
		return nil, nil
	}
	p, _, err := d.bus.Receive(2)
	if err != nil {
		return nil, err
	}
	d.last, d.read = p.Direct, false
	return nil, nil
}
func (d *directGuardDevice) Reset() error { return nil }

func testDirectPacket(pfn uint64) []byte {
	p := make([]byte, 56)
	binary.LittleEndian.PutUint16(p, vmbus.PacketGPADirect)
	binary.LittleEndian.PutUint16(p[2:], 5)
	binary.LittleEndian.PutUint16(p[4:], 6)
	binary.LittleEndian.PutUint16(p[6:], vmbus.CompletionRequested)
	binary.LittleEndian.PutUint32(p[20:], 1)
	binary.LittleEndian.PutUint32(p[24:], 16)
	binary.LittleEndian.PutUint64(p[32:], pfn)
	return p
}

func testGPADLHeader(handle uint32, pfns ...uint64) []byte {
	p := make([]byte, 28+8*len(pfns))
	binary.LittleEndian.PutUint32(p, vmbus.GPADLHeader)
	binary.LittleEndian.PutUint32(p[8:], 1)
	binary.LittleEndian.PutUint32(p[12:], handle)
	binary.LittleEndian.PutUint16(p[16:], uint16(8+8*len(pfns)))
	binary.LittleEndian.PutUint16(p[18:], 1)
	binary.LittleEndian.PutUint32(p[20:], uint32(4096*len(pfns)))
	for i, pfn := range pfns {
		binary.LittleEndian.PutUint64(p[28+8*i:], pfn)
	}
	return p
}

func TestPartitionRejectsGPADLOverlayAliases(t *testing.T) {
	memory := &testRAM{data: make([]byte, 128*1024)}
	id, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	hyper := &overlayFixture{}
	assist := &assistFixture{pages: map[uint32]uint64{}, failVP: -1}
	p, err := NewPartition(PartitionConfig{
		Memory: memory, Injector: &testInjector{}, VPCount: 2, HeartbeatInstance: id,
		HypercallOverlay: hyper, VPAssistOverlay: assist, SynICPageOverlay: &cpuidPageOverlay{}, RejectGPADLOverlayAliases: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	post := func(payload []byte, want vmbus.Status) {
		t.Helper()
		got, err := p.PostMessage(1, hypercall(payload))
		if err != nil || got != want {
			t.Fatalf("message %d: got %v, %v; want %v", binary.LittleEndian.Uint32(payload), got, err, want)
		}
	}
	post(msg(vmbus.InitiateContact, 3<<16, 0, 0x3000, 0, 0x4000, 0, 0x5000, 0), vmbus.Success)
	post(msg(vmbus.RequestOffers), vmbus.Success)
	if err := p.WriteMSR(1, 0, MSRGuestOSID, 1); err != nil {
		t.Fatal(err)
	}
	for _, setting := range []struct {
		reg   uint32
		value uint64
	}{
		{MSRHypercall, 0x8001}, {MSRVPAssistPage, 0x9001},
		{MSRMessagePage, 0xa001}, {MSREventPage, 0xb001},
	} {
		if err := p.WriteMSR(1, 0, setting.reg, setting.value); err != nil {
			t.Fatalf("set overlay %#x: %v", setting.reg, err)
		}
	}
	for i, pfn := range []uint64{8, 9, 10, 11} {
		post(testGPADLHeader(uint32(100+i), pfn), vmbus.InvalidParameter)
	}
	post(testGPADLHeader(110, 12, 13), vmbus.Success)
	for _, attempt := range []struct {
		reg   uint32
		value uint64
	}{
		{MSRHypercall, 0xc001}, {MSRVPAssistPage, 0xc001},
		{MSRMessagePage, 0xc001}, {MSREventPage, 0xd001},
	} {
		if err := p.WriteMSR(1, 0, attempt.reg, attempt.value); !errors.Is(err, ErrConfig) {
			t.Fatalf("GPADL page allowed for register %#x: %v", attempt.reg, err)
		}
	}
	if err := p.ConfigurePages(1, 1, 0xc000, 0); !errors.Is(err, ErrConfig) {
		t.Fatalf("GPADL page allowed via ConfigurePages: %v", err)
	}
	post(msg(vmbus.GPADLTeardown, 1, 110), vmbus.Success)
	if err := p.WriteMSR(1, 0, MSRVPAssistPage, 0xc001); err != nil {
		t.Fatalf("released GPADL page still rejected: %v", err)
	}
	post(testGPADLHeader(111, 12), vmbus.InvalidParameter)
	if err := p.WriteMSR(1, 0, MSRVPAssistPage, 0); err != nil {
		t.Fatal(err)
	}
	post(testGPADLHeader(111, 12), vmbus.Success)
	// An accepted fragment of a single-range GPADL already reserves its
	// pages, even before the rest of the descriptor arrives.
	partial := testGPADLHeader(112, 14)
	binary.LittleEndian.PutUint16(partial[16:], 24)
	binary.LittleEndian.PutUint32(partial[20:], 8192)
	post(partial, vmbus.Success)
	if err := p.WriteMSR(1, 1, MSRMessagePage, 0xe001); !errors.Is(err, ErrConfig) {
		t.Fatalf("partially registered GPADL page allowed: %v", err)
	}
	post(msg(vmbus.GPADLTeardown, 1, 112), vmbus.Success)
	if err := p.WriteMSR(1, 1, MSRMessagePage, 0xe001); err != nil {
		t.Fatal(err)
	}
	// Multi-range pages become known when the descriptor is complete. A
	// conflicting final fragment must be rejected without consuming it.
	multi := make([]byte, 36)
	binary.LittleEndian.PutUint32(multi, vmbus.GPADLHeader)
	binary.LittleEndian.PutUint32(multi[8:], 1)
	binary.LittleEndian.PutUint32(multi[12:], 113)
	binary.LittleEndian.PutUint16(multi[16:], 32)
	binary.LittleEndian.PutUint16(multi[18:], 2)
	binary.LittleEndian.PutUint32(multi[20:], 4096)
	binary.LittleEndian.PutUint64(multi[28:], 14)
	post(multi, vmbus.Success)
	body := make([]byte, 32)
	binary.LittleEndian.PutUint32(body, vmbus.GPADLBody)
	binary.LittleEndian.PutUint32(body[12:], 113)
	binary.LittleEndian.PutUint32(body[16:], 4096)
	binary.LittleEndian.PutUint64(body[24:], 15)
	post(body, vmbus.InvalidParameter)
	if err := p.WriteMSR(1, 1, MSRMessagePage, 0); err != nil {
		t.Fatal(err)
	}
	post(body, vmbus.Success)
	if err := p.WriteMSR(1, 1, MSRMessagePage, 0xf001); !errors.Is(err, ErrConfig) {
		t.Fatalf("completed multi-range GPADL page allowed: %v", err)
	}
}

func TestPartitionGPADLOverlayGuardIsOptIn(t *testing.T) {
	for _, tc := range []struct {
		name           string
		guard, overlay bool
	}{{"guard_disabled_with_overlay", false, true}, {"ordinary_synic_pages", true, false}} {
		t.Run(tc.name, func(t *testing.T) {
			id, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
			cfg := PartitionConfig{
				Memory: &testRAM{data: make([]byte, 128*1024)}, Injector: &testInjector{},
				VPCount: 1, HeartbeatInstance: id, RejectGPADLOverlayAliases: tc.guard,
			}
			if tc.overlay {
				cfg.SynICPageOverlay = &cpuidPageOverlay{}
			}
			p, err := NewPartition(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := p.WriteMSR(1, 0, MSRMessagePage, 0x8001); err != nil {
				t.Fatal(err)
			}
			for _, payload := range [][]byte{
				msg(vmbus.InitiateContact, 3<<16, 0, 0x3000, 0, 0x4000, 0, 0x5000, 0),
				msg(vmbus.RequestOffers), testGPADLHeader(100, 8),
			} {
				if status, err := p.PostMessage(1, hypercall(payload)); err != nil || status != vmbus.Success {
					t.Fatalf("guard unexpectedly enabled: status=%v err=%v", status, err)
				}
			}
		})
	}
}

func TestPartitionGuardRecognizesZeroPageAssistOverlay(t *testing.T) {
	id, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	assist := &assistFixture{pages: map[uint32]uint64{}, failVP: -1}
	p, err := NewPartition(PartitionConfig{
		Memory: &testRAM{data: make([]byte, 128*1024)}, Injector: &testInjector{},
		VPCount: 1, HeartbeatInstance: id, VPAssistOverlay: assist, RejectGPADLOverlayAliases: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if p.ownsOverlayPage(0) {
		t.Fatal("disabled overlays reserved page zero")
	}
	if err := p.WriteMSR(1, 0, MSRVPAssistPage, 1); err != nil {
		t.Fatal(err)
	}
	if !p.ownsOverlayPage(0) {
		t.Fatal("page-zero VP assist overlay not detected")
	}
	if err := p.WriteMSR(1, 0, MSRVPAssistPage, 0); err != nil {
		t.Fatal(err)
	}
	if p.ownsOverlayPage(0) {
		t.Fatal("disabled VP assist overlay still reserves page zero")
	}
}

func TestPartitionDirectBufferOverlayGuard(t *testing.T) {
	for _, tc := range []struct {
		name string
		pfn  uint64
	}{{"page_zero", 0}, {"ordinary_page", 30}} {
		t.Run(tc.name, func(t *testing.T) {
			memory := &testRAM{data: make([]byte, 256*1024)}
			id, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
			device := &directGuardDevice{}
			assist := &assistFixture{pages: map[uint32]uint64{}, failVP: -1}
			p, err := NewPartition(PartitionConfig{
				Memory: memory, Injector: &testInjector{}, VPCount: 1, HeartbeatInstance: id,
				Devices: []vmbus.AdapterDevice{device}, VPAssistOverlay: assist,
				SynICPageOverlay: &cpuidPageOverlay{}, RejectGPADLOverlayAliases: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, setting := range []struct {
				reg   uint32
				value uint64
			}{
				{MSRMessagePage, 0x1001}, {MSREventPage, 0x2001}, {MSRSINT0 + 2, 0x51}, {MSRControl, 1},
			} {
				if err := p.WriteMSR(1, 0, setting.reg, setting.value); err != nil {
					t.Fatal(err)
				}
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
			now := time.Now()
			if err := p.Tick(1, now); err != nil || device.bus != nil || read32(t, memory, 0x1000+2*slotSize+16) != vmbus.OpenResult {
				t.Fatalf("device started before open result left its slot: %v", err)
			}
			if err := p.WriteMSR(1, 0, MSRMessagePage, 0); !errors.Is(err, vmbus.ErrOpenReceiptPending) {
				t.Fatalf("change page with unconsumed open result: %v", err)
			}
			// The guest can clear the slot and change its message page before
			// the next service tick. The cleared receipt must survive that change.
			if err := memory.Store32(0x1000+2*slotSize, 0); err != nil {
				t.Fatal(err)
			}
			if err := p.WriteMSR(1, 0, MSRMessagePage, 0); err != nil {
				t.Fatal(err)
			}
			if err := p.WriteMSR(1, 0, MSRMessagePage, 0x1001); err != nil {
				t.Fatal(err)
			}
			drain()
			if err := p.Tick(1, now.Add(time.Millisecond)); err != nil || device.bus == nil {
				t.Fatalf("open device: %v", err)
			}
			packet := testDirectPacket(tc.pfn)
			if err := memory.Write(21*vmbus.PageSize, packet); err != nil {
				t.Fatal(err)
			}
			if err := memory.Store32(20*vmbus.PageSize, uint32(len(packet))); err != nil {
				t.Fatal(err)
			}
			device.read = true
			if err := p.Tick(1, now.Add(2*time.Millisecond)); err != nil || device.last == nil {
				t.Fatalf("receive direct packet: %v", err)
			}
			if err := p.WriteMSR(1, 0, MSRVPAssistPage, tc.pfn*vmbus.PageSize|1); !errors.Is(err, ErrConfig) {
				t.Fatalf("live direct buffer allowed as overlay: %v", err)
			}
			if err := device.last.Close(); err != nil {
				t.Fatal(err)
			}
			if err := p.WriteMSR(1, 0, MSRVPAssistPage, tc.pfn*vmbus.PageSize|1); err != nil {
				t.Fatalf("closed direct page remained reserved: %v", err)
			}
			if err := memory.Write(21*vmbus.PageSize+uint64(len(packet)), packet); err != nil {
				t.Fatal(err)
			}
			if err := memory.Store32(20*vmbus.PageSize, uint32(2*len(packet))); err != nil {
				t.Fatal(err)
			}
			device.read = true
			if err := p.Tick(1, now.Add(2*time.Millisecond)); !errors.Is(err, vmbus.ErrCorrupt) {
				t.Fatalf("direct buffer over active overlay was accepted: %v", err)
			}
			if index, err := memory.Load32(20*vmbus.PageSize + 4); err != nil || index != uint32(len(packet)) {
				t.Fatalf("conflicting packet consumed: index=%d err=%v", index, err)
			}
		})
	}
}
