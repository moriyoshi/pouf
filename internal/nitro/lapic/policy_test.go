// SPDX-License-Identifier: MIT OR Apache-2.0

package lapic

import "testing"

// fakeAPIC demonstrates the backend contract, including ICR readback and the
// atomic mask operation. It is not a CPU emulator or a guest boot test.
type fakeAPIC struct {
	svr       [2]uint32
	lvt       [2]map[uint32]uint32
	icr       [2]uint32
	esr       [2]uint32
	apStarted bool
	delivered int
}

func newFakeAPIC() *fakeAPIC {
	f := &fakeAPIC{svr: [2]uint32{0x1ff, 0xff}}
	for i := range f.lvt {
		f.lvt[i] = map[uint32]uint32{LVTTimer: 0x40, LVTLINT0: 0x700, LVTLINT1: 0x400, LVTError: 0x41}
	}
	return f
}

func (f *fakeAPIC) apply(vp int, offset uint32, d Decision) {
	if d.MaskImplementedLVT {
		for key, value := range f.lvt[vp] {
			f.lvt[vp][key] = value | LVTMask
		}
	}
	switch offset {
	case SVR:
		f.svr[vp] = d.Value
	case ICRLow:
		f.icr[vp] = d.Value &^ DeliveryBusy
		if d.Action == Forward && (d.Value>>8)&7 == 6 {
			f.apStarted = true
		}
	default:
		if isLVT(offset) {
			f.lvt[vp][offset] = d.Value
		}
	}
}

func (f *fakeAPIC) write(vp int, offset, value uint32) {
	f.apply(vp, offset, Write(vp == 0, offset, value, f.svr[vp]))
}

func TestObservedHandoffAndSMPRegression(t *testing.T) {
	f := newFakeAPIC()
	f.apply(0, SVR, Handoff())
	if f.svr[0] != 0xff || f.svr[1] != 0xff {
		t.Fatalf("handoff changed unexpected SVR: %#v", f.svr)
	}
	for offset, value := range f.lvt[0] {
		if value&LVTMask == 0 {
			t.Fatalf("LVT %#x not masked: %#x", offset, value)
		}
	}
	f.write(0, LVTLINT1, 0x400)
	if f.lvt[0][LVTLINT1] != 0x10400 {
		t.Fatalf("disabled LINT1 accepted unmasked NMI: %#x", f.lvt[0][LVTLINT1])
	}
	for _, command := range []uint32{0xc500, 0x8500, 0x609, 0x609} {
		f.write(0, ICRLow, command|DeliveryBusy)
		if f.icr[0]&DeliveryBusy != 0 || f.esr[0] != 0 {
			t.Fatalf("suppressed IPI did not appear delivered: ICR=%#x ESR=%#x", f.icr[0], f.esr[0])
		}
	}
	if f.apStarted || AcceptFixed(true, f.svr[0]) {
		t.Fatal("disabled BSP started AP or accepted fixed interrupt")
	}
	f.write(0, SVR, f.svr[0]|SoftwareEnable)
	if f.lvt[0][LVTLINT1]&LVTMask == 0 {
		t.Fatal("re-enabling unexpectedly unmasked LVT")
	}
	f.write(0, LVTLINT1, 0x400)
	f.write(0, ICRLow, 0x609)
	if !f.apStarted || f.lvt[0][LVTLINT1] != 0x400 || !AcceptFixed(true, f.svr[0]) {
		t.Fatal("enabled control did not pass through")
	}
}

func TestPolicyScopeAndReadback(t *testing.T) {
	for _, offset := range []uint32{LVTCMCI, LVTTimer, LVTThermal, LVTPerformance, LVTLINT0, LVTLINT1, LVTError} {
		if got := Write(true, offset, 0x40, 0xff); got.Action != Forward || got.Value != 0x10040 {
			t.Errorf("LVT %#x: %+v", offset, got)
		}
		if got := Write(false, offset, 0x40, 0xff); got.Value != 0x40 || got.MaskImplementedLVT {
			t.Errorf("AP LVT %#x changed: %+v", offset, got)
		}
	}
	for _, command := range []uint32{0x40, 0x400, 0x700} { // fixed, NMI, ExtINT
		if got := Write(true, ICRLow, command, 0xff); got.Action != Forward || got.Value != command {
			t.Errorf("unobserved mode was changed: %#x %+v", command, got)
		}
	}
	if got := Write(false, ICRLow, 0x609, 0xff); got.Action != Forward {
		t.Fatal("AP IPI was suppressed")
	}
	if got := Write(true, SVR, 0xff, 0x1ff); !got.MaskImplementedLVT {
		t.Fatal("disabling BSP must mask existing LVT entries")
	}
	if got := Write(false, SVR, 0xff, 0x1ff); got.MaskImplementedLVT {
		t.Fatal("AP disable used BSP policy")
	}
	if !AcceptFixed(false, 0xff) || !AcceptFixed(true, 0x1ff) || AcceptFixed(true, 0xff) {
		t.Fatal("fixed-interrupt routing scope")
	}
}
