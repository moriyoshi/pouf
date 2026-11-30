// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

// The register numbers and field meanings follow Microsoft's Hyper-V TLFS:
// https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/inter-partition-communication
const (
	MSRControl     uint32 = 0x40000080
	MSRVersion     uint32 = 0x40000081
	MSREventPage   uint32 = 0x40000082
	MSRMessagePage uint32 = 0x40000083
	MSREOM         uint32 = 0x40000084
	MSRSINT0       uint32 = 0x40000090
	sintMask              = uint64(1 << 16)
	sintAutoEOI           = uint64(1 << 17)
)

type registerState struct {
	control, message, event, assist uint64
	sint                            [sintCount]uint64
	timers                          [4]syntheticTimer
}

func (p *Partition) resetRegisters() error {
	clear(p.registers)
	for i := range p.registers {
		for j := range p.registers[i].sint {
			p.registers[i].sint[j] = sintMask
		}
		if p.synICInitiallyEnabled {
			if err := p.sink.SetEnabled(uint32(i), true); err != nil {
				return err
			}
			p.registers[i].control = 1
		}
	}
	return nil
}
func enabledPage(gpa uint64) uint64 {
	if gpa == 0 {
		return 0
	}
	return gpa | 1
}
func activePage(raw uint64) uint64 {
	if raw&1 == 0 {
		return 0
	}
	return raw &^ uint64(pageSize-1)
}

// ReadMSR reads supported SynIC and optional x64 registers. Unknown registers
// return ErrConfig so a CPU backend can inject the appropriate guest exception.
func (p *Partition) ReadMSR(generation uint64, vp uint32, reg uint32) (uint64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.readMSRLocked(generation, vp, reg)
}

func (p *Partition) readMSRLocked(generation uint64, vp uint32, reg uint32) (uint64, error) {
	if err := p.check(generation); err != nil {
		return 0, err
	}
	if vp >= p.vpCount {
		return 0, ErrConfig
	}
	if reg >= MSRSTimer0Config && reg <= MSRSTimer3Count {
		if !p.syntheticTimers {
			return 0, ErrConfig
		}
		t := &p.registers[vp].timers[(reg-MSRSTimer0Config)/2]
		if (reg-MSRSTimer0Config)%2 == 0 {
			return t.config, nil
		}
		return t.count, nil
	}
	if p.overlay != nil {
		switch reg {
		case MSRGuestOSID:
			return p.guestOSID, nil
		case MSRHypercall:
			return p.hypercall, nil
		case MSRVPIndex:
			return uint64(vp), nil
		case MSRTimeRefCount:
			if p.referenceCounter == nil {
				return 0, ErrConfig
			}
			return p.readReferenceCounter()
		}
	}
	r := &p.registers[vp]
	switch reg {
	case MSRVPAssistPage:
		if p.assist == nil {
			return 0, ErrConfig
		}
		return r.assist, nil
	case MSRControl:
		return r.control, nil
	case MSRVersion:
		return 1, nil
	case MSREventPage:
		return r.event, nil
	case MSRMessagePage:
		return r.message, nil
	case MSREOM:
		return 0, nil
	default:
		if reg >= MSRSINT0 && reg < MSRSINT0+sintCount {
			return r.sint[reg-MSRSINT0], nil
		}
		return 0, ErrConfig
	}
}

// WriteMSR handles supported SynIC and optional x64 registers. AutoEOI requires
// an AutoEOIInjector; polling remains unsupported. The backend must reject overlaps with any other
// hypervisor-owned pages and translate ErrConfig into a guest fault.
func (p *Partition) WriteMSR(generation uint64, vp uint32, reg uint32, value uint64) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.writeMSRLocked(generation, vp, reg, value)
}

func (p *Partition) writeMSRLocked(generation uint64, vp uint32, reg uint32, value uint64) error {
	if err := p.check(generation); err != nil {
		return err
	}
	if vp >= p.vpCount {
		return ErrConfig
	}
	if reg >= MSRSTimer0Config && reg <= MSRSTimer3Count {
		if !p.syntheticTimers {
			return ErrConfig
		}
		return p.writeSyntheticTimer(vp, reg, value)
	}
	if p.overlay != nil {
		switch reg {
		case MSRGuestOSID:
			return p.writeGuestOSID(value)
		case MSRHypercall:
			return p.writeHypercall(value)
		}
	}
	r := &p.registers[vp]
	switch reg {
	case MSRVPAssistPage:
		if p.assist == nil {
			return ErrConfig
		}
		return p.writeVPAssist(vp, value)
	case MSRControl:
		if value & ^uint64(1) != 0 {
			return ErrConfig
		}
		if err := p.sink.SetEnabled(vp, value&1 != 0); err != nil {
			return err
		}
		r.control = value
	case MSREventPage, MSRMessagePage:
		if value&uint64(pageSize-2) != 0 {
			return ErrConfig
		}
		message, event := r.message, r.event
		if reg == MSRMessagePage {
			message = value
		} else {
			event = value
		}
		if value&1 != 0 && activePage(value) == 0 {
			return ErrConfig
		}
		if reg == MSRMessagePage && activePage(r.message) != activePage(message) {
			if err := p.adapter.ObserveOpenReceipts(generation, vp); err != nil {
				return err
			}
		}
		if p.overlapsHypercall(activePage(message)) || p.overlapsHypercall(activePage(event)) {
			return ErrConfig
		}
		if (message&1 != 0 && p.overlapsAssist(activePage(message))) || (event&1 != 0 && p.overlapsAssist(activePage(event))) {
			return ErrConfig
		}
		if p.sink.overlay != nil && ((message&1 != 0 && p.vmbusPageConflict(activePage(message))) || (event&1 != 0 && p.vmbusPageConflict(activePage(event)))) {
			return ErrConfig
		}
		if err := p.sink.SetPages(vp, activePage(message), activePage(event)); err != nil {
			return err
		}
		r.message, r.event = message, event
	case MSREOM:
		if err := p.adapter.Drain(generation); err != nil {
			return err
		}
		return p.sink.Retry(vp)
	default:
		if reg < MSRSINT0 || reg >= MSRSINT0+sintCount || value & ^uint64(0xff|sintMask|sintAutoEOI) != 0 {
			return ErrConfig
		}
		sint := uint8(reg - MSRSINT0)
		if err := p.sink.SetSINTMode(vp, sint, uint8(value), value&sintMask != 0, value&sintAutoEOI != 0); err != nil {
			return err
		}
		r.sint[sint] = value
	}
	return p.adapter.Drain(generation)
}
