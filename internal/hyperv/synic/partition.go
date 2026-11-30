// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"errors"
	"sync"
	"time"

	"pouf/internal/hyperv/vmbus"
)

// ErrResetPending requires the owner to keep the VM stopped and retry Reset.
var ErrResetPending = errors.New("partition reset requires retry")

// PartitionConfig supplies VM-owned RAM, interrupt injection and explicit
// device factories. It does not create a VM or intercept CPU instructions.
type PartitionConfig struct {
	// ReferenceCounter returns partition-relative 100 ns ticks. It must advance
	// strictly between guest reads while any vCPU runs, stop when all vCPUs are
	// suspended, and remain valid across partition reset. It must not reenter p.
	ReferenceCounter func() (uint64, error)
	// SyntheticTimers enables the bounded synthetic timer interface.
	// The owner must drive Tick while the guest runs, including when idle.
	SyntheticTimers bool
	// LazyTimerVPAvailable reports whether a VP can receive lazy timer
	// expirations. A halted VP that can be woken by an interrupt is available;
	// a suspended or unscheduled VP is not. The owner must call Tick when
	// availability changes, and must not reenter the partition. If omitted,
	// lazy timer configuration is rejected.
	LazyTimerVPAvailable func(vp uint32) (bool, error)
	Memory               Memory
	Injector             Injector
	HypercallOverlay     HypercallOverlay
	SynICPageOverlay     SynICPageOverlay
	VPAssistOverlay      VPAssistOverlay
	// RejectGPADLOverlayAliases is for backends that cannot preserve GPADL or
	// direct-buffer mappings when an overlay replaces their GPA. It is not a
	// substitute for quiescing CPUs or external DMA during remapping.
	RejectGPADLOverlayAliases bool
	VPCount                   uint32
	// SynICInitiallyEnabled selects an enabled SCONTROL at creation and reset.
	SynICInitiallyEnabled               bool
	HeartbeatInstance                   vmbus.GUID
	Devices                             []vmbus.AdapterDevice
	QueueCapacity                       int
	HeartbeatInterval, HeartbeatTimeout time.Duration
}

// sampleReferenceCounter is called with the partition locked. Timer polling
// may observe the same 100 ns tick more than once; it must never go backwards.
func (p *Partition) sampleReferenceCounter() (uint64, error) {
	value, err := p.referenceCounter()
	if err != nil {
		return 0, err
	}
	if p.referenceRead && value < p.referenceLast {
		return 0, errors.New("partition reference counter regressed")
	}
	p.referenceLast, p.referenceRead = value, true
	return value, nil
}

// Guest register reads have the stronger TLFS requirement that consecutive
// values advance across all vCPUs. Internal timer samples do not count as reads.
func (p *Partition) readReferenceCounter() (uint64, error) {
	value, err := p.sampleReferenceCounter()
	if err != nil {
		return 0, err
	}
	if p.guestReferenceRead && value <= p.guestReferenceLast {
		return 0, errors.New("partition reference counter did not advance")
	}
	p.guestReferenceLast, p.guestReferenceRead = value, true
	return value, nil
}

// Partition is the generation-checked boundary a VM backend can call when it
// handles Hyper-V register writes, hypercalls, timer ticks and VM reset. The
// backend must serialize guest memory mapping changes with these methods, stop
// vCPUs before Reset, and never reenter from Memory, Injector, or a device.
type Partition struct {
	mu                        sync.Mutex
	sink                      *Sink
	adapter                   *vmbus.Adapter
	generation                uint64
	vpCount                   uint32
	registers                 []registerState
	overlay                   HypercallOverlay
	assist                    VPAssistOverlay
	guestOSID                 uint64
	hypercall                 uint64
	resetPending              bool
	referenceCounter          func() (uint64, error)
	referenceLast             uint64
	referenceRead             bool
	guestReferenceLast        uint64
	guestReferenceRead        bool
	synICInitiallyEnabled     bool
	syntheticTimers           bool
	lazyTimerVPAvailable      func(uint32) (bool, error)
	rejectGPADLOverlayAliases bool
}

func NewPartition(c PartitionConfig) (*Partition, error) {
	if c.SyntheticTimers && c.ReferenceCounter == nil || c.LazyTimerVPAvailable != nil && !c.SyntheticTimers {
		return nil, ErrConfig
	}
	sink, err := New(c.Memory, c.Injector, c.VPCount)
	if err != nil {
		return nil, err
	}
	sink.overlay = c.SynICPageOverlay
	p := &Partition{sink: sink, generation: 1, vpCount: c.VPCount, referenceCounter: c.ReferenceCounter, registers: make([]registerState, c.VPCount), overlay: c.HypercallOverlay, assist: c.VPAssistOverlay, synICInitiallyEnabled: c.SynICInitiallyEnabled, syntheticTimers: c.SyntheticTimers, lazyTimerVPAvailable: c.LazyTimerVPAvailable, rejectGPADLOverlayAliases: c.RejectGPADLOverlayAliases}
	var pageAllowed func(uint64) bool
	if c.RejectGPADLOverlayAliases {
		// Partition operations serialize GPADL construction and register writes
		// under p.mu; this callback must not reacquire it or call the bus.
		pageAllowed = func(gpa uint64) bool { return !p.ownsOverlayPage(gpa) }
	}
	adapter, err := vmbus.NewAdapter(vmbus.AdapterConfig{Memory: c.Memory, VPCount: c.VPCount, HeartbeatInstance: c.HeartbeatInstance, Sink: sink, Devices: c.Devices, QueueCapacity: c.QueueCapacity, HeartbeatInterval: c.HeartbeatInterval, HeartbeatTimeout: c.HeartbeatTimeout, GPADLPageAllowed: pageAllowed, DirectPageAllowed: pageAllowed})
	if err != nil {
		return nil, err
	}
	p.adapter = adapter
	if err := p.resetRegisters(); err != nil {
		return nil, err
	}
	return p, nil
}

// Both helpers are called with p.mu held, except during unpublished setup.
func (p *Partition) ownsOverlayPage(gpa uint64) bool {
	if p.overlapsHypercall(gpa) || p.overlapsAssist(gpa) {
		return true
	}
	if p.sink.overlay == nil {
		return false
	}
	for i := range p.registers {
		r := &p.registers[i]
		if r.message&1 != 0 && activePage(r.message) == gpa || r.event&1 != 0 && activePage(r.event) == gpa {
			return true
		}
	}
	return false
}

func (p *Partition) vmbusPageConflict(gpa uint64) bool {
	return p.rejectGPADLOverlayAliases && p.adapter.HasProtectedPage(gpa)
}
func (p *Partition) check(generation uint64) error {
	if generation != p.generation {
		return vmbus.ErrStaleGeneration
	}
	if p.resetPending {
		return ErrResetPending
	}
	return nil
}
func (p *Partition) Snapshot() vmbus.AdapterSnapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.adapter.Snapshot()
}

// ConfigurePages applies guest page-register settings and retries messages
// previously held while their page was unavailable. The backend must validate
// overlap against other hypervisor-owned pages before calling this method.
func (p *Partition) ConfigurePages(generation uint64, vp uint32, messagePage, eventPage uint64) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.check(generation); err != nil {
		return err
	}
	if vp >= p.vpCount {
		return ErrConfig
	}
	if activePage(p.registers[vp].message) != messagePage {
		if err := p.adapter.ObserveOpenReceipts(generation, vp); err != nil {
			return err
		}
	}
	if p.overlapsHypercall(messagePage) || p.overlapsHypercall(eventPage) || (messagePage != 0 && p.overlapsAssist(messagePage)) || (eventPage != 0 && p.overlapsAssist(eventPage)) || (p.sink.overlay != nil && ((messagePage != 0 && p.vmbusPageConflict(messagePage)) || (eventPage != 0 && p.vmbusPageConflict(eventPage)))) {
		return ErrConfig
	}
	if err := p.sink.SetPages(vp, messagePage, eventPage); err != nil {
		return err
	}
	p.registers[vp].message, p.registers[vp].event = enabledPage(messagePage), enabledPage(eventPage)
	return p.adapter.Drain(generation)
}
func (p *Partition) SetEnabled(generation uint64, vp uint32, enabled bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.check(generation); err != nil {
		return err
	}
	if err := p.sink.SetEnabled(vp, enabled); err != nil {
		return err
	}
	p.registers[vp].control = 0
	if enabled {
		p.registers[vp].control = 1
	}
	return p.adapter.Drain(generation)
}
func (p *Partition) ConfigureSINT(generation uint64, vp uint32, sint, vector uint8, masked bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.check(generation); err != nil {
		return err
	}
	if err := p.sink.SetSINT(vp, sint, vector, masked); err != nil {
		return err
	}
	p.registers[vp].sint[sint] = uint64(vector)
	if masked {
		p.registers[vp].sint[sint] |= 1 << 16
	}
	return p.adapter.Drain(generation)
}
func (p *Partition) PostMessage(generation uint64, input []byte) (vmbus.Status, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.check(generation); err != nil {
		return vmbus.InvalidConnectionID, err
	}
	return p.adapter.PostMessage(generation, input)
}
func (p *Partition) SignalEvent(generation uint64, input uint64) (vmbus.Status, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.check(generation); err != nil {
		return vmbus.InvalidConnectionID, err
	}
	return p.adapter.SignalEvent(generation, input)
}

// EOM retries retained control messages after the guest clears a message slot.
// The register write is a trigger; its value does not form part of the API.
func (p *Partition) EOM(generation uint64, vp uint32) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.check(generation); err != nil {
		return err
	}
	if vp >= p.vpCount {
		return ErrConfig
	}
	if err := p.adapter.Drain(generation); err != nil {
		return err
	}
	return p.sink.Retry(vp)
}

// Tick must run even without guest signals to retry backpressure and deadlines.
func (p *Partition) Tick(generation uint64, now time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.check(generation); err != nil {
		return err
	}
	if err := p.adapter.Tick(generation, now); err != nil {
		return err
	}
	if p.syntheticTimers {
		if err := p.tickSyntheticTimers(); err != nil {
			return err
		}
	}
	for vp := uint32(0); vp < p.vpCount; vp++ {
		if err := p.sink.Retry(vp); err != nil {
			return err
		}
	}
	return nil
}

// Reset stops and invalidates every earlier generation after removing overlays.
// It also recovers a sink stopped by a delivery fault. If overlay removal fails, the owner must keep vCPUs and workers stopped and
// retry Reset; earlier removals remain in effect and the generation is unchanged.
func (p *Partition) Reset() (uint64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.resetPending = true
	if p.sink.overlay != nil {
		// The sink's page state, not the register mirror, records the active
		// overlays: a fault after an overlay change leaves the mirror stale.
		// Removal bypasses the sink's failure gate so a guest-triggered
		// delivery fault cannot make reset fail permanently.
		for vp := range p.registers {
			if err := p.sink.removePagesForReset(uint32(vp)); err != nil {
				return p.generation, err
			}
			r := &p.registers[vp]
			r.message, r.event = 0, 0
		}
	}
	for vp := range p.registers {
		r := &p.registers[vp]
		if r.assist&1 == 0 {
			continue
		}
		if err := p.assist.SetVPAssistOverlay(uint32(vp), true, pageAddress(r.assist), false, 0); err != nil {
			return p.generation, err
		}
		r.assist &^= 1
	}
	if p.hypercall&1 != 0 {
		if err := p.overlay.SetHypercallOverlay(true, p.hypercall&^uint64(pageSize-1), false, 0); err != nil {
			return p.generation, err
		}
		p.hypercall &^= 1
	}
	generation, err := p.adapter.Reset()
	if generation != p.generation {
		err = errors.Join(err, p.resetRegisters())
		p.guestOSID, p.hypercall = 0, 0
		p.resetPending = false
	}
	p.generation = generation
	return generation, err
}
