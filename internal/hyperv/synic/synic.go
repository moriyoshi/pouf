// SPDX-License-Identifier: MIT OR Apache-2.0

// Package synic implements a bounded guest-memory delivery sink for the VMBus
// adapter. A VM backend must intercept/configure the SynIC registers, provide
// atomic guest-RAM access, inject interrupts, and call Adapter.Drain after EOM.
package synic

import (
	"bytes"
	"errors"
	"sync"

	"pouf/internal/hyperv/vmbus"
)

// Layout and register semantics: Microsoft Hypervisor Top Level Functional Spec,
// https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/inter-partition-communication
const (
	pageSize   = 4096
	sintCount  = 16
	slotSize   = 256
	maxFlags   = 2048
	pendingBit = uint32(1 << 8) // message flags byte, bit zero
)

var (
	ErrConfig = errors.New("invalid SynIC configuration")
	ErrFault  = errors.New("SynIC delivery faulted")
)

// Memory must provide the VMBus RAM contract and a sequentially consistent
// atomic OR on naturally aligned guest words. Or32 returns the previous word.
// It must reject ROM, MMIO, and non-writable guest ranges and never call Sink.
type Memory interface {
	vmbus.Memory
	Or32(gpa uint64, mask uint32) (uint32, error)
}

// Injector delivers a fixed, edge-triggered interrupt to the specified VP.
// False means the backend cannot yet inject it; the sink retains the request.
// It must not call back into Sink or the adapter while a method is active.
type Injector interface {
	Inject(vp uint32, vector uint8) (accepted bool, err error)
}

// VectorInjector is an optional backend capability for injectors that can
// deliver only some vectors. SetSINT rejects an unmasked SINT whose vector
// CanInject reports as undeliverable, so a guest register write fails instead
// of faulting the sink at delivery. CanInject must be a pure, non-reentrant
// query whose answer does not change while the sink exists.
type VectorInjector interface {
	Injector
	CanInject(vector uint8) bool
}

// AutoEOIInjector is an optional x86 backend capability. It must inject an
// interrupt without leaving its vector in the local APIC in-service register.
// It has the same retry and non-reentrancy contract as Injector.
type AutoEOIInjector interface {
	Injector
	InjectAutoEOI(vp uint32, vector uint8) (accepted bool, err error)
}

type source struct {
	vector                 uint8
	masked, autoEOI        bool
	messageWake, eventWake bool
}
type processor struct {
	enabled                      bool
	messagePage, eventPage       uint64
	messageEpoch                 uint64
	messageEnabled, eventEnabled bool
	sint                         [sintCount]source
	pending                      [sintCount][maxFlags / 32]uint32
}

// SynICPageOverlay atomically replaces the active message/event overlays for
// one VP. Zero denotes an absent page. New overlays must be zero initialized,
// and disabling an overlay must restore the hidden guest backing. The backend
// must stop all vCPUs and serialize other GPA mapping and device access, reject
// collisions, and leave mappings unchanged on error. It must not reenter Sink.
type SynICPageOverlay interface {
	SetSynICPages(vp uint32, oldMessage, oldEvent, newMessage, newEvent uint64) error
}

type Sink struct {
	mu               sync.Mutex
	memory           Memory
	overlay          SynICPageOverlay
	injector         Injector
	vps              []processor
	generation       uint64
	nextMessageEpoch uint64
	failure          error
}

func New(memory Memory, injector Injector, vpCount uint32) (*Sink, error) {
	if memory == nil || injector == nil || vpCount == 0 || vpCount > 256 {
		return nil, ErrConfig
	}
	return &Sink{memory: memory, injector: injector, vps: make([]processor, vpCount)}, nil
}
func (s *Sink) fail(err error) error {
	if s.failure == nil {
		s.failure = err
	}
	return errors.Join(ErrFault, s.failure)
}
func (s *Sink) check(vp uint32) (*processor, error) {
	if s.failure != nil {
		return nil, errors.Join(ErrFault, s.failure)
	}
	if s.generation == 0 || vp >= uint32(len(s.vps)) {
		return nil, ErrConfig
	}
	return &s.vps[vp], nil
}

// Reset implements vmbus.Sink. The owner must stop vCPUs and discard old
// callbacks first. It resets registers and staged events without writing to
// old guest pages. The VM backend initializes guest RAM as part of VM reset.
func (s *Sink) Reset(generation uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if generation == 0 || generation <= s.generation {
		return ErrConfig
	}
	clear(s.vps)
	for i := range s.vps {
		for j := range s.vps[i].sint {
			s.vps[i].sint[j].masked = true
		}
	}
	s.generation = generation
	s.failure = nil
	return nil
}

// SetEnabled models the SynIC control enable bit. Pending event bits and
// deferred interrupts are retried when it is enabled.
func (s *Sink) SetEnabled(vp uint32, enabled bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, err := s.check(vp)
	if err != nil {
		return err
	}
	v.enabled = enabled
	return s.flush(vp, v)
}

// SetPages configures the message and event pages. Zero disables a page; an
// enabled page must be nonzero, page aligned, writable RAM and distinct from
// all other SynIC pages. The VM backend must also prevent overlap with its
// hypercall and other hypervisor-owned pages. Without an overlay backend,
// guest pages must be initialized before enabling them. Remapping an enabled page requires disabling it first.
// Disabling a page drops deferred interrupts for its already-published data;
// event flags not yet published remain staged for a later enabled event page.
func (s *Sink) SetPages(vp uint32, messagePage, eventPage uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, err := s.check(vp)
	if err != nil {
		return err
	}
	if (v.messageEnabled && messagePage != 0 && messagePage != v.messagePage) || (v.eventEnabled && eventPage != 0 && eventPage != v.eventPage) {
		return ErrConfig
	}
	for _, address := range []uint64{messagePage, eventPage} {
		if address != 0 && (address%pageSize != 0 || address > ^uint64(0)-(pageSize-1) || s.memory.Validate(address, pageSize) != nil) {
			return ErrConfig
		}
	}
	if messagePage != 0 && messagePage == eventPage {
		return ErrConfig
	}
	if v.messagePage != messagePage && s.nextMessageEpoch == ^uint64(0) {
		return ErrConfig
	}
	for i := range s.vps {
		if uint32(i) == vp {
			continue
		}
		other := &s.vps[i]
		if messagePage != 0 && ((other.messageEnabled && messagePage == other.messagePage) || (other.eventEnabled && messagePage == other.eventPage)) {
			return ErrConfig
		}
		if eventPage != 0 && ((other.messageEnabled && eventPage == other.messagePage) || (other.eventEnabled && eventPage == other.eventPage)) {
			return ErrConfig
		}
	}
	if s.overlay != nil && (v.messagePage != messagePage || v.eventPage != eventPage) {
		if err := s.overlay.SetSynICPages(vp, v.messagePage, v.eventPage, messagePage, eventPage); err != nil {
			return err
		}
	}
	if v.messageEnabled && messagePage == 0 {
		for i := range v.sint {
			v.sint[i].messageWake = false
		}
	}
	if v.eventEnabled && eventPage == 0 {
		for i := range v.sint {
			v.sint[i].eventWake = false
		}
	}
	if v.messagePage != messagePage {
		s.nextMessageEpoch++
		v.messageEpoch = s.nextMessageEpoch
	}
	v.messagePage, v.messageEnabled = messagePage, messagePage != 0
	v.eventPage, v.eventEnabled = eventPage, eventPage != 0
	return s.flush(vp, v)
}

// removePagesForReset removes a VP's message/event overlays during partition
// reset, including after a delivery fault has stopped every other method. It
// publishes nothing and attempts no delivery. The owner must have stopped all
// vCPUs and workers. On overlay failure the pages remain active and the call
// can be retried.
func (s *Sink) removePagesForReset(vp uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if vp >= uint32(len(s.vps)) {
		return ErrConfig
	}
	v := &s.vps[vp]
	if v.messagePage == 0 && v.eventPage == 0 {
		return nil
	}
	if s.overlay != nil {
		if err := s.overlay.SetSynICPages(vp, v.messagePage, v.eventPage, 0, 0); err != nil {
			return err
		}
	}
	for i := range v.sint {
		v.sint[i].messageWake, v.sint[i].eventWake = false, false
	}
	v.messagePage, v.messageEnabled = 0, false
	v.eventPage, v.eventEnabled = 0, false
	return nil
}

// SetSINT configures an ordinary SINT without AutoEOI.
func (s *Sink) SetSINT(vp uint32, sint uint8, vector uint8, masked bool) error {
	return s.SetSINTMode(vp, sint, vector, masked, false)
}

// SetSINTMode configures a SINT. AutoEOI requires a backend that explicitly
// implements AutoEOIInjector; accepting the bit without that capability would
// silently leave an in-service interrupt that the guest does not acknowledge.
func (s *Sink) SetSINTMode(vp uint32, sint uint8, vector uint8, masked, autoEOI bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, err := s.check(vp)
	if err != nil {
		return err
	}
	if sint >= sintCount || (!masked && vector < 16) {
		return ErrConfig
	}
	if autoEOI {
		if _, ok := s.injector.(AutoEOIInjector); !ok {
			return ErrConfig
		}
	}
	if filter, ok := s.injector.(VectorInjector); ok && !masked && !filter.CanInject(vector) {
		return ErrConfig
	}
	v.sint[sint].vector, v.sint[sint].masked, v.sint[sint].autoEOI = vector, masked, autoEOI
	return s.flush(vp, v)
}

// injectDirect delivers a timer interrupt independently of SynIC state.
func (s *Sink) injectDirect(vp uint32, vector uint8) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.check(vp); err != nil {
		return false, err
	}
	if vector < 16 {
		return false, ErrConfig
	}
	accepted, err := s.injector.Inject(vp, vector)
	if err != nil {
		return false, s.fail(err)
	}
	return accepted, nil
}

func (s *Sink) inject(vp uint32, v *processor, sint uint8) error {
	line := &v.sint[sint]
	if (!line.messageWake && !line.eventWake) || !v.enabled || line.masked {
		return nil
	}
	if line.vector < 16 {
		return s.fail(ErrConfig)
	}
	var accepted bool
	var err error
	if line.autoEOI {
		accepted, err = s.injector.(AutoEOIInjector).InjectAutoEOI(vp, line.vector)
	} else {
		accepted, err = s.injector.Inject(vp, line.vector)
	}
	if err != nil {
		return s.fail(err)
	}
	if accepted {
		line.messageWake, line.eventWake = false, false
	}
	return nil
}
func (s *Sink) flush(vp uint32, v *processor) error {
	if !v.enabled {
		return nil
	}
	if v.eventEnabled {
		for sint := 0; sint < sintCount; sint++ {
			for word := 0; word < maxFlags/32; word++ {
				bits := v.pending[sint][word]
				if bits == 0 {
					continue
				}
				addr := v.eventPage + uint64(sint*slotSize+word*4)
				old, err := s.memory.Or32(addr, bits)
				if err != nil {
					return s.fail(err)
				}
				v.pending[sint][word] = 0
				if bits & ^old != 0 {
					v.sint[sint].eventWake = true
				}
			}
		}
	}
	for sint := uint8(0); sint < sintCount; sint++ {
		if err := s.inject(vp, v, sint); err != nil {
			return err
		}
	}
	return nil
}

// Retry retries interrupt and staged-event delivery after a VM backend wakeup.
// After a guest EOM write, the owner must also invoke Adapter.Drain so messages
// retained in the adapter's bounded queue can be offered again.
func (s *Sink) Retry(vp uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, err := s.check(vp)
	if err != nil {
		return err
	}
	return s.flush(vp, v)
}

// TryMessage implements vmbus.Sink. An occupied slot sets MessagePending and
// returns false without accepting the message. Publishing the type is the last
// sequentially consistent store, after the owned payload has been copied.
func (s *Sink) TryMessage(message vmbus.Message) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, err := s.check(message.VP)
	if err != nil {
		return false, err
	}
	if message.SINT >= sintCount || message.Type == 0 || len(message.Payload) > vmbus.MaxPayload {
		return false, ErrConfig
	}
	if !v.enabled || !v.messageEnabled {
		return false, nil
	}
	addr := v.messagePage + uint64(message.SINT)*slotSize
	typ, err := s.memory.Load32(addr)
	if err != nil {
		return false, s.fail(err)
	}
	if typ != 0 {
		if _, err = s.memory.Or32(addr+4, pendingBit); err != nil {
			return false, s.fail(err)
		}
		typ, err = s.memory.Load32(addr)
		if err != nil {
			return false, s.fail(err)
		}
		if typ != 0 {
			return false, nil
		}
	}
	var body [slotSize - 4]byte
	body[0] = byte(len(message.Payload))
	copy(body[12:], message.Payload)
	if err = s.memory.Write(addr+4, body[:]); err != nil {
		return false, s.fail(err)
	}
	if err = s.memory.Store32(addr, message.Type); err != nil {
		return false, s.fail(err)
	}
	v.sint[message.SINT].messageWake = true
	if err = s.inject(message.VP, v, message.SINT); err != nil {
		return false, err
	}
	return true, nil
}

// CaptureOpenReceipt records the message-page generation immediately after a
// successful publication. Reset invalidates all adapter receipts separately.
func (s *Sink) CaptureOpenReceipt(message vmbus.Message) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, err := s.check(message.VP)
	if err != nil {
		return 0, err
	}
	if message.SINT >= sintCount || !v.messageEnabled {
		return 0, ErrConfig
	}
	return v.messageEpoch, nil
}

// OpenReceiptPending reports whether the published message is still in its
// original slot. A changed page cannot establish that the guest consumed it.
func (s *Sink) OpenReceiptPending(message vmbus.Message, token uint64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, err := s.check(message.VP)
	if err != nil {
		return false, err
	}
	if message.SINT >= sintCount || !v.messageEnabled || v.messageEpoch != token ||
		message.Type == 0 || len(message.Payload) > vmbus.MaxPayload {
		return false, ErrConfig
	}
	addr := v.messagePage + uint64(message.SINT)*slotSize
	typ, err := s.memory.Load32(addr)
	if err != nil {
		return false, s.fail(err)
	}
	if typ != message.Type {
		return false, nil
	}
	var body [slotSize - 4]byte
	if err := s.memory.Read(addr+4, body[:]); err != nil {
		return false, s.fail(err)
	}
	return int(body[0]) == len(message.Payload) && bytes.Equal(body[12:12+len(message.Payload)], message.Payload), nil
}

// Signal implements vmbus.Sink. Bits are coalesced and retained while the
// controller/page/interrupt is unavailable; the flag is published before the
// interrupt attempt. Out-of-range flags never touch guest memory.
func (s *Sink) Signal(event vmbus.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, err := s.check(event.VP)
	if err != nil {
		return err
	}
	if event.SINT >= sintCount || event.Flag >= maxFlags {
		return ErrConfig
	}
	word, mask := event.Flag/32, uint32(1)<<(event.Flag%32)
	v.pending[event.SINT][word] |= mask
	return s.flush(event.VP, v)
}

// MessageType reads the slot's publication word for diagnostics. The VM must
// use atomic guest accesses when it consumes a message or clears event flags.
func (s *Sink) MessageType(vp uint32, sint uint8) (uint32, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, err := s.check(vp)
	if err != nil {
		return 0, err
	}
	if sint >= sintCount || !v.messageEnabled {
		return 0, ErrConfig
	}
	return s.memory.Load32(v.messagePage + uint64(sint)*slotSize)
}

var _ vmbus.Sink = (*Sink)(nil)
