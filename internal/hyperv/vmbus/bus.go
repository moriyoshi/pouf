// SPDX-License-Identifier: MIT OR Apache-2.0

package vmbus

import (
	"fmt"
	"sync"
)

const maxTrackedDirectBuffers = 4096

type Config struct {
	Memory  Memory
	VPCount uint32
	Offers  []Offer
	// GPADLPageAllowed is an optional backend constraint, called under the
	// bus lock for each page before it is added to a GPADL. The owner must
	// serialize callback state changes with control messages. The callback
	// must not reenter the bus. Nil permits pages accepted by Memory.Validate.
	GPADLPageAllowed func(gpa uint64) bool
	// DirectPageAllowed similarly constrains request-scoped GPA-direct pages.
	// The callback has the same serialization and non-reentrancy requirements.
	DirectPageAllowed func(gpa uint64) bool
}
type channel struct {
	offer                        Offer
	id                           uint32
	offered, rescinded, released bool
	open                         bool
	openID                       uint32
	generation                   uint64
	userData                     [120]byte
	vp, gpadl                    uint32
	send, receive                *ring // host->guest and guest->host
}
type mapping struct {
	channel  uint32
	expected int
	offset   uint32
	size     uint32
	pages    []uint64
	seen     map[uint64]bool
	pins     uint32
	teardown bool
	multi    *multiMapping
}
type Snapshot struct {
	Connected                                     bool
	Version                                       uint32
	Channels, OpenChannels, GPADLs, ReservedPages int
}
type Bus struct {
	mu                sync.Mutex
	memory            Memory
	vpCount           uint32
	connected         bool
	controlVP         uint32
	channels          []*channel
	maps              map[uint32]*mapping
	reservedPages     int
	gpadlPageAllowed  func(uint64) bool
	directPageAllowed func(uint64) bool
	directBuffers     map[*DirectBuffer]struct{}
	nextGeneration    uint64
}

// New configures a single partition; all resource limits are per Bus.
// It offers no device automatically, and never maps host memory from a PFN.
func New(c Config) (*Bus, error) {
	if c.Memory == nil || c.VPCount == 0 || c.VPCount > 256 || len(c.Offers) > MaxChannels {
		return nil, fmt.Errorf("invalid VMBus configuration")
	}
	b := &Bus{memory: c.Memory, vpCount: c.VPCount, maps: map[uint32]*mapping{}, gpadlPageAllowed: c.GPADLPageAllowed, directPageAllowed: c.DirectPageAllowed}
	if c.DirectPageAllowed != nil {
		b.directBuffers = make(map[*DirectBuffer]struct{})
	}
	seen := map[GUID]bool{}
	for i, offer := range c.Offers {
		if offer.Type == (GUID{}) || offer.Instance == (GUID{}) || seen[offer.Instance] {
			return nil, fmt.Errorf("VMBus offers require nonzero types and unique instance GUIDs")
		}
		seen[offer.Instance] = true
		b.channels = append(b.channels, &channel{offer: offer, id: uint32(i + 1)})
	}
	return b, nil
}

// ChannelInfo is an owned copy for the device/transport adapter. Open user data
// must be interpreted by the selected VSP; the generic bus does not validate it.
type ChannelInfo struct {
	Generation                         uint64
	ID, ConnectionID, OpenID, TargetVP uint32
	Offered, Open, Rescinded, Released bool
	Type, Instance                     GUID
	UserData                           [120]byte
}

func (b *Bus) Channel(id uint32) (ChannelInfo, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c := b.find(id)
	if c == nil {
		return ChannelInfo{}, ErrClosed
	}
	return ChannelInfo{Generation: c.generation, ID: c.id, ConnectionID: eventConnection(c.id), OpenID: c.openID, TargetVP: c.vp, Offered: c.offered, Open: c.open, Rescinded: c.rescinded, Released: c.released, Type: c.offer.Type, Instance: c.offer.Instance, UserData: c.userData}, nil
}

func (b *Bus) Snapshot() Snapshot {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := Snapshot{Connected: b.connected, Channels: len(b.channels), GPADLs: len(b.maps), ReservedPages: b.reservedPages}
	if b.connected {
		s.Version = Version
	}
	for _, c := range b.channels {
		if c.open {
			s.OpenChannels++
		}
	}
	return s
}

// Reset is a partition reset: adapters must stop vCPUs and discard all queued
// messages/events from the previous connection before allowing new hypercalls.
func (b *Bus) Reset() { b.mu.Lock(); defer b.mu.Unlock(); b.reset() }
func (b *Bus) reset() {
	b.connected = false
	b.controlVP = 0
	b.maps = map[uint32]*mapping{}
	b.reservedPages = 0
	clear(b.directBuffers)
	for _, c := range b.channels {
		offer, id := c.offer, c.id
		*c = channel{offer: offer, id: id}
	}
}
func (b *Bus) reply(p []byte) []Message {
	return []Message{{VP: b.controlVP, SINT: MessageSINT, Type: 1, Payload: p}}
}

// CompleteTeardowns returns up to limit replies for accepted teardowns whose
// device pins have been released. The adapter must reserve delivery capacity
// before calling it, as removal and response generation are atomic here.
func (b *Bus) CompleteTeardowns(limit int) []Message {
	b.mu.Lock()
	defer b.mu.Unlock()
	var messages []Message
	for handle, m := range b.maps {
		if len(messages) >= limit {
			break
		}
		if !m.teardown || m.pins != 0 {
			continue
		}
		b.reservedPages -= m.expected
		delete(b.maps, handle)
		out := message(GPADLTorndown, 12)
		le.PutUint32(out[8:], handle)
		messages = append(messages, b.reply(out)...)
	}
	return messages
}

func (b *Bus) find(id uint32) *channel {
	if id == 0 || id > uint32(len(b.channels)) {
		return nil
	}
	return b.channels[id-1]
}
func (b *Bus) page(gpa uint64) bool {
	return gpa != 0 && gpa%PageSize == 0 && gpa <= ^uint64(0)-(PageSize-1) && b.memory.Validate(gpa, PageSize) == nil
}
func (b *Bus) gpadlPage(gpa uint64) bool {
	return b.page(gpa) && (b.gpadlPageAllowed == nil || b.gpadlPageAllowed(gpa))
}

// HasProtectedPage reports registered GPADL pages and live direct-buffer
// pages. Incomplete multi-range GPADLs are checked when fully assembled.
func (b *Bus) HasProtectedPage(gpa uint64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, m := range b.maps {
		if m.seen[gpa] {
			return true
		}
	}
	for d := range b.directBuffers {
		for _, seg := range d.segments {
			if seg.gpa&^uint64(PageSize-1) == gpa {
				return true
			}
		}
	}
	return false
}

// checkDirect runs under b.mu before the ring advances its consumer index.
func (b *Bus) checkDirect(segments []directSegment) error {
	if len(b.directBuffers) >= maxTrackedDirectBuffers {
		return fmt.Errorf("%w: too many outstanding direct buffers", ErrBackpressure)
	}
	for _, seg := range segments {
		if !b.directPageAllowed(seg.gpa &^ uint64(PageSize-1)) {
			return fmt.Errorf("%w: direct buffer overlaps an overlay", ErrCorrupt)
		}
	}
	return nil
}

func (b *Bus) clearDirectChannel(id uint32) {
	for d := range b.directBuffers {
		if d.channel == id {
			delete(b.directBuffers, d)
		}
	}
}

// PostMessage accepts the 256-byte slow HvCallPostMessage input, already copied
// from guest RAM by the transport. Calls and returned message batches must be
// processed in order by the adapter. If a SynIC delivery cannot be queued, the
// adapter must stop/reset the partition, never silently discard an accepted reply.
// Accepted pinned teardowns are completed later through CompleteTeardowns.
func (b *Bus) PostMessage(input []byte) ([]Message, Status) {
	return b.postMessage(input, -1)
}

// postMessage bounds an offer batch while holding the bus lock. A negative
// budget leaves the standalone Bus API unchanged; the adapter supplies its
// available queue capacity so rejected batches cannot mutate offer state.
func (b *Bus) postMessage(input []byte, offerBudget int) ([]Message, Status) {
	if len(input) != 256 {
		return nil, InvalidHypercallInput
	}
	conn := le.Uint32(input)
	size := le.Uint32(input[12:])
	if conn>>24 != 0 || le.Uint32(input[4:]) != 0 || le.Uint32(input[8:]) != 1 || size > MaxPayload {
		return nil, InvalidHypercallInput
	}
	p := append([]byte(nil), input[16:16+int(size)]...)
	if !validMessage(p) {
		return nil, InvalidParameter
	}
	kind := le.Uint32(p)
	b.mu.Lock()
	defer b.mu.Unlock()

	if kind == InitiateContact {
		if len(p) < 40 || b.connected {
			return nil, InvalidParameter
		}
		version := le.Uint32(p[8:])
		// VMBus 6.0 can append a 16-byte client ID, and later versions
		// may extend the message further. Reject unsupported versions with
		// the legacy response so a guest can retry a version we support.
		// The 3.0 implementation must still receive its exact wire layout.
		if (version < 6<<16 && len(p) != 40) ||
			(version >= 6<<16 && len(p) != 40 && len(p) < 56) {
			return nil, InvalidParameter
		}
		vp := le.Uint32(p[12:])
		// Both the primary and multiclient ports accept modern negotiation.
		// The primary port always replies on the VMBus SINT; the multiclient
		// port uses the target SINT in the modern contact message.
		if conn != ControlConnectionID && !(conn == 4 && version >= 5<<16) {
			return nil, InvalidConnectionID
		}
		if vp >= b.vpCount {
			return nil, InvalidParameter
		}
		sint := uint8(MessageSINT)
		if conn == 4 {
			sint = p[16]
			if sint >= 16 || (version >= (5<<16|1) && p[17] != 0) {
				return nil, InvalidParameter
			}
		}
		response := message(VersionResponse, 16)
		// Reject newer protocols so the client can try a supported version.
		if version != Version {
			return []Message{{VP: vp, SINT: sint, Type: 1, Payload: response}}, Success
		}
		interrupt, monitor1, monitor2 := le.Uint64(p[16:]), le.Uint64(p[24:]), le.Uint64(p[32:])
		// Win8.1 uses dedicated channel interrupts; the interrupt page and
		// paired monitor pages may be absent, as in Microsoft firmware.
		if (monitor1 == 0) != (monitor2 == 0) {
			return nil, InvalidParameter
		}
		pages := [3]uint64{interrupt, monitor1, monitor2}
		for i, page := range pages {
			if page == 0 {
				continue
			}
			if !b.page(page) {
				return nil, InvalidParameter
			}
			for _, other := range pages[:i] {
				if page == other {
					return nil, InvalidParameter
				}
			}
		}
		b.connected = true
		b.controlVP = vp
		response[8] = 1
		return b.reply(response), Success
	}
	if conn != ControlConnectionID {
		return nil, InvalidConnectionID
	}
	if !b.connected {
		return nil, InvalidParameter
	}
	switch kind {
	case RequestOffers:
		if len(p) != 8 {
			return nil, InvalidParameter
		}
		if offerBudget >= 0 {
			replies := 1 // AllOffersDelivered is sent even when there are no new offers.
			for _, c := range b.channels {
				if !c.offered && !c.released && !c.rescinded {
					replies++
				}
			}
			if replies > offerBudget {
				return nil, InsufficientBuffers
			}
		}
		var out []Message
		for _, c := range b.channels {
			if c.offered || c.released || c.rescinded {
				continue
			}
			offer := message(OfferChannel, 196)
			copy(offer[8:24], c.offer.Type[:])
			copy(offer[24:40], c.offer.Instance[:])
			le.PutUint16(offer[56:], 4) // VMBUS_CHANNEL_SERVER_SUPPORTS_GPADLS.
			copy(offer[60:180], c.offer.UserData[:])
			le.PutUint32(offer[184:], c.id)
			le.PutUint16(offer[190:], 1) // Dedicated event port; no monitor allocation.
			le.PutUint32(offer[192:], eventConnection(c.id))
			out = append(out, b.reply(offer)...)
			c.offered = true
		}
		return append(out, b.reply(message(AllOffersDelivered, 8))...), Success
	case GPADLHeader:
		return b.gpadlHeader(p)
	case GPADLBody:
		return b.gpadlBody(p)
	case OpenChannel:
		// Firmware may append the optional signal-parameter extension even
		// when the negotiated version did not enable those features.
		if len(p) != 148 && (len(p) != 156 || le.Uint64(p[148:]) != 0) {
			return nil, InvalidParameter
		}
		id, openID, handle, vp, split := le.Uint32(p[8:]), le.Uint32(p[12:]), le.Uint32(p[16:]), le.Uint32(p[20:]), le.Uint32(p[24:])
		out := message(OpenResult, 20)
		le.PutUint32(out[8:], id)
		le.PutUint32(out[12:], openID)
		le.PutUint32(out[16:], openFailed)
		c, m := b.find(id), b.maps[handle]
		// A GPADL with an accepted (deferred) teardown or a live device pin
		// cannot become a ring: its completion would report GPADLTorndown and
		// release the reservation while the open ring still uses its pages.
		if c == nil || !c.offered || c.open || c.rescinded || c.released || vp >= b.vpCount || m == nil || m.channel != id || m.teardown || m.pins != 0 || m.multi != nil || m.offset != 0 || m.size%PageSize != 0 || len(m.pages) != m.expected || split < 2 || uint64(split)+2 > uint64(len(m.pages)) {
			return b.reply(out), Success
		}
		receive, err := newRing(b.memory, m.pages[:split])
		if err != nil {
			return b.reply(out), Success
		}
		if b.directPageAllowed != nil {
			receive.directCheck = b.checkDirect
		}
		send, err := newRing(b.memory, m.pages[split:])
		if err != nil {
			return b.reply(out), Success
		}
		if _, _, err = receive.indices(); err != nil {
			return b.reply(out), Success
		}
		if _, _, err = send.indices(); err != nil {
			return b.reply(out), Success
		}
		// Host sends with explicit retry on ErrFull; it does not advertise the
		// pending-send optimization in its producer ring.
		if err = send.store(64, 0); err != nil {
			return b.reply(out), Success
		}
		if b.nextGeneration == ^uint64(0) {
			return b.reply(out), Success
		}
		b.nextGeneration++
		c.generation = b.nextGeneration
		c.open = true
		c.openID = openID
		copy(c.userData[:], p[28:148])
		c.vp = vp
		c.gpadl = handle
		c.receive = receive
		c.send = send
		le.PutUint32(out[16:], 0)
		return b.reply(out), Success
	case CloseChannel:
		if len(p) != 12 {
			return nil, InvalidParameter
		}
		c := b.find(le.Uint32(p[8:]))
		if c == nil || !c.open {
			return nil, InvalidParameter
		}
		c.open = false
		b.clearDirectChannel(c.id)
		c.send = nil
		c.receive = nil
		c.gpadl = 0
		return nil, Success
	case GPADLTeardown:
		if len(p) != 16 {
			return nil, InvalidParameter
		}
		id, handle := le.Uint32(p[8:]), le.Uint32(p[12:])
		c, m := b.find(id), b.maps[handle]
		if c == nil || m == nil || m.channel != id || m.teardown || (c.open && c.gpadl == handle) {
			return nil, InvalidParameter
		}
		if m.pins != 0 {
			// A device can still be consuming a preceding ring message. Accept
			// the request, but keep the mapping until its last pin is closed.
			m.teardown = true
			return nil, Success
		}
		b.reservedPages -= m.expected
		delete(b.maps, handle)
		out := message(GPADLTorndown, 12)
		le.PutUint32(out[8:], handle)
		return b.reply(out), Success
	case RelIDReleased:
		if len(p) != 12 {
			return nil, InvalidParameter
		}
		c := b.find(le.Uint32(p[8:]))
		if c == nil || !c.offered || c.open || c.released {
			return nil, InvalidParameter
		}
		for _, m := range b.maps {
			if m.channel == c.id {
				return nil, InvalidParameter
			}
		}
		c.released = true
		return nil, Success
	case Unload:
		if len(p) != 8 {
			return nil, InvalidParameter
		}
		out := b.reply(message(UnloadResponse, 8))
		b.reset()
		return out, Success
	default:
		return nil, InvalidParameter
	}
}
func eventConnection(id uint32) uint32 { return 0x1000 + id }

// SignalEvent decodes the fast HvCallSignalEvent argument, or the little-endian
// value copied from the 8-byte slow input. The returned channel must be drained
// by its VSP; notification is only a hint and does not prove data is present.
func (b *Bus) SignalEvent(input uint64) (uint32, Status) {
	if input>>48 != 0 || input&0xff000000 != 0 {
		return 0, InvalidHypercallInput
	}
	if (input>>32)&0xffff != 0 {
		return 0, InvalidPortID
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.connected {
		return 0, InvalidConnectionID
	}
	conn := uint32(input)
	if conn <= 0x1000 {
		return 0, InvalidConnectionID
	}
	c := b.find(conn - 0x1000)
	if c == nil || !c.open || c.rescinded || c.released {
		return 0, InvalidConnectionID
	}
	return c.id, Success
}
func (b *Bus) event(c *channel, notify bool) *Event {
	if !notify {
		return nil
	}
	return &Event{VP: c.vp, SINT: MessageSINT, Flag: uint16(c.id)}
}
func (b *Bus) Send(id uint32, p Packet) (*Event, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c := b.find(id)
	if c == nil || !c.open || c.rescinded {
		return nil, ErrClosed
	}
	notify, err := c.send.write(p)
	return b.event(c, notify), err
}
func (b *Bus) Receive(id uint32) (Packet, *Event, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c := b.find(id)
	if c == nil || !c.open || c.rescinded {
		return Packet{}, nil, ErrClosed
	}
	p, notify, err := c.receive.read()
	if err == nil && p.Type == PacketGPADirect {
		p.Direct = &DirectBuffer{bus: b, channel: id, generation: c.generation, segments: p.directSegments, snapshot: p.DirectData}
		if b.directBuffers != nil {
			b.directBuffers[p.Direct] = struct{}{}
		}
		p.directSegments = nil
	}
	return p, b.event(c, notify), err
}
func (b *Bus) Rescind(id uint32) ([]Message, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c := b.find(id)
	if !b.connected || c == nil || !c.offered || c.rescinded || c.released {
		return nil, ErrClosed
	}
	// Quiesce the VSP before returning the rescind. The guest owns the GPADL
	// lifetime and must tear down its mappings before releasing the relation ID.
	c.rescinded = true
	b.clearDirectChannel(c.id)
	out := message(RescindOffer, 12)
	le.PutUint32(out[8:], id)
	return b.reply(out), nil
}
