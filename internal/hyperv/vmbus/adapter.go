// SPDX-License-Identifier: MIT OR Apache-2.0

package vmbus

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	ErrStaleGeneration    = errors.New("stale VMBus transport generation")
	ErrAdapterFailed      = errors.New("VMBus adapter requires reset")
	ErrDeliveryBlocked    = errors.New("VMBus delivery stalled before the heartbeat deadline")
	ErrBackpressure       = errors.New("VMBus delivery queue is full")
	ErrOpenReceiptPending = errors.New("VMBus open reply is still in the guest message slot")
)

// Sink is the VMM-specific boundary, not a SynIC register implementation.
// TryMessage must accept an owned copy or report busy without retaining it.
// It must handle the guest slot's pending/EOM protocol before reporting busy.
// Signal sets the event bit before requesting SINT delivery. A masked SINT
// keeps its event pending; the sink must honor masking during injection.
// Reset synchronously discards staged deliveries. Methods must not call back
// into Adapter: they are called under its serialization lock.
type Sink interface {
	TryMessage(Message) (accepted bool, err error)
	Signal(Event) error
	Reset(generation uint64) error
}

// OpenReceiptSink optionally lets the adapter wait until a published open
// result is no longer present in the guest's message slot. The token must
// identify the slot mapping used for that publication. Calls are serialized
// with TryMessage and must not call back into Adapter.
type OpenReceiptSink interface {
	CaptureOpenReceipt(Message) (uint64, error)
	OpenReceiptPending(Message, uint64) (bool, error)
}
type AdapterConfig struct {
	Memory                              Memory
	GPADLPageAllowed                    func(gpa uint64) bool
	DirectPageAllowed                   func(gpa uint64) bool
	VPCount                             uint32
	HeartbeatInstance                   GUID
	Sink                                Sink
	Devices                             []AdapterDevice
	QueueCapacity                       int
	HeartbeatInterval, HeartbeatTimeout time.Duration
}

// AdapterDevice adds one explicitly configured offer. Open is called after the
// channel-open result is delivered. Its service must not call back into the
// Adapter; it may use the supplied Bus. Factories must own and quiesce any
// backend they create. If cleanup after a failed Open also fails, return a
// non-nil service with the error so Adapter.Reset can retry cleanup. Calls must
// be bounded and may not reenter the Adapter. No known device is offered
// without such a factory.
type AdapterDevice interface {
	Offer() Offer
	Open(bus *Bus, channel ChannelInfo) (AdapterDeviceService, error)
}

// AdapterDeviceService runs synchronously under the adapter lock. Step may
// return at most one event for its own channel. Reset quiesces its resources,
// including GPADL pins, even after the guest closes the channel.
type AdapterDeviceService interface {
	Step() ([]Event, error)
	Reset() error
}

type adapterDevice struct {
	factory    AdapterDevice
	service    AdapterDeviceService
	generation uint64
}
type openReceipt struct {
	generation uint64
	token      uint64
	message    Message
}
type AdapterSnapshot struct {
	Generation                     uint64
	PendingMessages, PendingEvents int
	Failure                        string
	Bus                            Snapshot
	Heartbeat                      HeartbeatSnapshot
}

// Adapter provides bounded delivery, a heartbeat VSP, and reset generations.
// A QEMU/KVM shim must still route hypercalls, RAM, CPU discovery and SynIC.
// This type starts no goroutines or timers.
type Adapter struct {
	mu         sync.Mutex
	bus        *Bus
	sink       Sink
	capacity   int
	generation uint64
	messages   []Message
	events     []Event
	heartbeat  heartbeat
	devices    []adapterDevice
	receipts   map[uint32]openReceipt
	failure    error
	lastTick   time.Time
}

func NewAdapter(c AdapterConfig) (*Adapter, error) {
	if c.Sink == nil {
		return nil, fmt.Errorf("VMBus adapter requires a delivery sink")
	}
	if c.QueueCapacity == 0 {
		c.QueueCapacity = 128
	}
	if c.QueueCapacity < 2 || c.QueueCapacity > 4096 {
		return nil, fmt.Errorf("VMBus delivery capacity must be between 2 and 4096")
	}
	if len(c.Devices) > MaxChannels-1 || c.QueueCapacity < len(c.Devices)+2 {
		return nil, fmt.Errorf("VMBus delivery capacity cannot hold all device offers")
	}
	if c.HeartbeatInterval == 0 {
		c.HeartbeatInterval = 2 * time.Second
	}
	if c.HeartbeatTimeout == 0 {
		c.HeartbeatTimeout = 5 * time.Second
	}
	if c.HeartbeatInterval < time.Millisecond || c.HeartbeatTimeout < time.Millisecond {
		return nil, fmt.Errorf("heartbeat interval and timeout must be at least 1 ms")
	}
	typ, _ := ParseGUID(heartbeatType)
	offers := []Offer{{Type: typ, Instance: c.HeartbeatInstance}}
	for _, device := range c.Devices {
		if device == nil {
			return nil, fmt.Errorf("nil VMBus device factory")
		}
		offers = append(offers, device.Offer())
	}
	bus, err := New(Config{Memory: c.Memory, VPCount: c.VPCount, Offers: offers, GPADLPageAllowed: c.GPADLPageAllowed, DirectPageAllowed: c.DirectPageAllowed})
	if err != nil {
		return nil, err
	}
	a := &Adapter{bus: bus, sink: c.Sink, capacity: c.QueueCapacity, generation: 1,
		heartbeat: heartbeat{channel: 1, interval: c.HeartbeatInterval, timeout: c.HeartbeatTimeout}}
	for _, device := range c.Devices {
		a.devices = append(a.devices, adapterDevice{factory: device})
	}
	a.heartbeat.disconnected()
	if err = a.sink.Reset(a.generation); err != nil {
		return nil, fmt.Errorf("initialize VMBus delivery: %w", err)
	}
	return a, nil
}
func (a *Adapter) Snapshot() AdapterSnapshot {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := AdapterSnapshot{Generation: a.generation, PendingMessages: len(a.messages), PendingEvents: len(a.events), Bus: a.bus.Snapshot(), Heartbeat: a.heartbeat.state}
	if a.failure != nil {
		s.Failure = a.failure.Error()
	}
	return s
}

// HasProtectedPage checks registered and live direct-buffer pages while
// serializing against device work. It must not be called from a bus callback.
func (a *Adapter) HasProtectedPage(gpa uint64) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.bus.HasProtectedPage(gpa)
}
func (a *Adapter) check(generation uint64) error {
	if generation != a.generation {
		return ErrStaleGeneration
	}
	if a.failure != nil {
		return errors.Join(ErrAdapterFailed, a.failure)
	}
	return nil
}
func (a *Adapter) fail(err error) error {
	if a.failure == nil {
		a.failure = err
	}
	a.heartbeat.state.Alive = false
	return errors.Join(ErrAdapterFailed, a.failure)
}
func (a *Adapter) available() int { return a.capacity - len(a.messages) - len(a.events) }
func (a *Adapter) event(event *Event) {
	if event == nil {
		return
	}
	for _, existing := range a.events {
		if existing == *event {
			return
		}
	}
	a.events = append(a.events, *event)
}
func cloneMessage(m Message) Message { m.Payload = append([]byte(nil), m.Payload...); return m }

func (a *Adapter) clearChannelEvents(id uint32) {
	kept := a.events[:0]
	for _, event := range a.events {
		if uint32(event.Flag) != id {
			kept = append(kept, event)
		}
	}
	a.events = kept
}

func (a *Adapter) quiesceDevice(index int) error {
	d := &a.devices[index]
	if d.service == nil {
		return nil
	}
	if err := d.service.Reset(); err != nil {
		return fmt.Errorf("reset VMBus device %d: %w", index+2, err)
	}
	d.service, d.generation = nil, 0
	return nil
}

func (a *Adapter) reconcileDevices() error {
	for i := range a.devices {
		d := &a.devices[i]
		if d.service == nil {
			continue
		}
		info, err := a.bus.Channel(uint32(i + 2))
		if err != nil || !info.Open || info.Rescinded || info.Released || info.Generation != d.generation {
			a.clearChannelEvents(uint32(i + 2))
			if err := a.quiesceDevice(i); err != nil {
				return err
			}
		}
	}
	return nil
}

// PostMessage bounds immediate replies before mutating the bus. A full queue
// cannot block operations with no reply; operations requiring unavailable
// reply space remain unaccepted.
func (a *Adapter) PostMessage(generation uint64, input []byte) (Status, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.check(generation); err != nil {
		return InvalidConnectionID, err
	}
	required := 1
	if len(input) == 256 && le.Uint32(input[12:]) >= 8 {
		switch le.Uint32(input[16:]) {
		case CloseChannel, RelIDReleased:
			required = 0
		}
	}
	if a.available() < required {
		return InsufficientBuffers, nil
	}
	before, _ := a.bus.Channel(1)
	messages, status := a.bus.postMessage(input, a.available())
	if status != Success {
		return status, nil
	}
	for _, m := range messages {
		a.messages = append(a.messages, cloneMessage(m))
	}
	after, _ := a.bus.Channel(1)
	if before.Generation != after.Generation || !after.Open || after.Rescinded {
		a.clearChannelEvents(1)
		a.heartbeat.disconnected()
	}
	if err := a.reconcileDevices(); err != nil {
		return Success, a.fail(err)
	}
	a.collectTeardowns()
	return Success, nil
}

// Rescind withdraws the heartbeat offer. The guest must still close the
// channel and tear down its GPADLs.
func (a *Adapter) Rescind(generation uint64) error {
	return a.RescindChannel(generation, 1)
}

// RescindChannel quiesces a configured device and queues its offer withdrawal.
func (a *Adapter) RescindChannel(generation uint64, channel uint32) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.check(generation); err != nil {
		return err
	}
	if a.available() < 1 {
		return ErrBackpressure
	}
	messages, err := a.bus.Rescind(channel)
	if err != nil {
		return err
	}
	for _, m := range messages {
		a.messages = append(a.messages, cloneMessage(m))
	}
	a.clearChannelEvents(channel)
	if channel == 1 {
		a.heartbeat.disconnected()
	}
	if err := a.reconcileDevices(); err != nil {
		return a.fail(err)
	}
	return nil
}

func (a *Adapter) SignalEvent(generation uint64, input uint64) (Status, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.check(generation); err != nil {
		return InvalidConnectionID, err
	}
	_, status := a.bus.SignalEvent(input)
	return status, nil // Tick drains; signals can coalesce.
}
func (a *Adapter) drain() error {
	type route struct {
		vp   uint32
		sint uint8
	}
	blocked := map[route]bool{}
	for i := 0; i < len(a.messages); {
		m := a.messages[i]
		key := route{m.VP, m.SINT}
		if blocked[key] {
			i++
			continue
		}
		accepted, err := a.sink.TryMessage(cloneMessage(m))
		if err != nil {
			return a.fail(fmt.Errorf("SynIC message delivery: %w", err))
		}
		if !accepted {
			blocked[key] = true
			i++
			continue
		}
		if observer, ok := a.sink.(OpenReceiptSink); ok && len(m.Payload) >= 20 &&
			le.Uint32(m.Payload) == OpenResult && le.Uint32(m.Payload[16:]) == 0 {
			id, openID := le.Uint32(m.Payload[8:]), le.Uint32(m.Payload[12:])
			info, infoErr := a.bus.Channel(id)
			if infoErr == nil && info.Open && info.OpenID == openID {
				token, receiptErr := observer.CaptureOpenReceipt(m)
				if receiptErr != nil {
					return a.fail(fmt.Errorf("capture VMBus open receipt: %w", receiptErr))
				}
				if a.receipts == nil {
					a.receipts = make(map[uint32]openReceipt)
				}
				a.receipts[id] = openReceipt{generation: info.Generation, token: token, message: cloneMessage(m)}
			}
		}
		copy(a.messages[i:], a.messages[i+1:])
		a.messages[len(a.messages)-1] = Message{}
		a.messages = a.messages[:len(a.messages)-1]
	}
	for len(a.events) > 0 {
		if err := a.sink.Signal(a.events[0]); err != nil {
			return a.fail(fmt.Errorf("SynIC event delivery: %w", err))
		}
		a.events = a.events[1:]
	}
	return nil
}

// Drain runs after completion/EOM or a backend wakeup. Generation prevents old
// callbacks from operating on a partition that has reset.
func (a *Adapter) Drain(generation uint64) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.check(generation); err != nil {
		return err
	}
	return a.drain()
}

// ObserveOpenReceipts retires replies already removed from a VP's message
// page. Call before changing that page so a consumed reply is not confused
// with a message lost when the mapping is replaced. A pending reply prevents
// the page change without failing the adapter, so the guest can consume it first.
func (a *Adapter) ObserveOpenReceipts(generation uint64, vp uint32) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.check(generation); err != nil {
		return err
	}
	observer, ok := a.sink.(OpenReceiptSink)
	if !ok {
		return nil
	}
	for id, receipt := range a.receipts {
		if receipt.message.VP != vp {
			continue
		}
		info, err := a.bus.Channel(id)
		if err != nil || !info.Open || info.Rescinded || info.Released || info.Generation != receipt.generation {
			delete(a.receipts, id)
			continue
		}
		pending, err := observer.OpenReceiptPending(receipt.message, receipt.token)
		if err != nil {
			return a.fail(fmt.Errorf("check VMBus open receipt: %w", err))
		}
		if pending {
			return ErrOpenReceiptPending
		}
		delete(a.receipts, id)
	}
	return nil
}

// collectTeardowns moves only as many replies as the delivery queue can hold.
// Uncollected mappings remain reserved and are retried by a later tick.
func (a *Adapter) collectTeardowns() {
	a.messages = append(a.messages, a.bus.CompleteTeardowns(a.available())...)
}

// openReplyPending is checked while the adapter is serialized. Once the
// matching result has been accepted by the sink, unrelated queued control
// messages must not delay this channel's service.
func (a *Adapter) openReplyPending(info ChannelInfo) (bool, error) {
	for _, m := range a.messages {
		if len(m.Payload) >= 20 && le.Uint32(m.Payload) == OpenResult &&
			le.Uint32(m.Payload[8:]) == info.ID && le.Uint32(m.Payload[12:]) == info.OpenID {
			return true, nil
		}
	}
	receipt, ok := a.receipts[info.ID]
	if !ok {
		return false, nil
	}
	if receipt.generation != info.Generation {
		delete(a.receipts, info.ID)
		return false, nil
	}
	pending, err := a.sink.(OpenReceiptSink).OpenReceiptPending(receipt.message, receipt.token)
	if err != nil {
		return false, err
	}
	if !pending {
		delete(a.receipts, info.ID)
	}
	return pending, nil
}

// Tick uses monotonic host time. Call it periodically even without guest events
// for deadlines, probes and ring-full retries. Reopened channels renegotiate
// even if the guest reuses openid.
func (a *Adapter) Tick(generation uint64, now time.Time) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.check(generation); err != nil {
		return err
	}
	if now.IsZero() || (!a.lastTick.IsZero() && now.Before(a.lastTick)) {
		return a.fail(fmt.Errorf("VMBus service clock moved backward or is unset"))
	}
	a.lastTick = now
	if err := a.drain(); err != nil {
		return err
	}
	a.collectTeardowns()
	if err := a.drain(); err != nil {
		return err
	}
	// A queued channel-open result must precede that channel's first
	// traffic. It must not starve services whose open results were already
	// delivered while an unrelated control message waits for its slot.
	heartbeatReady := len(a.messages) == 0
	if info, err := a.bus.Channel(a.heartbeat.channel); err == nil && info.Open && !info.Rescinded && !info.Released {
		pending, receiptErr := a.openReplyPending(info)
		if receiptErr != nil {
			return a.fail(fmt.Errorf("check heartbeat open receipt: %w", receiptErr))
		}
		heartbeatReady = !pending
	}
	if !heartbeatReady || a.available() < 1 {
		if a.heartbeat.pending != nil && !now.Before(a.heartbeat.pending.deadline) {
			return a.fail(ErrDeliveryBlocked)
		}
	} else {
		if err := a.heartbeat.step(a.bus, now, a.event); err != nil && !errors.Is(err, ErrHeartbeatTimeout) {
			return a.fail(fmt.Errorf("heartbeat VSP: %w", err))
		}
		if err := a.drain(); err != nil {
			return err
		}
	}
	for i := range a.devices {
		if a.available() < 1 {
			return nil
		}
		info, err := a.bus.Channel(uint32(i + 2))
		if err != nil || !info.Open || info.Rescinded || info.Released {
			continue
		}
		d := &a.devices[i]
		if d.service == nil {
			pending, receiptErr := a.openReplyPending(info)
			if receiptErr != nil {
				return a.fail(fmt.Errorf("check VMBus device %d open receipt: %w", info.ID, receiptErr))
			}
			if pending {
				continue
			}
			d.service, err = d.factory.Open(a.bus, info)
			if err != nil || d.service == nil {
				if err == nil {
					err = errors.New("device factory returned no service")
				}
				return a.fail(fmt.Errorf("open VMBus device %d: %w", i+2, err))
			}
			d.generation = info.Generation
		}
		events, err := d.service.Step()
		if err != nil {
			return a.fail(fmt.Errorf("VMBus device %d: %w", i+2, err))
		}
		if len(events) > 1 {
			return a.fail(fmt.Errorf("VMBus device %d emitted too many events", i+2))
		}
		for _, event := range events {
			if event.VP != info.TargetVP || event.SINT != MessageSINT || uint32(event.Flag) != info.ID {
				return a.fail(fmt.Errorf("VMBus device %d emitted an invalid event", i+2))
			}
			a.event(&event)
		}
		a.collectTeardowns()
		if err := a.drain(); err != nil {
			return err
		}
	}
	return nil
}

// Reset requires stopped vCPUs and quiesced callbacks. Failed backend resets
// still invalidate the previous generation and leave the adapter failed.
func (a *Adapter) Reset() (uint64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.generation == ^uint64(0) {
		return a.generation, a.fail(fmt.Errorf("VMBus reset generation exhausted"))
	}
	a.generation++
	a.messages = nil
	a.events = nil
	a.receipts = nil
	var resetErrors []error
	for i := range a.devices {
		if err := a.quiesceDevice(i); err != nil {
			resetErrors = append(resetErrors, err)
		}
	}
	a.bus.Reset()
	a.heartbeat.disconnected()
	a.lastTick = time.Time{}
	a.failure = nil
	if err := a.sink.Reset(a.generation); err != nil {
		resetErrors = append(resetErrors, fmt.Errorf("reset SynIC delivery: %w", err))
	}
	if err := errors.Join(resetErrors...); err != nil {
		return a.generation, a.fail(err)
	}
	return a.generation, nil
}
