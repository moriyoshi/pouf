// SPDX-License-Identifier: MIT OR Apache-2.0

package vmbus

import (
	"fmt"
	"sync"
	"time"
)

// HeartbeatTransport separates the service protocol from a particular VMBus
// implementation. Bus implements it; the QEMU bridge uses QEMU's native rings.
// Calls are synchronous; implementations must not retain packet buffers.
type HeartbeatTransport interface {
	Channel(id uint32) (ChannelInfo, error)
	Send(id uint32, packet Packet) (*Event, error)
	Receive(id uint32) (Packet, *Event, error)
}
type HeartbeatServiceConfig struct {
	Transport         HeartbeatTransport
	Channel           uint32
	Interval, Timeout time.Duration
}

// HeartbeatService is the same service used by Adapter, exposed for a VMM that
// already implements VMBus channel control and ring delivery (such as QEMU).
// The owner serializes the transport lifetime, including reset and destruction.
type HeartbeatService struct {
	mu        sync.Mutex
	transport HeartbeatTransport
	heartbeat heartbeat
	lastTick  time.Time
	failure   error
}

func NewHeartbeatService(c HeartbeatServiceConfig) (*HeartbeatService, error) {
	if c.Transport == nil || c.Channel == 0 {
		return nil, fmt.Errorf("heartbeat transport and channel are required")
	}
	if c.Interval == 0 {
		c.Interval = 2 * time.Second
	}
	if c.Timeout == 0 {
		c.Timeout = 5 * time.Second
	}
	if c.Interval < time.Millisecond || c.Timeout < time.Millisecond {
		return nil, fmt.Errorf("heartbeat durations must be at least 1 ms")
	}
	s := &HeartbeatService{transport: c.Transport, heartbeat: heartbeat{channel: c.Channel, interval: c.Interval, timeout: c.Timeout}}
	s.heartbeat.disconnected()
	return s, nil
}
func (s *HeartbeatService) Step(now time.Time) ([]Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failure != nil {
		return nil, s.failure
	}
	if now.IsZero() || (!s.lastTick.IsZero() && now.Before(s.lastTick)) {
		s.failure = fmt.Errorf("heartbeat service clock moved backward or is unset")
		s.heartbeat.fail(s.failure)
		return nil, s.failure
	}
	s.lastTick = now
	var events []Event
	emit := func(e *Event) {
		if e != nil {
			for _, old := range events {
				if old == *e {
					return
				}
			}
			events = append(events, *e)
		}
	}
	if err := s.heartbeat.step(s.transport, now, emit); err != nil {
		s.failure = err
		return events, err
	}
	return events, nil
}
func (s *HeartbeatService) Snapshot() HeartbeatSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.heartbeat.state
}

// Reset drops negotiated state but retains monotonically increasing request IDs.
// It must run after transport work is quiesced and before a reopened channel.
func (s *HeartbeatService) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.heartbeat.disconnected()
	s.failure = nil
	s.lastTick = time.Time{}
}
