// SPDX-License-Identifier: MIT OR Apache-2.0

package netvsp

import (
	"errors"
	"fmt"
	"sync"

	"pouf/internal/hyperv/vmbus"
)

// FrameSender accepts a complete guest frame, reports temporary backpressure,
// or returns a fatal error. On false or error it must not accept the frame.
// It must not retain or mutate p, and must not call back into Service.
type FrameSender interface{ TrySend(p []byte) (bool, error) }

const maxQueuedRequests = 64

// Service connects one NVSP engine to an open in-process VMBus channel. Calls
// are serialized. The owner must deliver returned events, run Step again after
// backend/ring backpressure, and quiesce/reset the service on channel close,
// rescind, unload, or VM reset. No goroutine or background polling is created.
type Service struct {
	mu         sync.Mutex
	bus        *vmbus.Bus
	channel    uint32
	generation uint64
	nvsp       *NVSP
	sender     FrameSender
	requests   []vmbus.Packet
	out        *serviceOutput
	failure    error
}

type serviceOutput struct {
	frame          []byte
	completion     *vmbus.Packet
	indication     *vmbus.Packet
	dataIndication bool
}

func NewService(bus *vmbus.Bus, channel uint32, generation uint64, mac [6]byte, sender FrameSender) (*Service, error) {
	if bus == nil || channel == 0 || generation == 0 || sender == nil {
		return nil, fmt.Errorf("invalid NVSP service configuration")
	}
	info, err := bus.Channel(channel)
	if err != nil || !info.Open || info.Rescinded || info.Released || info.Generation != generation {
		return nil, vmbus.ErrClosed
	}
	n, err := NewNVSP(mac, VMBusMapper{Bus: bus, Channel: channel, Generation: generation})
	if err != nil {
		return nil, err
	}
	return &Service{bus: bus, channel: channel, generation: generation, nvsp: n, sender: sender}, nil
}

func (s *Service) fail(err error) error { s.failure = err; return err }
func (s *Service) checkChannel() error {
	info, err := s.bus.Channel(s.channel)
	if err != nil || !info.Open || info.Rescinded || info.Released || info.Generation != s.generation {
		return vmbus.ErrClosed
	}
	return nil
}
func addEvent(events []vmbus.Event, event *vmbus.Event) []vmbus.Event {
	if event != nil {
		for _, existing := range events {
			if existing == *event {
				return events
			}
		}
		events = append(events, *event)
	}
	return events
}
func indicationPacket(i *Indication) *vmbus.Packet {
	if i == nil {
		return nil
	}
	return &vmbus.Packet{Type: vmbus.PacketTransferPage, Flags: vmbus.CompletionRequested, TransactionID: i.TransactionID, TransferPageID: i.PageSetID, TransferRanges: []vmbus.TransferRange{{Offset: i.Offset, Length: i.Length}}, Data: i.Message}
}

// QueueFrame stages one host frame. ErrBusy means the caller retains the frame
// and should retry; a nil error includes intentionally filtered frames.
func (s *Service) QueueFrame(frame []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failure != nil {
		return s.failure
	}
	if err := s.checkChannel(); err != nil {
		return s.fail(err)
	}
	if s.out != nil {
		return ErrBusy
	}
	ind, err := s.nvsp.ReceiveFrame(frame)
	if err != nil {
		if errors.Is(err, ErrBusy) || errors.Is(err, ErrState) || errors.Is(err, ErrNVSP) {
			// Backends can produce traffic before the guest has finished
			// connecting its RX buffer and enabling the packet filter.
			return ErrBusy
		}
		return s.fail(err)
	}
	if ind != nil {
		s.out = &serviceOutput{indication: indicationPacket(ind), dataIndication: true}
	}
	return nil
}

// flushOutput publishes a staged frame and its associated VMBus messages.
// A blocked backend or ring retains only the work that has not completed.
func (s *Service) flushOutput(events []vmbus.Event) ([]vmbus.Event, bool, error) {
	if s.out == nil {
		return events, false, nil
	}
	if s.out.frame != nil {
		accepted, err := s.sender.TrySend(s.out.frame)
		if err != nil {
			return events, false, s.fail(err)
		}
		if !accepted {
			return events, true, nil
		}
		s.nvsp.rndis.recordFrame(true)
		s.out.frame = nil
	}
	if s.out.completion != nil {
		event, err := s.bus.Send(s.channel, *s.out.completion)
		events = addEvent(events, event)
		if errors.Is(err, vmbus.ErrFull) {
			return events, true, nil
		}
		if err != nil {
			return events, false, s.fail(err)
		}
		s.out.completion = nil
	}
	if s.out.indication != nil {
		event, err := s.bus.Send(s.channel, *s.out.indication)
		events = addEvent(events, event)
		if errors.Is(err, vmbus.ErrFull) {
			return events, true, nil
		}
		if err != nil {
			return events, false, s.fail(err)
		}
		if s.out.dataIndication {
			s.nvsp.rndis.recordFrame(false)
		}
		s.out.indication = nil
	}
	s.out = nil
	return events, false, nil
}

// Step drains at most 64 packets and flushes completed work. Ring-full and
// backend backpressure are not errors; the current output remains pending.
// All other errors fault the service and require a channel reset.
func (s *Service) Step() ([]vmbus.Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var events []vmbus.Event
	if s.failure != nil {
		return events, s.failure
	}
	if err := s.checkChannel(); err != nil {
		return events, s.fail(err)
	}
	for budget := 0; budget < 64; budget++ {
		var blocked bool
		var err error
		events, blocked, err = s.flushOutput(events)
		if err != nil || blocked {
			return events, err
		}
		if len(s.requests) > 0 {
			p := s.requests[0]
			result, err := s.nvsp.Process(p.Data, p.DirectData)
			if errors.Is(err, ErrBusy) {
				// Keep this request queued while later completions free slots.
			} else {
				if p.Direct != nil {
					if closeErr := p.Direct.Close(); closeErr != nil {
						return events, s.fail(errors.Join(err, closeErr))
					}
					s.requests[0].Direct = nil
				}
				if err != nil {
					var kind uint32
					if len(p.Data) >= 4 {
						kind = le.Uint32(p.Data)
					}
					return events, s.fail(fmt.Errorf("NVSP request %#x (%d bytes, direct %d): %w", kind, len(p.Data), len(p.DirectData), err))
				}
				// NDIS version has no NVSP response payload. Some guests still
				// request a transport completion for it; acknowledge with an
				// empty completion only when requested.
				if result.Completion == nil && p.Flags&vmbus.CompletionRequested != 0 && len(p.Data) >= 4 && le.Uint32(p.Data) == 100 {
					result.Completion = []byte{}
				}
				if (result.Completion != nil) != (p.Flags&vmbus.CompletionRequested != 0) {
					return events, s.fail(fmt.Errorf("NVSP completion flag mismatch"))
				}
				s.requests[0] = vmbus.Packet{}
				s.requests = s.requests[1:]
				out := &serviceOutput{frame: result.Frame, indication: indicationPacket(result.Indication)}
				if result.Completion != nil {
					out.completion = &vmbus.Packet{Type: vmbus.PacketCompletion, TransactionID: p.TransactionID, Data: result.Completion}
				}
				s.out = out
				continue
			}
		}
		p, event, err := s.bus.Receive(s.channel)
		events = addEvent(events, event)
		if errors.Is(err, vmbus.ErrEmpty) {
			return events, nil
		}
		if err != nil {
			return events, s.fail(err)
		}
		if p.Type == vmbus.PacketCompletion {
			if p.Flags != 0 {
				return events, s.fail(ErrNVSP)
			}
			if err = s.nvsp.CompleteIndication(p.TransactionID, p.Data); err != nil {
				return events, s.fail(err)
			}
		} else if p.Type == vmbus.PacketInband || p.Type == vmbus.PacketGPADirect {
			if len(s.requests) >= maxQueuedRequests {
				err := fmt.Errorf("NVSP request queue exhausted while waiting for receive completions")
				if p.Direct != nil {
					err = errors.Join(err, p.Direct.Close())
				}
				return events, s.fail(err)
			}
			s.requests = append(s.requests, p)
		} else {
			return events, s.fail(ErrNVSP)
		}
	}
	// A request processed on the last iteration already owns its output.
	// Try publishing it without needing a subsequent periodic tick.
	events, _, err := s.flushOutput(events)
	return events, err
}

// Reset discards queued work and releases GPADL leases after the owner has
// stopped the channel. A new channel open requires a new Service.
func (s *Service) Reset() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var closeErrors []error
	for _, p := range s.requests {
		if p.Direct != nil {
			closeErrors = append(closeErrors, p.Direct.Close())
		}
	}
	s.requests = nil
	s.out = nil
	err := errors.Join(errors.Join(closeErrors...), s.nvsp.Reset())
	if err != nil {
		s.failure = err
		return err
	}
	s.failure = vmbus.ErrClosed
	return nil
}
