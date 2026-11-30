// SPDX-License-Identifier: MIT OR Apache-2.0

package storvsp

import (
	"errors"
	"fmt"
	"io"
	"sync"

	"pouf/internal/hyperv/vmbus"
)

// Synthetic SCSI class from FreeBSD's BSD-2-Clause Hyper-V storage driver:
// https://cgit.freebsd.org/src/tree/sys/dev/hyperv/storvsc/hv_storvsc_drv_freebsd.c
const DeviceType = "ba6163d9-04a1-4d29-b605-72e2ffb1dc7f"

// Backend is one disk lease per channel open. Close must be retryable after an
// error, and must quiesce and flush its resources before returning success.
// Implementations must ensure writes go to a disposable overlay.
type Backend interface {
	Disk
	io.Closer
}
type BackendFactory func() (Backend, error)

type Device struct {
	instance  vmbus.GUID
	serial    string
	connect   BackendFactory
	optical   bool
	blockSize int64
}

func NewDevice(instance vmbus.GUID, serial string, connect BackendFactory) (*Device, error) {
	return NewDeviceWithBlockSize(instance, serial, BlockSize, connect)
}

// NewDeviceWithBlockSize offers a disk with an explicit logical block size.
func NewDeviceWithBlockSize(instance vmbus.GUID, serial string, blockSize int64, connect BackendFactory) (*Device, error) {
	if blockSize != BlockSize && blockSize != 4096 {
		return nil, fmt.Errorf("unsupported storage logical block size")
	}
	return newDevice(instance, serial, connect, blockSize, false)
}

// NewOpticalDevice offers a separate read-only virtual CD-ROM controller.
func NewOpticalDevice(instance vmbus.GUID, serial string, connect BackendFactory) (*Device, error) {
	return newDevice(instance, serial, connect, OpticalBlockSize, true)
}

func newDevice(instance vmbus.GUID, serial string, connect BackendFactory, blockSize int64, optical bool) (*Device, error) {
	if instance == (vmbus.GUID{}) || connect == nil || len(serial) == 0 || len(serial) > 32 {
		return nil, fmt.Errorf("synthetic storage requires an instance, serial and backend")
	}
	for _, ch := range []byte(serial) {
		if ch < 0x21 || ch > 0x7e {
			return nil, fmt.Errorf("invalid disk serial")
		}
	}
	return &Device{instance: instance, serial: serial, connect: connect, blockSize: blockSize, optical: optical}, nil
}
func (d *Device) Offer() vmbus.Offer {
	typ, _ := vmbus.ParseGUID(DeviceType)
	return vmbus.Offer{Type: typ, Instance: d.instance}
}
func (d *Device) Open(bus *vmbus.Bus, channel vmbus.ChannelInfo) (vmbus.AdapterDeviceService, error) {
	offer := d.Offer()
	if bus == nil || !channel.Open || channel.Type != offer.Type || channel.Instance != offer.Instance {
		return nil, vmbus.ErrClosed
	}
	backend, err := d.connect()
	if err != nil {
		if backend != nil {
			if closeErr := backend.Close(); closeErr != nil {
				return &Service{backend: backend, controllerClosed: true, failure: err}, errors.Join(err, closeErr)
			}
		}
		return nil, err
	}
	if backend == nil {
		return nil, fmt.Errorf("storage backend factory returned nil")
	}
	var controller *Controller
	if d.optical {
		controller, err = NewOptical(backend, d.serial)
	} else {
		controller, err = NewWithBlockSize(backend, d.serial, d.blockSize)
	}
	if err != nil {
		if closeErr := backend.Close(); closeErr != nil {
			return &Service{backend: backend, controllerClosed: true, failure: err}, errors.Join(err, closeErr)
		}
		return nil, err
	}
	return &Service{bus: bus, channel: channel.ID, generation: channel.Generation, controller: controller, backend: backend}, nil
}

// Service owns a controller and one open VMBus channel. It executes at most
// one disk request before staging its completion. If the outgoing ring is full,
// the already executed request is never replayed: its completion is retried.
// The adapter must call Step periodically and deliver returned events.
type Service struct {
	mu                              sync.Mutex
	bus                             *vmbus.Bus
	channel                         uint32
	generation                      uint64
	controller                      *Controller
	backend                         Backend
	pending                         *vmbus.Packet
	failure                         error
	controllerClosed, backendClosed bool
}

func (s *Service) fail(err error) error { s.failure = err; return err }
func addServiceEvent(events []vmbus.Event, e *vmbus.Event) []vmbus.Event {
	if e != nil {
		for _, old := range events {
			if old == *e {
				return events
			}
		}
		events = append(events, *e)
	}
	return events
}
func (s *Service) check() error {
	info, err := s.bus.Channel(s.channel)
	if err != nil || !info.Open || info.Rescinded || info.Released || info.Generation != s.generation {
		return vmbus.ErrClosed
	}
	return nil
}
func (s *Service) Step() ([]vmbus.Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var events []vmbus.Event
	if s.failure != nil {
		return events, s.failure
	}
	if err := s.check(); err != nil {
		return events, s.fail(err)
	}
	for budget := 0; budget < 64; budget++ {
		if s.pending != nil {
			event, err := s.bus.Send(s.channel, *s.pending)
			events = addServiceEvent(events, event)
			if errors.Is(err, vmbus.ErrFull) {
				return events, nil
			}
			if err != nil {
				return events, s.fail(err)
			}
			s.pending = nil
		}
		p, event, err := s.bus.Receive(s.channel)
		events = addServiceEvent(events, event)
		if errors.Is(err, vmbus.ErrEmpty) {
			return events, nil
		}
		if err != nil {
			return events, s.fail(err)
		}
		if (p.Type != vmbus.PacketInband && p.Type != vmbus.PacketGPADirect) || p.Flags != vmbus.CompletionRequested || (len(p.Data) != PacketSize && len(p.Data) != FirmwareHandshakeSize) || (p.Type == vmbus.PacketGPADirect) != (p.Direct != nil) {
			if p.Direct != nil {
				_ = p.Direct.Close()
			}
			return events, s.fail(fmt.Errorf("invalid VMBus storage packet: type=%d flags=%#x data=%d direct=%t", p.Type, p.Flags, len(p.Data), p.Direct != nil))
		}
		var data Buffer
		if p.Direct != nil {
			data = p.Direct
		}
		completion, processErr := s.controller.Process(p.Data, data)
		if p.Direct != nil {
			processErr = errors.Join(processErr, p.Direct.Close())
		}
		if processErr != nil {
			return events, s.fail(processErr)
		}
		s.pending = &vmbus.Packet{Type: vmbus.PacketCompletion, TransactionID: p.TransactionID, Data: append([]byte(nil), completion[:len(p.Data)]...)}
	}
	// Publish the final request within this bounded pass. Otherwise exactly
	// 64 requests can leave a completed operation waiting for another tick.
	if s.pending != nil {
		event, err := s.bus.Send(s.channel, *s.pending)
		events = addServiceEvent(events, event)
		if errors.Is(err, vmbus.ErrFull) {
			return events, nil
		}
		if err != nil {
			return events, s.fail(err)
		}
		s.pending = nil
	}
	return events, nil
}

// Reset quiesces the request path and releases the disk lease. It can be
// retried after a close error; successful resources are not closed twice.
func (s *Service) Reset() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending = nil
	var errs []error
	if !s.controllerClosed {
		if err := s.controller.Reset(); err != nil {
			errs = append(errs, err)
		} else {
			s.controllerClosed = true
		}
	}
	if !s.backendClosed {
		if err := s.backend.Close(); err != nil {
			errs = append(errs, err)
		} else {
			s.backendClosed = true
		}
	}
	if err := errors.Join(errs...); err != nil {
		s.failure = err
		return err
	}
	s.failure = vmbus.ErrClosed
	return nil
}
