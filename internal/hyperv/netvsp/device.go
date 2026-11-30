// SPDX-License-Identifier: MIT OR Apache-2.0

package netvsp

import (
	"errors"
	"fmt"

	"pouf/internal/hyperv/vmbus"
)

// Synthetic Ethernet class GUID. DPDK NIC documentation identifies this
// VMBus device class: https://doc.dpdk.org/guides/nics/netvsc.html
const DeviceType = "f8615163-df3e-46c5-913f-f2d2f965ed0e"

// FrameBackend is one fresh isolated Ethernet connection per channel open.
// Receive is nonblocking; returned frames are owned by the caller. Close must
// be safe to retry and must stop all callbacks before returning successfully.
type FrameBackend interface {
	FrameSender
	Receive() ([]byte, bool, error)
	Close() error
}

type BackendFactory func() (FrameBackend, error)

// Device is an opt-in VMBus offer. It creates no backend until the channel is
// opened and never exposes a device without an explicit backend factory.
type Device struct {
	instance vmbus.GUID
	mac      [6]byte
	connect  BackendFactory
}

func NewDevice(instance vmbus.GUID, mac [6]byte, connect BackendFactory) (*Device, error) {
	if instance == (vmbus.GUID{}) || connect == nil {
		return nil, fmt.Errorf("synthetic NIC requires an instance and backend factory")
	}
	if _, err := NewRNDIS(mac); err != nil {
		return nil, err
	}
	return &Device{instance: instance, mac: mac, connect: connect}, nil
}
func (d *Device) Offer() vmbus.Offer {
	typ, _ := vmbus.ParseGUID(DeviceType)
	return vmbus.Offer{Type: typ, Instance: d.instance}
}
func (d *Device) Open(bus *vmbus.Bus, channel vmbus.ChannelInfo) (vmbus.AdapterDeviceService, error) {
	want := d.Offer()
	if channel.Type != want.Type || channel.Instance != want.Instance || !channel.Open {
		return nil, vmbus.ErrClosed
	}
	backend, err := d.connect()
	if err != nil {
		if backend != nil {
			if closeErr := backend.Close(); closeErr != nil {
				return &deviceSession{backend: backend}, errors.Join(err, closeErr)
			}
		}
		return nil, err
	}
	if backend == nil {
		return nil, fmt.Errorf("network backend factory returned nil")
	}
	service, err := NewService(bus, channel.ID, channel.Generation, d.mac, backend)
	if err != nil {
		if closeErr := backend.Close(); closeErr != nil {
			return &deviceSession{backend: backend}, errors.Join(err, closeErr)
		}
		return nil, err
	}
	return &deviceSession{service: service, backend: backend}, nil
}

type deviceSession struct {
	service                      *Service
	backend                      FrameBackend
	pending                      []byte
	serviceClosed, backendClosed bool
}

func mergeEvents(dst, src []vmbus.Event) []vmbus.Event {
	for _, event := range src {
		dst = addEvent(dst, &event)
	}
	return dst
}
func (d *deviceSession) Step() ([]vmbus.Event, error) {
	events, err := d.service.Step()
	if err != nil {
		return events, err
	}
	if d.pending == nil {
		frame, ok, err := d.backend.Receive()
		if err != nil {
			return events, err
		}
		if !ok {
			return events, nil
		}
		d.pending = frame
	}
	if err := d.service.QueueFrame(d.pending); err != nil {
		if errors.Is(err, ErrBusy) {
			return events, nil
		}
		return events, err
	}
	d.pending = nil
	more, err := d.service.Step()
	return mergeEvents(events, more), err
}
func (d *deviceSession) Reset() error {
	d.pending = nil
	var errs []error
	if !d.serviceClosed && d.service != nil {
		if err := d.service.Reset(); err != nil {
			errs = append(errs, err)
		} else {
			d.serviceClosed = true
		}
	}
	if !d.backendClosed && d.backend != nil {
		if err := d.backend.Close(); err != nil {
			errs = append(errs, err)
		} else {
			d.backendClosed = true
		}
	}
	return errors.Join(errs...)
}
