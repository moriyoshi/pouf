// SPDX-License-Identifier: MIT OR Apache-2.0

package netvsp

import (
	"errors"
	"testing"
	"time"

	"pouf/internal/hyperv/vmbus"
)

type failedBackend struct{ closed, failClose bool }

func (b *failedBackend) TrySend([]byte) (bool, error)   { return false, nil }
func (b *failedBackend) Receive() ([]byte, bool, error) { return nil, false, nil }
func (b *failedBackend) Close() error {
	if b.failClose {
		return errors.New("close failed")
	}
	b.closed = true
	return nil
}
func TestDeviceClosesPartiallyOpenedBackend(t *testing.T) {
	instance, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	backend := &failedBackend{}
	want := errors.New("connect failed")
	d, err := NewDevice(instance, [6]byte{2, 0, 0, 0, 0, 1}, func() (FrameBackend, error) { return backend, want })
	if err != nil {
		t.Fatal(err)
	}
	offer := d.Offer()
	_, err = d.Open(nil, vmbus.ChannelInfo{Open: true, Type: offer.Type, Instance: offer.Instance})
	if !errors.Is(err, want) || !backend.closed {
		t.Fatalf("partial backend not closed: %v", err)
	}
}

func TestDeviceFailedOpenRetainsBackendForCleanup(t *testing.T) {
	instance, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	backend := &failedBackend{failClose: true}
	want := errors.New("connect failed")
	d, err := NewDevice(instance, [6]byte{2, 0, 0, 0, 0, 1}, func() (FrameBackend, error) { return backend, want })
	if err != nil {
		t.Fatal(err)
	}
	offer := d.Offer()
	service, err := d.Open(nil, vmbus.ChannelInfo{Open: true, Type: offer.Type, Instance: offer.Instance})
	if !errors.Is(err, want) || service == nil {
		t.Fatalf("partial open: %v", err)
	}
	backend.failClose = false
	if err := service.Reset(); err != nil || !backend.closed {
		t.Fatalf("cleanup retry: %v", err)
	}
}

type closeOnceBackend struct {
	closed bool
}

func (b *closeOnceBackend) TrySend([]byte) (bool, error)   { return false, nil }
func (b *closeOnceBackend) Receive() ([]byte, bool, error) { return nil, false, nil }
func (b *closeOnceBackend) Close() error {
	if b.closed {
		return errors.New("backend closed twice")
	}
	b.closed = true
	return nil
}

func TestDeviceSessionResetRetriesOnlyFailedCleanup(t *testing.T) {
	mapping := &testMapping{data: make([]byte, receiveSlotSize), failClose: true}
	nvsp, err := NewNVSP([6]byte{2, 0, 0, 0, 0, 1}, testMapper{})
	if err != nil {
		t.Fatal(err)
	}
	nvsp.rx = mapping
	backend := &closeOnceBackend{}
	session := &deviceSession{service: &Service{nvsp: nvsp}, backend: backend}
	if err := session.Reset(); err == nil || !backend.closed || mapping.closed {
		t.Fatalf("partial cleanup: backend=%v mapping=%v err=%v", backend.closed, mapping.closed, err)
	}
	mapping.failClose = false
	if err := session.Reset(); err != nil || !mapping.closed {
		t.Fatalf("retry did not release mapping: closed=%v err=%v", mapping.closed, err)
	}
	if err := session.Reset(); err != nil {
		t.Fatalf("completed cleanup was repeated: %v", err)
	}
}

func TestDeviceSessionResetRetriesFailedBackend(t *testing.T) {
	mapping := &testMapping{data: make([]byte, receiveSlotSize)}
	nvsp, err := NewNVSP([6]byte{2, 0, 0, 0, 0, 1}, testMapper{})
	if err != nil {
		t.Fatal(err)
	}
	nvsp.rx = mapping
	backend := &failedBackend{failClose: true}
	session := &deviceSession{service: &Service{nvsp: nvsp}, backend: backend}
	if err := session.Reset(); err == nil || !mapping.closed || backend.closed {
		t.Fatalf("partial cleanup: backend=%v mapping=%v err=%v", backend.closed, mapping.closed, err)
	}
	backend.failClose = false
	if err := session.Reset(); err != nil || !backend.closed {
		t.Fatalf("retry did not close backend: closed=%v err=%v", backend.closed, err)
	}
}

type trackingDevice struct {
	device   *Device
	sessions []*deviceSession
}

type resetTestSink struct{}

func (*resetTestSink) TryMessage(vmbus.Message) (bool, error) { return true, nil }
func (*resetTestSink) Signal(vmbus.Event) error               { return nil }
func (*resetTestSink) Reset(uint64) error                     { return nil }

func (d *trackingDevice) Offer() vmbus.Offer { return d.device.Offer() }
func (d *trackingDevice) Open(bus *vmbus.Bus, channel vmbus.ChannelInfo) (vmbus.AdapterDeviceService, error) {
	service, err := d.device.Open(bus, channel)
	if err == nil {
		d.sessions = append(d.sessions, service.(*deviceSession))
	}
	return service, err
}

type failOnceMapping struct {
	Mapping
	failed bool
}

func (m *failOnceMapping) Close() error {
	if !m.failed {
		m.failed = true
		return errors.New("injected mapping close failure")
	}
	return m.Mapping.Close()
}

func TestAdapterRecoversNetworkAfterPartialReset(t *testing.T) {
	heartbeat, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	instance := heartbeat
	instance[15]++
	var backends []*closeOnceBackend
	device, err := NewDevice(instance, [6]byte{2, 0, 0, 0, 0, 1}, func() (FrameBackend, error) {
		backend := &closeOnceBackend{}
		backends = append(backends, backend)
		return backend, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	tracked := &trackingDevice{device: device}
	ram := &busRAM{data: make([]byte, 1024*1024)}
	a, err := vmbus.NewAdapter(vmbus.AdapterConfig{Memory: ram, VPCount: 1, HeartbeatInstance: heartbeat, Sink: &resetTestSink{}, Devices: []vmbus.AdapterDevice{tracked}})
	if err != nil {
		t.Fatal(err)
	}
	post := func(generation uint64, payload []byte) {
		t.Helper()
		input := make([]byte, 256)
		le.PutUint32(input, 1)
		le.PutUint32(input[8:], 1)
		le.PutUint32(input[12:], uint32(len(payload)))
		copy(input[16:], payload)
		if status, err := a.PostMessage(generation, input); err != nil || status != vmbus.Success {
			t.Fatalf("post generation %d: status=%v err=%v", generation, status, err)
		}
	}
	open := make([]byte, 148)
	le.PutUint32(open, 5)
	le.PutUint32(open[8:], 2)
	le.PutUint32(open[12:], 42)
	le.PutUint32(open[16:], 100)
	le.PutUint32(open[24:], 2)
	connect := func(generation uint64) {
		post(generation, busControl(14, 3<<16, 0, 0x1000, 0, 0x2000, 0, 0x3000, 0))
		post(generation, busControl(3))
		post(generation, mapRequest(2, 100, 4, 5, 6, 7))
		post(generation, open)
		post(generation, mapRequest(2, 101, 20, 21))
		if err := a.Tick(generation, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	connect(1)
	guestInband(t, ram, 1, vmbus.CompletionRequested, reqNVSP(1, NVSPVersion1, NVSPVersion1))
	if err := a.Tick(1, time.Now()); err != nil {
		t.Fatal(err)
	}
	expectCompletion(t, ram, 1, 2)
	reg := reqNVSP(101, 101)
	le.PutUint16(reg[8:], ReceiveBufferID)
	guestInband(t, ram, 2, vmbus.CompletionRequested, reg)
	if err := a.Tick(1, time.Now()); err != nil {
		t.Fatal(err)
	}
	expectCompletion(t, ram, 2, 102)
	session := tracked.sessions[0]
	if session.service.nvsp.rx == nil {
		t.Fatal("guest receive mapping was not registered")
	}
	session.service.nvsp.rx = &failOnceMapping{Mapping: session.service.nvsp.rx}
	if generation, err := a.Reset(); generation != 2 || err == nil || !backends[0].closed {
		t.Fatalf("partial reset: generation=%d backend=%v err=%v", generation, backends[0].closed, err)
	}
	generation, err := a.Reset()
	if err != nil || generation != 3 {
		t.Fatalf("reset retry: generation=%d err=%v", generation, err)
	}
	if err := ram.Write(4*vmbus.PageSize, make([]byte, 4*vmbus.PageSize)); err != nil {
		t.Fatal(err)
	}
	connect(generation)
	if len(tracked.sessions) != 2 || len(backends) != 2 || backends[1].closed {
		t.Fatal("network service did not reopen with a fresh backend")
	}
	guestInband(t, ram, 3, vmbus.CompletionRequested, reqNVSP(1, NVSPVersion1, NVSPVersion1))
	if err := a.Tick(generation, time.Now()); err != nil {
		t.Fatal(err)
	}
	expectCompletion(t, ram, 3, 2)
	if _, err := a.Reset(); err != nil || !backends[1].closed {
		t.Fatalf("final cleanup: %v", err)
	}
}
