// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"testing"

	"pouf/internal/hyperv/vmbus"
)

type testRAM struct {
	mu   sync.Mutex
	data []byte
	fail bool
}

func (m *testRAM) Validate(gpa, size uint64) error {
	if gpa > uint64(len(m.data)) || size > uint64(len(m.data))-gpa {
		return fmt.Errorf("not writable RAM")
	}
	return nil
}
func (m *testRAM) Read(gpa uint64, p []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail {
		return errors.New("RAM failure")
	}
	if err := m.Validate(gpa, uint64(len(p))); err != nil {
		return err
	}
	copy(p, m.data[gpa:])
	return nil
}
func (m *testRAM) Write(gpa uint64, p []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail {
		return errors.New("RAM failure")
	}
	if err := m.Validate(gpa, uint64(len(p))); err != nil {
		return err
	}
	copy(m.data[gpa:], p)
	return nil
}
func (m *testRAM) Load32(gpa uint64) (uint32, error) {
	var p [4]byte
	if gpa%4 != 0 {
		return 0, ErrConfig
	}
	err := m.Read(gpa, p[:])
	return binary.LittleEndian.Uint32(p[:]), err
}
func (m *testRAM) Store32(gpa uint64, v uint32) error {
	var p [4]byte
	if gpa%4 != 0 {
		return ErrConfig
	}
	binary.LittleEndian.PutUint32(p[:], v)
	return m.Write(gpa, p[:])
}
func (m *testRAM) Or32(gpa uint64, mask uint32) (uint32, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail {
		return 0, errors.New("RAM failure")
	}
	if gpa%4 != 0 {
		return 0, ErrConfig
	}
	if err := m.Validate(gpa, 4); err != nil {
		return 0, err
	}
	old := binary.LittleEndian.Uint32(m.data[gpa:])
	binary.LittleEndian.PutUint32(m.data[gpa:], old|mask)
	return old, nil
}

type injection struct {
	vp     uint32
	vector uint8
}
type testInjector struct {
	blocked bool
	events  []injection
	failure error
}

func (i *testInjector) Inject(vp uint32, vector uint8) (bool, error) {
	if i.failure != nil {
		return false, i.failure
	}
	if i.blocked {
		return false, nil
	}
	i.events = append(i.events, injection{vp, vector})
	return true, nil
}
func hypercall(payload []byte) []byte {
	p := make([]byte, 256)
	binary.LittleEndian.PutUint32(p, 1)
	binary.LittleEndian.PutUint32(p[8:], 1)
	binary.LittleEndian.PutUint32(p[12:], uint32(len(payload)))
	copy(p[16:], payload)
	return p
}
func msg(kind uint32, fields ...uint32) []byte {
	p := make([]byte, 8+4*len(fields))
	binary.LittleEndian.PutUint32(p, kind)
	for i, v := range fields {
		binary.LittleEndian.PutUint32(p[8+i*4:], v)
	}
	return p
}
func read32(t *testing.T, m interface{ Load32(uint64) (uint32, error) }, gpa uint64) uint32 {
	t.Helper()
	x, err := m.Load32(gpa)
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func TestAdapterMessageSlotBackpressureAndEOM(t *testing.T) {
	m := &testRAM{data: make([]byte, 128*1024)}
	inj := &testInjector{}
	s, err := New(m, inj, 1)
	if err != nil {
		t.Fatal(err)
	}
	instance, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	a, err := vmbus.NewAdapter(vmbus.AdapterConfig{Memory: m, VPCount: 1, HeartbeatInstance: instance, Sink: s})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.SetPages(0, 0x1000, 0x2000); err != nil {
		t.Fatal(err)
	}
	if err = s.SetSINT(0, 2, 0x31, false); err != nil {
		t.Fatal(err)
	}
	if err = s.SetEnabled(0, true); err != nil {
		t.Fatal(err)
	}
	contact := msg(vmbus.InitiateContact, 3<<16, 0, 0x3000, 0, 0x4000, 0, 0x5000, 0)
	if status, err := a.PostMessage(1, hypercall(contact)); status != vmbus.Success || err != nil {
		t.Fatal(status, err)
	}
	if status, err := a.PostMessage(1, hypercall(msg(vmbus.RequestOffers))); status != vmbus.Success || err != nil {
		t.Fatal(status, err)
	}
	if err = a.Drain(1); err != nil {
		t.Fatal(err)
	}
	slot := uint64(0x1000 + 2*slotSize)
	if read32(t, m, slot) != 1 || read32(t, m, slot+16) != vmbus.VersionResponse || len(inj.events) != 1 {
		t.Fatal("contact message not published")
	}
	if read32(t, m, slot+4)&pendingBit == 0 || a.Snapshot().PendingMessages != 2 {
		t.Fatal("pending flag or retained messages missing")
	}
	m.Store32(slot, 0)
	if err = a.Drain(1); err != nil {
		t.Fatal(err)
	}
	if read32(t, m, slot+16) != vmbus.OfferChannel || read32(t, m, slot+4)&pendingBit == 0 {
		t.Fatal("offer delivery or next pending bit missing")
	}
	m.Store32(slot, 0)
	if err = a.Drain(1); err != nil {
		t.Fatal(err)
	}
	if read32(t, m, slot+16) != vmbus.AllOffersDelivered || a.Snapshot().PendingMessages != 0 || len(inj.events) != 3 {
		t.Fatalf("offer completion: %+v", a.Snapshot())
	}
}

func TestOpenReceiptTracksSlotAndPageGeneration(t *testing.T) {
	m := &testRAM{data: make([]byte, 64*1024)}
	s, err := New(m, &testInjector{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Reset(1); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPages(0, 0x1000, 0x2000); err != nil {
		t.Fatal(err)
	}
	if err := s.SetEnabled(0, true); err != nil {
		t.Fatal(err)
	}
	message := vmbus.Message{VP: 0, SINT: 2, Type: 1, Payload: msg(vmbus.OpenResult, 1, 42, 0)}
	if ok, err := s.TryMessage(message); err != nil || !ok {
		t.Fatalf("publish open result: %t %v", ok, err)
	}
	token, err := s.CaptureOpenReceipt(message)
	if err != nil {
		t.Fatal(err)
	}
	if pending, err := s.OpenReceiptPending(message, token); err != nil || !pending {
		t.Fatalf("published result not pending: %t %v", pending, err)
	}
	if err := m.Store32(0x1000+2*slotSize, 0); err != nil {
		t.Fatal(err)
	}
	if pending, err := s.OpenReceiptPending(message, token); err != nil || pending {
		t.Fatalf("cleared result still pending: %t %v", pending, err)
	}
	other := vmbus.Message{VP: 0, SINT: 2, Type: 1, Payload: msg(vmbus.OpenResult, 2, 43, 0)}
	if ok, err := s.TryMessage(other); err != nil || !ok {
		t.Fatalf("publish later result: %t %v", ok, err)
	}
	if pending, err := s.OpenReceiptPending(message, token); err != nil || pending {
		t.Fatalf("later result confused with original: %t %v", pending, err)
	}
	if err := s.SetPages(0, 0, 0x2000); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPages(0, 0x1000, 0x2000); err != nil {
		t.Fatal(err)
	}
	if _, err := s.OpenReceiptPending(message, token); !errors.Is(err, ErrConfig) {
		t.Fatalf("replaced page accepted an old receipt: %v", err)
	}
	if err := s.Reset(2); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPages(0, 0x1000, 0x2000); err != nil {
		t.Fatal(err)
	}
	if _, err := s.OpenReceiptPending(message, token); !errors.Is(err, ErrConfig) {
		t.Fatalf("reset reused an old receipt generation: %v", err)
	}
}
func TestEventFlagsMaskingAndRetry(t *testing.T) {
	m := &testRAM{data: make([]byte, 64*1024)}
	inj := &testInjector{}
	s, _ := New(m, inj, 1)
	if err := s.Reset(1); err != nil {
		t.Fatal(err)
	}
	e := vmbus.Event{VP: 0, SINT: 2, Flag: 35}
	if err := s.Signal(e); err != nil {
		t.Fatal(err)
	}
	if err := s.Signal(e); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPages(0, 0x1000, 0x2000); err != nil {
		t.Fatal(err)
	}
	if err := s.SetEnabled(0, true); err != nil {
		t.Fatal(err)
	}
	addr := uint64(0x2000 + 2*slotSize + 4)
	if read32(t, m, addr) != 8 || len(inj.events) != 0 {
		t.Fatal("masked flag was not staged")
	}
	if err := s.SetSINT(0, 2, 0x51, false); err != nil {
		t.Fatal(err)
	}
	if len(inj.events) != 1 {
		t.Fatal("unmask did not inject")
	}
	if err := s.Signal(e); err != nil || len(inj.events) != 1 {
		t.Fatal("duplicate event caused interrupt", err)
	}
	m.Store32(addr, 0)
	inj.blocked = true
	if err := s.Signal(e); err != nil {
		t.Fatal(err)
	}
	if len(inj.events) != 1 || read32(t, m, addr) != 8 {
		t.Fatal("blocked event lost")
	}
	inj.blocked = false
	if err := s.Retry(0); err != nil || len(inj.events) != 2 {
		t.Fatal("interrupt retry failed", err)
	}
}
func TestConfigurationIsolationAndStickyFault(t *testing.T) {
	m := &testRAM{data: make([]byte, 64*1024)}
	inj := &testInjector{}
	s, _ := New(m, inj, 2)
	s.Reset(1)
	if err := s.SetPages(0, 0x1000, 0x2000); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPages(1, 0x2000, 0x3000); !errors.Is(err, ErrConfig) {
		t.Fatalf("overlapping pages: %v", err)
	}
	if err := s.SetPages(1, 0x3001, 0x4000); !errors.Is(err, ErrConfig) {
		t.Fatalf("unaligned page: %v", err)
	}
	if err := s.SetSINT(0, 2, 3, false); !errors.Is(err, ErrConfig) {
		t.Fatalf("invalid vector: %v", err)
	}
	if err := s.SetEnabled(0, true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSINT(0, 2, 0x31, false); err != nil {
		t.Fatal(err)
	}
	m.fail = true
	if err := s.Signal(vmbus.Event{VP: 0, SINT: 2, Flag: 1}); !errors.Is(err, ErrFault) {
		t.Fatalf("RAM error: %v", err)
	}
	m.fail = false
	if err := s.Retry(0); !errors.Is(err, ErrFault) {
		t.Fatalf("fault not sticky: %v", err)
	}
	if err := s.Reset(1); !errors.Is(err, ErrConfig) {
		t.Fatal("stale generation accepted")
	}
	if err := s.Reset(2); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPages(0, 0x1000, 0x2000); err != nil {
		t.Fatal(err)
	}
}
