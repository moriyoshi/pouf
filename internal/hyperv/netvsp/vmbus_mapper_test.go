// SPDX-License-Identifier: MIT OR Apache-2.0

package netvsp

import (
	"errors"
	"fmt"
	"sync"
	"testing"

	"pouf/internal/hyperv/vmbus"
)

type busRAM struct {
	mu   sync.Mutex
	data []byte
}

func (m *busRAM) Validate(gpa, size uint64) error {
	if gpa > uint64(len(m.data)) || size > uint64(len(m.data))-gpa {
		return fmt.Errorf("out of RAM")
	}
	return nil
}
func (m *busRAM) Read(gpa uint64, p []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.Validate(gpa, uint64(len(p))); err != nil {
		return err
	}
	copy(p, m.data[gpa:])
	return nil
}
func (m *busRAM) Write(gpa uint64, p []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.Validate(gpa, uint64(len(p))); err != nil {
		return err
	}
	copy(m.data[gpa:], p)
	return nil
}
func (m *busRAM) Load32(gpa uint64) (uint32, error) {
	var p [4]byte
	err := m.Read(gpa, p[:])
	return le.Uint32(p[:]), err
}
func (m *busRAM) Store32(gpa uint64, v uint32) error {
	var p [4]byte
	le.PutUint32(p[:], v)
	return m.Write(gpa, p[:])
}
func busControl(kind uint32, values ...uint32) []byte {
	p := make([]byte, 8+4*len(values))
	le.PutUint32(p, kind)
	for i, v := range values {
		le.PutUint32(p[8+4*i:], v)
	}
	return p
}
func busPost(b *vmbus.Bus, p []byte) ([]vmbus.Message, vmbus.Status) {
	call := make([]byte, 256)
	le.PutUint32(call, 1)
	le.PutUint32(call[8:], 1)
	le.PutUint32(call[12:], uint32(len(p)))
	copy(call[16:], p)
	return b.PostMessage(call)
}
func mapRequest(channel, handle uint32, pages ...uint64) []byte {
	p := make([]byte, 28+8*len(pages))
	le.PutUint32(p, 8)
	le.PutUint32(p[8:], channel)
	le.PutUint32(p[12:], handle)
	le.PutUint16(p[16:], uint16(8+8*len(pages)))
	le.PutUint16(p[18:], 1)
	le.PutUint32(p[20:], uint32(len(pages))*vmbus.PageSize)
	for i, v := range pages {
		le.PutUint64(p[28+i*8:], v)
	}
	return p
}
func postBus(t *testing.T, b *vmbus.Bus, p []byte) []vmbus.Message {
	t.Helper()
	out, status := busPost(b, p)
	if status != vmbus.Success {
		t.Fatalf("post %d: %d", le.Uint32(p), status)
	}
	return out
}

func TestNVSPWithVMBusGPADL(t *testing.T) {
	ram := &busRAM{data: make([]byte, 1024*1024)}
	typ, _ := vmbus.ParseGUID("f8615163-df3e-46c5-913f-f2d2f965ed0e")
	instance, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	bus, err := vmbus.New(vmbus.Config{Memory: ram, VPCount: 1, Offers: []vmbus.Offer{{Type: typ, Instance: instance}}})
	if err != nil {
		t.Fatal(err)
	}
	postBus(t, bus, busControl(14, 3<<16, 0, 0x1000, 0, 0x2000, 0, 0x3000, 0))
	postBus(t, bus, busControl(3))
	postBus(t, bus, mapRequest(1, 100, 4, 5, 6, 7))
	open := make([]byte, 148)
	le.PutUint32(open, 5)
	le.PutUint32(open[8:], 1)
	le.PutUint32(open[12:], 42)
	le.PutUint32(open[16:], 100)
	le.PutUint32(open[24:], 2)
	out := postBus(t, bus, open)
	if len(out) != 1 || le.Uint32(out[0].Payload[16:]) != 0 {
		t.Fatal("open failed")
	}
	postBus(t, bus, mapRequest(1, 101, 20, 30))
	info, _ := bus.Channel(1)
	n, err := NewNVSP([6]byte{2, 0, 0, 0, 0, 1}, VMBusMapper{Bus: bus, Channel: 1, Generation: info.Generation})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = n.Process(reqNVSP(1, NVSPVersion1, NVSPVersion1), nil); err != nil {
		t.Fatal(err)
	}
	if _, err = n.Process(reqNVSP(100, 6, 1), nil); err != nil {
		t.Fatal(err)
	}
	register(t, n, 101, 101, ReceiveBufferID)
	init := request(2, 42, 24)
	le.PutUint32(init[12:], 1)
	le.PutUint32(init[20:], 2048)
	res := directRNDIS(t, n, init, 1)
	if le.Uint32(ram.data[20*vmbus.PageSize+res.Indication.Offset:]) != 0x80000002 {
		t.Fatal("RNDIS response not written to guest RAM")
	}
	if out, status := busPost(bus, busControl(11, 1, 101)); status != vmbus.Success || len(out) != 0 {
		t.Fatal("pinned receive buffer teardown not deferred")
	}
	if err = n.CompleteIndication(res.Indication.TransactionID, nvspStatus(108, nvspOK)); err != nil {
		t.Fatal(err)
	}
	if err = n.Reset(); err != nil {
		t.Fatal(err)
	}
	if out := bus.CompleteTeardowns(1); len(out) != 1 || le.Uint32(out[0].Payload[8:]) != 101 {
		t.Fatalf("missing receive buffer teardown completion: %+v", out)
	}
	if _, err = (VMBusMapper{Bus: bus, Channel: 1, Generation: info.Generation}).Acquire(101); !errors.Is(err, vmbus.ErrClosed) {
		t.Fatalf("mapping survived teardown: %v", err)
	}
}

// NetBSD hvn uses two 15 MiB GPADLs and sends up to 26 PFNs in the
// initial request and 28 in each continuation. Verify the real VMBus quotas,
// fragmented control messages and NetVSP registration together.
func TestNetBSDLargeNetworkBuffers(t *testing.T) {
	const pagesPerBuffer = 15 * 1024 * 1024 / vmbus.PageSize
	ram := &busRAM{data: make([]byte, (64+2*pagesPerBuffer)*vmbus.PageSize)}
	typ, _ := vmbus.ParseGUID("f8615163-df3e-46c5-913f-f2d2f965ed0e")
	instance, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	bus, err := vmbus.New(vmbus.Config{Memory: ram, VPCount: 1, Offers: []vmbus.Offer{{Type: typ, Instance: instance}}})
	if err != nil {
		t.Fatal(err)
	}
	postBus(t, bus, busControl(14, 3<<16, 0, 0x1000, 0, 0x2000, 0, 0x3000, 0))
	postBus(t, bus, busControl(3))
	postBus(t, bus, mapRequest(1, 100, 4, 5, 6, 7))
	open := make([]byte, 148)
	le.PutUint32(open, 5)
	le.PutUint32(open[8:], 1)
	le.PutUint32(open[12:], 42)
	le.PutUint32(open[16:], 100)
	le.PutUint32(open[24:], 2)
	postBus(t, bus, open)
	setup := func(handle uint32, start uint64) {
		t.Helper()
		first := make([]uint64, 26)
		for i := range first {
			first[i] = start + uint64(i)
		}
		header := mapRequest(1, handle, first...)
		le.PutUint16(header[16:], 8+8*pagesPerBuffer)
		le.PutUint32(header[20:], pagesPerBuffer*vmbus.PageSize)
		if out := postBus(t, bus, header); len(out) != 0 {
			t.Fatal("incomplete header acknowledged")
		}
		for i := len(first); i < pagesPerBuffer; {
			count := min(28, pagesPerBuffer-i)
			body := make([]byte, 16+8*count)
			le.PutUint32(body, 9)
			le.PutUint32(body[12:], handle)
			for j := 0; j < count; j++ {
				le.PutUint64(body[16+j*8:], start+uint64(i+j))
			}
			i += count
			out := postBus(t, bus, body)
			if i < pagesPerBuffer && len(out) != 0 || i == pagesPerBuffer && (len(out) != 1 || le.Uint32(out[0].Payload) != vmbus.GPADLCreated) {
				t.Fatalf("fragment %d: %+v", i, out)
			}
		}
	}
	setup(101, 64)
	setup(102, 64+pagesPerBuffer)
	info, err := bus.Channel(1)
	if err != nil {
		t.Fatal(err)
	}
	n, err := NewNVSP([6]byte{2, 0, 0, 0, 0, 1}, VMBusMapper{Bus: bus, Channel: 1, Generation: info.Generation})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = n.Process(reqNVSP(1, NVSPVersion1, NVSPVersion1), nil); err != nil {
		t.Fatal(err)
	}
	register(t, n, 101, 101, 0x2409)
	register(t, n, 104, 102, 0x1984)
	if got := bus.Snapshot().ReservedPages; got != 2*pagesPerBuffer+4 {
		t.Fatalf("reserved pages: %d", got)
	}
	if err := n.Reset(); err != nil {
		t.Fatal(err)
	}
	postBus(t, bus, busControl(11, 1, 101))
	postBus(t, bus, busControl(11, 1, 102))
}
