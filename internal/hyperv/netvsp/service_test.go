// SPDX-License-Identifier: MIT OR Apache-2.0

package netvsp

import (
	"bytes"
	"errors"
	"testing"

	"pouf/internal/hyperv/vmbus"
)

type frameSink struct {
	blocked bool
	frames  [][]byte
}

func (s *frameSink) TrySend(p []byte) (bool, error) {
	if s.blocked {
		return false, nil
	}
	s.frames = append(s.frames, append([]byte(nil), p...))
	return true, nil
}

func guestSend(t *testing.T, m *busRAM, kind, flags uint16, id uint64, desc, data []byte) {
	t.Helper()
	hlen := 16 + len(desc)
	if hlen%8 != 0 {
		t.Fatal("unaligned descriptor")
	}
	length := (hlen + len(data) + 7) &^ 7
	p := make([]byte, length+8)
	le.PutUint16(p, kind)
	le.PutUint16(p[2:], uint16(hlen/8))
	le.PutUint16(p[4:], uint16(length/8))
	le.PutUint16(p[6:], flags)
	le.PutUint64(p[8:], id)
	copy(p[16:], desc)
	copy(p[hlen:], data)
	write, _ := m.Load32(4 * vmbus.PageSize)
	if int(write)+len(p) > vmbus.PageSize {
		t.Fatal("fixture ring exhausted")
	}
	le.PutUint64(p[length:], uint64(write)<<32)
	if err := m.Write(5*vmbus.PageSize+uint64(write), p); err != nil {
		t.Fatal(err)
	}
	if err := m.Store32(4*vmbus.PageSize, write+uint32(len(p))); err != nil {
		t.Fatal(err)
	}
}
func guestReceive(t *testing.T, m *busRAM) []byte {
	t.Helper()
	write, _ := m.Load32(6 * vmbus.PageSize)
	read, _ := m.Load32(6*vmbus.PageSize + 4)
	if write == read {
		return nil
	}
	var header [16]byte
	if err := m.Read(7*vmbus.PageSize+uint64(read), header[:]); err != nil {
		t.Fatal(err)
	}
	length := uint32(le.Uint16(header[4:])) * 8
	if length < 16 || read+length+8 > write {
		t.Fatal("invalid host ring packet")
	}
	p := make([]byte, length)
	if err := m.Read(7*vmbus.PageSize+uint64(read), p); err != nil {
		t.Fatal(err)
	}
	if err := m.Store32(6*vmbus.PageSize+4, read+length+8); err != nil {
		t.Fatal(err)
	}
	return p
}
func guestInband(t *testing.T, m *busRAM, id uint64, flags uint16, p []byte) {
	guestSend(t, m, vmbus.PacketInband, flags, id, nil, p)
}
func guestDirect(t *testing.T, m *busRAM, id uint64, rndis []byte) {
	t.Helper()
	if len(rndis) > vmbus.PageSize {
		t.Fatal("fixture too large")
	}
	if err := m.Write(50*vmbus.PageSize, rndis); err != nil {
		t.Fatal(err)
	}
	desc := make([]byte, 24)
	le.PutUint32(desc[4:], 1)
	le.PutUint32(desc[8:], uint32(len(rndis)))
	le.PutUint64(desc[16:], 50)
	guestSend(t, m, vmbus.PacketGPADirect, vmbus.CompletionRequested, id, desc, reqNVSP(107, 1, ^uint32(0), 0))
}
func guestAck(t *testing.T, m *busRAM, id uint64) {
	guestSend(t, m, vmbus.PacketCompletion, 0, id, nil, nvspStatus(108, nvspOK))
}
func runService(t *testing.T, s *Service) {
	t.Helper()
	if _, err := s.Step(); err != nil {
		t.Fatal(err)
	}
}
func expectCompletion(t *testing.T, m *busRAM, id uint64, kind uint32) {
	t.Helper()
	p := guestReceive(t, m)
	if len(p) < 24 || le.Uint16(p) != vmbus.PacketCompletion || le.Uint64(p[8:]) != id || le.Uint32(p[16:]) != kind {
		t.Fatalf("completion %x", p)
	}
}
func expectIndication(t *testing.T, m *busRAM, rndisType uint32) (uint64, []byte) {
	return expectIndicationID(t, m, rndisType, ReceiveBufferID)
}

func expectIndicationID(t *testing.T, m *busRAM, rndisType uint32, rxID uint16) (uint64, []byte) {
	t.Helper()
	p := guestReceive(t, m)
	if len(p) < 64 || le.Uint16(p) != vmbus.PacketTransferPage || le.Uint16(p[16:]) != rxID || le.Uint32(p[20:]) != 1 || le.Uint32(p[32:]) != 107 {
		t.Fatalf("transfer %x", p)
	}
	n, off := le.Uint32(p[24:]), le.Uint32(p[28:])
	if off+n > 2*vmbus.PageSize {
		t.Fatal("transfer beyond mapping")
	}
	data := make([]byte, n)
	if err := m.Read(20*vmbus.PageSize+uint64(off), data); err != nil {
		t.Fatal(err)
	}
	if le.Uint32(data) != rndisType {
		t.Fatalf("RNDIS type %x", data)
	}
	return le.Uint64(p[8:]), data
}
func makeServiceFixture(t *testing.T) (*Service, *vmbus.Bus, *busRAM, *frameSink) {
	t.Helper()
	ram := &busRAM{data: make([]byte, 1024*1024)}
	typ, _ := vmbus.ParseGUID("f8615163-df3e-46c5-913f-f2d2f965ed0e")
	inst, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	bus, err := vmbus.New(vmbus.Config{Memory: ram, VPCount: 1, Offers: []vmbus.Offer{{Type: typ, Instance: inst}}})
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
	postBus(t, bus, mapRequest(1, 101, 20, 21))
	info, _ := bus.Channel(1)
	sink := &frameSink{}
	s, err := NewService(bus, 1, info.Generation, [6]byte{2, 0, 0, 0, 0, 1}, sink)
	if err != nil {
		t.Fatal(err)
	}
	return s, bus, ram, sink
}
func TestServiceVMBusRNDISRoundTripAndBackpressure(t *testing.T) {
	s, bus, m, sink := makeServiceFixture(t)
	guestInband(t, m, 1, vmbus.CompletionRequested, reqNVSP(1, NVSPVersion1, NVSPVersion1))
	runService(t, s)
	expectCompletion(t, m, 1, 2)
	guestInband(t, m, 2, 0, reqNVSP(100, 6, 1))
	runService(t, s)
	if p := guestReceive(t, m); p != nil {
		t.Fatal("unexpected NDIS completion")
	}
	reg := reqNVSP(101, 101)
	le.PutUint16(reg[8:], ReceiveBufferID)
	guestInband(t, m, 3, vmbus.CompletionRequested, reg)
	runService(t, s)
	expectCompletion(t, m, 3, 102)
	init := request(2, 42, 24)
	le.PutUint32(init[20:], 2048)
	guestDirect(t, m, 40, init)
	runService(t, s)
	expectCompletion(t, m, 40, 108)
	id, failed := expectIndication(t, m, 0x80000002)
	if le.Uint32(failed[12:]) != statusNotSupported {
		t.Fatalf("unsupported RNDIS version was not reported: %x", failed)
	}
	guestAck(t, m, id)
	runService(t, s)
	le.PutUint32(init[12:], 1)
	le.PutUint32(init[16:], 7)
	guestDirect(t, m, 4, init)
	runService(t, s)
	expectCompletion(t, m, 4, 108)
	id, negotiated := expectIndication(t, m, 0x80000002)
	if le.Uint32(negotiated[12:]) != statusSuccess || le.Uint32(negotiated[16:]) != 1 || le.Uint32(negotiated[20:]) != 0 {
		t.Fatalf("RNDIS version retry did not negotiate 1.0: %x", negotiated)
	}
	guestAck(t, m, id)
	runService(t, s)
	guestDirect(t, m, 5, oidReq(5, 0x0001010e, word(filterDirected|filterBroadcast)))
	runService(t, s)
	expectCompletion(t, m, 5, 108)
	id, _ = expectIndication(t, m, 0x80000005)
	guestAck(t, m, id)
	runService(t, s)
	readCount := func(oid uint32) uint64 {
		t.Helper()
		out, err := s.nvsp.rndis.Control(oidReq(4, oid, nil))
		if err != nil || len(out) != 32 || le.Uint32(out[12:]) != statusSuccess || le.Uint32(out[16:]) != 8 {
			t.Fatalf("counter query %x: %x %v", oid, out, err)
		}
		return le.Uint64(out[24:])
	}
	if tx, rx := readCount(0x00020101), readCount(0x00020102); tx != 0 || rx != 0 {
		t.Fatalf("initial counters: tx=%d rx=%d", tx, rx)
	}
	frame := make([]byte, 60)
	copy(frame, []byte{2, 0, 0, 0, 0, 1})
	frame[12] = 8
	if err := s.QueueFrame(frame); err != nil {
		t.Fatal(err)
	}
	runService(t, s)
	id, rndis := expectIndication(t, m, 1)
	if !bytes.Equal(rndis[44:], frame) {
		t.Fatal("host frame corrupted")
	}
	if tx, rx := readCount(0x00020101), readCount(0x00020102); tx != 0 || rx != 1 {
		t.Fatalf("receive counters: tx=%d rx=%d", tx, rx)
	}
	guestAck(t, m, id)
	runService(t, s)
	// Guest sends the frame while the backend is temporarily full.
	if err := m.Write(50*vmbus.PageSize, rndis); err != nil {
		t.Fatal(err)
	}
	desc := make([]byte, 24)
	le.PutUint32(desc[4:], 1)
	le.PutUint32(desc[8:], uint32(len(rndis)))
	le.PutUint64(desc[16:], 50)
	sink.blocked = true
	guestSend(t, m, vmbus.PacketGPADirect, vmbus.CompletionRequested, 6, desc, reqNVSP(107, 0, ^uint32(0), 0))
	runService(t, s)
	if len(sink.frames) != 0 || guestReceive(t, m) != nil {
		t.Fatal("backpressure did not hold guest send")
	}
	if got := readCount(0x00020101); got != 0 {
		t.Fatalf("blocked transmit counted: %d", got)
	}
	sink.blocked = false
	runService(t, s)
	expectCompletion(t, m, 6, 108)
	if len(sink.frames) != 1 || !bytes.Equal(sink.frames[0], frame) {
		t.Fatal("guest frame not delivered exactly once")
	}
	runService(t, s)
	if len(sink.frames) != 1 {
		t.Fatal("guest frame duplicated")
	}
	if tx, rx := readCount(0x00020101), readCount(0x00020102); tx != 1 || rx != 1 {
		t.Fatalf("completed counters: tx=%d rx=%d", tx, rx)
	}
	// Query the statistic through the guest's RNDIS control path as well.
	guestDirect(t, m, 7, oidReq(4, 0x00020101, nil))
	runService(t, s)
	expectCompletion(t, m, 7, 108)
	statID, stat := expectIndication(t, m, 0x80000004)
	if len(stat) != 32 || le.Uint32(stat[12:]) != statusSuccess || le.Uint64(stat[24:]) != 1 {
		t.Fatalf("guest transmit statistic: %x", stat)
	}
	guestAck(t, m, statID)
	runService(t, s)
	if err := s.Reset(); err != nil {
		t.Fatal(err)
	}
	postBus(t, bus, busControl(11, 1, 101))
	if _, err := s.Step(); !errors.Is(err, vmbus.ErrClosed) {
		t.Fatalf("reset service reused: %v", err)
	}
}

func serviceReady(t *testing.T) (*Service, *vmbus.Bus, *busRAM, *frameSink) {
	t.Helper()
	s, bus, m, sink := makeServiceFixture(t)
	guestInband(t, m, 1, vmbus.CompletionRequested, reqNVSP(1, NVSPVersion1, NVSPVersion1))
	runService(t, s)
	expectCompletion(t, m, 1, 2)
	guestInband(t, m, 2, 0, reqNVSP(100, 6, 1))
	runService(t, s)
	reg := reqNVSP(101, 101)
	le.PutUint16(reg[8:], ReceiveBufferID)
	guestInband(t, m, 3, vmbus.CompletionRequested, reg)
	runService(t, s)
	expectCompletion(t, m, 3, 102)
	init := request(2, 42, 24)
	le.PutUint32(init[12:], 1)
	le.PutUint32(init[20:], 2048)
	guestDirect(t, m, 4, init)
	runService(t, s)
	expectCompletion(t, m, 4, 108)
	id, _ := expectIndication(t, m, 0x80000002)
	guestAck(t, m, id)
	runService(t, s)
	return s, bus, m, sink
}

func TestServiceTransmitsWithReceiveFilterDisabled(t *testing.T) {
	s, _, m, sink := serviceReady(t)
	frame := make([]byte, 60)
	copy(frame, []byte{2, 0, 0, 0, 0, 1})
	frame[12] = 8
	if err := s.QueueFrame(frame); err != nil || guestReceive(t, m) != nil {
		t.Fatalf("filtered incoming frame: %v", err)
	}
	packet := packetWithInfo(frame)
	if err := m.Write(50*vmbus.PageSize, packet); err != nil {
		t.Fatal(err)
	}
	desc := make([]byte, 24)
	le.PutUint32(desc[4:], 1)
	le.PutUint32(desc[8:], uint32(len(packet)))
	le.PutUint64(desc[16:], 50)
	sink.blocked = true
	guestSend(t, m, vmbus.PacketGPADirect, vmbus.CompletionRequested, 10, desc, reqNVSP(107, 0, ^uint32(0), 0))
	runService(t, s)
	if len(sink.frames) != 0 || guestReceive(t, m) != nil {
		t.Fatal("blocked transmit completed early")
	}
	sink.blocked = false
	runService(t, s)
	expectCompletion(t, m, 10, 108)
	if len(sink.frames) != 1 || !bytes.Equal(sink.frames[0], frame) {
		t.Fatalf("unexpected transmitted frames: %x", sink.frames)
	}
	guestDirect(t, m, 11, oidReq(5, 0x0001010e, word(filterDirected)))
	runService(t, s)
	expectCompletion(t, m, 11, 108)
	id, response := expectIndication(t, m, 0x80000005)
	if le.Uint32(response[12:]) != statusSuccess {
		t.Fatalf("could not enable receive: %x", response)
	}
	guestAck(t, m, id)
	runService(t, s)
	if err := s.QueueFrame(frame); err != nil {
		t.Fatal(err)
	}
	runService(t, s)
	_, incoming := expectIndication(t, m, 1)
	if !bytes.Equal(incoming[packetHeader:], frame) {
		t.Fatalf("incoming frame: %x", incoming)
	}
}

func TestServiceCompletesBlockedRequestAfterLaterAcknowledgement(t *testing.T) {
	s, _, m, _ := serviceReady(t)
	var ids []uint64
	for id := uint64(5); id < 9; id++ {
		guestDirect(t, m, id, oidReq(4, 0x01010102, nil))
		runService(t, s)
		expectCompletion(t, m, id, 108)
		indication, _ := expectIndication(t, m, 0x80000004)
		ids = append(ids, indication)
	}
	guestDirect(t, m, 9, oidReq(4, 0x00010107, nil))
	runService(t, s)
	if p := guestReceive(t, m); p != nil {
		t.Fatalf("request ran while all slots busy: %x", p)
	}
	guestAck(t, m, ids[0])
	runService(t, s)
	expectCompletion(t, m, 9, 108)
	next, _ := expectIndication(t, m, 0x80000004)
	for _, id := range ids {
		if next == id {
			t.Fatal("transaction ID reused")
		}
	}
	for _, id := range ids[1:] {
		guestAck(t, m, id)
	}
	guestAck(t, m, next)
	runService(t, s)
	if err := s.Reset(); err != nil {
		t.Fatal(err)
	}
}

func TestServiceHaltWithAllReceiveSlotsOutstanding(t *testing.T) {
	s, _, m, _ := serviceReady(t)
	var ids []uint64
	for id := uint64(5); id < 9; id++ {
		guestDirect(t, m, id, oidReq(4, 0x01010102, nil))
		runService(t, s)
		expectCompletion(t, m, id, 108)
		indication, _ := expectIndication(t, m, 0x80000004)
		ids = append(ids, indication)
	}
	guestDirect(t, m, 9, request(3, 0, 12))
	runService(t, s)
	expectCompletion(t, m, 9, 108)
	if p := guestReceive(t, m); p != nil {
		t.Fatalf("HALT unexpectedly produced a receive indication: %x", p)
	}
	// A subsequent initialize still needs a free receive slot; HALT did not
	// release memory the guest may still reference.
	init := request(2, 10, 24)
	le.PutUint32(init[12:], 1)
	le.PutUint32(init[20:], 2048)
	guestDirect(t, m, 10, init)
	runService(t, s)
	if p := guestReceive(t, m); p != nil {
		t.Fatalf("initialize reused an outstanding slot: %x", p)
	}
	guestAck(t, m, ids[0])
	runService(t, s)
	expectCompletion(t, m, 10, 108)
	next, _ := expectIndication(t, m, 0x80000002)
	for _, id := range ids {
		if id == next {
			t.Fatal("HALT reused an outstanding transaction ID")
		}
	}
	for _, id := range ids[1:] {
		guestAck(t, m, id)
	}
	guestAck(t, m, next)
	runService(t, s)
	if err := s.Reset(); err != nil {
		t.Fatal(err)
	}
}

func TestServiceRetriesFullOutgoingRing(t *testing.T) {
	s, _, m, _ := makeServiceFixture(t)
	if err := s.QueueFrame(make([]byte, 60)); !errors.Is(err, ErrBusy) {
		t.Fatalf("early backend frame should wait for receive setup: %v", err)
	}
	// Producer at zero with the consumer 16 bytes ahead leaves too little room.
	if err := m.Store32(6*vmbus.PageSize+4, 16); err != nil {
		t.Fatal(err)
	}
	guestInband(t, m, 55, vmbus.CompletionRequested, reqNVSP(1, NVSPVersion1, NVSPVersion1))
	runService(t, s)
	if write, _ := m.Load32(6 * vmbus.PageSize); write != 0 {
		t.Fatal("published to a full ring")
	}
	if err := m.Store32(6*vmbus.PageSize+4, 0); err != nil {
		t.Fatal(err)
	}
	runService(t, s)
	expectCompletion(t, m, 55, 2)
	if p := guestReceive(t, m); p != nil {
		t.Fatal("duplicate completion")
	}
	if err := s.Reset(); err != nil {
		t.Fatal(err)
	}
}

func TestServiceNetBSDReceiveBufferID(t *testing.T) {
	const netbsdRXID = uint16(0x2409)
	s, _, m, _ := makeServiceFixture(t)
	guestInband(t, m, 1, vmbus.CompletionRequested, reqNVSP(1, NVSPVersion1, NVSPVersion1))
	runService(t, s)
	expectCompletion(t, m, 1, 2)
	guestInband(t, m, 2, vmbus.CompletionRequested, reqNVSP(100, 6, 1))
	runService(t, s)
	versionCompletion := guestReceive(t, m)
	if len(versionCompletion) != 16 || le.Uint16(versionCompletion) != vmbus.PacketCompletion || le.Uint64(versionCompletion[8:]) != 2 {
		t.Fatalf("NDIS completion: %x", versionCompletion)
	}
	reg := reqNVSP(101, 101)
	le.PutUint16(reg[8:], netbsdRXID)
	guestInband(t, m, 3, vmbus.CompletionRequested, reg)
	runService(t, s)
	expectCompletion(t, m, 3, 102)
	init := request(2, 42, 24)
	le.PutUint32(init[12:], 1)
	le.PutUint32(init[20:], 2048)
	guestDirect(t, m, 4, init)
	runService(t, s)
	expectCompletion(t, m, 4, 108)
	p := guestReceive(t, m)
	if len(p) < 64 || le.Uint16(p) != vmbus.PacketTransferPage || le.Uint16(p[16:]) != netbsdRXID || le.Uint32(p[20:]) != 1 {
		t.Fatalf("NetBSD transfer-page packet: %x", p)
	}
	size, offset := le.Uint32(p[24:]), le.Uint32(p[28:])
	data := make([]byte, size)
	if err := m.Read(20*vmbus.PageSize+uint64(offset), data); err != nil || len(data) < 4 || le.Uint32(data) != 0x80000002 {
		t.Fatalf("RNDIS initialization response: %x %v", data, err)
	}
	guestAck(t, m, le.Uint64(p[8:]))
	runService(t, s)
	query := make([]byte, 156)
	query[0], query[1] = 0xa7, 2
	le.PutUint16(query[2:], 156)
	guestDirect(t, m, 5, oidReq(4, 0xfc01020d, query))
	runService(t, s)
	expectCompletion(t, m, 5, 108)
	p = guestReceive(t, m)
	if len(p) < 64 || le.Uint16(p[16:]) != netbsdRXID {
		t.Fatalf("capability transfer: %x", p)
	}
	size, offset = le.Uint32(p[24:]), le.Uint32(p[28:])
	data = make([]byte, size)
	if err := m.Read(20*vmbus.PageSize+uint64(offset), data); err != nil || len(data) < 136 || le.Uint32(data) != 0x80000004 || le.Uint32(data[12:]) != statusSuccess || data[25] != 1 {
		t.Fatalf("NetBSD capabilities: %x %v", data, err)
	}
	guestAck(t, m, le.Uint64(p[8:]))
	runService(t, s)
	revoke := reqNVSP(103)
	le.PutUint16(revoke[4:], netbsdRXID)
	guestInband(t, m, 6, 0, revoke)
	runService(t, s)
	if err := s.Reset(); err != nil {
		t.Fatal(err)
	}
}

// NDIS version carries no NVSP response, but a guest may request an empty
// VMBus completion. In particular NetBSD hvn sets the completion-request flag.
func TestServiceNDISVersionRequestedCompletion(t *testing.T) {
	s, _, m, _ := makeServiceFixture(t)
	guestInband(t, m, 1, vmbus.CompletionRequested, reqNVSP(1, NVSPVersion1, NVSPVersion1))
	runService(t, s)
	initReply := guestReceive(t, m)
	if len(initReply) < 32 || le.Uint16(initReply) != vmbus.PacketCompletion || le.Uint64(initReply[8:]) != 1 || le.Uint32(initReply[16:]) != 2 {
		t.Fatalf("initialization completion: %x", initReply)
	}
	// NetBSD copies each raw packet into a reused receive buffer. Capture
	// both bytes supplied by the transport and the leftover bytes separately.
	scratch := make([]byte, 256)
	copy(scratch, initReply)
	guestInband(t, m, 2, vmbus.CompletionRequested, reqNVSP(100, 6, 1))
	runService(t, s)
	p := guestReceive(t, m)
	if len(p) != 16 || le.Uint16(p) != vmbus.PacketCompletion || le.Uint16(p[6:]) != 0 || le.Uint64(p[8:]) != 2 {
		t.Fatalf("NDIS version completion: %x", p)
	}
	copy(scratch, p)
	if le.Uint32(scratch[16:]) != 2 {
		t.Fatalf("unexpected reused receive buffer: %x", scratch[:32])
	}
	reg := reqNVSP(101, 101)
	le.PutUint16(reg[8:], 0x2409)
	guestInband(t, m, 3, vmbus.CompletionRequested, reg)
	runService(t, s)
	expectCompletion(t, m, 3, 102)
	if err := s.Reset(); err != nil {
		t.Fatal(err)
	}
}

func TestServiceNDISVersionCompletionRetriesFullRing(t *testing.T) {
	s, _, m, _ := makeServiceFixture(t)
	guestInband(t, m, 1, vmbus.CompletionRequested, reqNVSP(1, NVSPVersion1, NVSPVersion1))
	runService(t, s)
	expectCompletion(t, m, 1, 2)
	write, err := m.Load32(6 * vmbus.PageSize)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.Store32(6*vmbus.PageSize+4, (write+16)%vmbus.PageSize); err != nil {
		t.Fatal(err)
	}
	guestInband(t, m, 2, vmbus.CompletionRequested, reqNVSP(100, 6, 1))
	runService(t, s)
	if got, _ := m.Load32(6 * vmbus.PageSize); got != write {
		t.Fatal("completion written to full ring")
	}
	if err = m.Store32(6*vmbus.PageSize+4, write); err != nil {
		t.Fatal(err)
	}
	runService(t, s)
	p := guestReceive(t, m)
	if len(p) != 16 || le.Uint16(p) != vmbus.PacketCompletion || le.Uint64(p[8:]) != 2 {
		t.Fatalf("retried completion: %x", p)
	}
	runService(t, s)
	if p := guestReceive(t, m); p != nil {
		t.Fatalf("duplicate completion: %x", p)
	}
	if err := s.Reset(); err != nil {
		t.Fatal(err)
	}
}

// A full request queue must still admit the completion that releases a receive
// slot; otherwise a burst of control traffic can permanently fault the NIC.
func TestServiceFullQueueAcceptsReceiveCompletion(t *testing.T) {
	s, _, m, _ := serviceReady(t)
	if len(s.nvsp.slots) == 0 {
		t.Fatal("no receive slots")
	}
	for i := range s.nvsp.slots {
		s.nvsp.slots[i] = true
		s.nvsp.pending[uint64(1000+i)] = uint32(i)
	}
	for i := 0; i < maxQueuedRequests; i++ {
		s.requests = append(s.requests, vmbus.Packet{Type: vmbus.PacketGPADirect, Flags: vmbus.CompletionRequested, TransactionID: uint64(2000 + i), Data: reqNVSP(107, 1, ^uint32(0), 0), DirectData: oidReq(4, 0x00010101, nil)})
	}
	if _, err := s.Step(); err != nil {
		t.Fatalf("full queue with empty ring: %v", err)
	}
	guestAck(t, m, 1000)
	if _, err := s.Step(); err != nil {
		t.Fatalf("completion behind full queue: %v", err)
	}
	if len(s.requests) != maxQueuedRequests-1 {
		t.Fatalf("queued requests after completion: %d", len(s.requests))
	}
	expectCompletion(t, m, 2000, 108)
	expectIndication(t, m, 0x80000004)
}

func TestServiceFullQueueRejectsAnotherRequest(t *testing.T) {
	s, _, m, _ := serviceReady(t)
	for i := range s.nvsp.slots {
		s.nvsp.slots[i] = true
		s.nvsp.pending[uint64(1000+i)] = uint32(i)
	}
	for i := 0; i < maxQueuedRequests; i++ {
		s.requests = append(s.requests, vmbus.Packet{Type: vmbus.PacketGPADirect, Flags: vmbus.CompletionRequested, TransactionID: uint64(2000 + i), Data: reqNVSP(107, 1, ^uint32(0), 0), DirectData: oidReq(4, 0x00010101, nil)})
	}
	guestInband(t, m, 9000, 0, reqNVSP(100, 6, 1))
	_, err := s.Step()
	if err == nil || err.Error() != "NVSP request queue exhausted while waiting for receive completions" || len(s.requests) != maxQueuedRequests {
		t.Fatalf("queue overflow: requests=%d error=%v", len(s.requests), err)
	}
}

type budgetFrameSink struct {
	blockLast bool
	frames    [][]byte
}

func (s *budgetFrameSink) TrySend(p []byte) (bool, error) {
	if s.blockLast && len(s.frames) == 31 {
		return false, nil
	}
	s.frames = append(s.frames, append([]byte(nil), p...))
	return true, nil
}

func TestServiceFlushesOutputAtWorkBudget(t *testing.T) {
	for _, mode := range []string{"available", "backend-blocked", "ring-full"} {
		t.Run(mode, func(t *testing.T) {
			s, _, m, _ := serviceReady(t)
			// Enable RNDIS transmit and drain the setup completion and indication.
			guestDirect(t, m, 5, oidReq(5, 0x0001010e, word(filterDirected|filterBroadcast)))
			runService(t, s)
			expectCompletion(t, m, 5, 108)
			id, _ := expectIndication(t, m, 0x80000005)
			guestAck(t, m, id)
			runService(t, s)
			// The fixture is quiescent: start empty guest and host rings at zero.
			m.Store32(4*vmbus.PageSize, 0)
			m.Store32(4*vmbus.PageSize+4, 0)
			m.Store32(6*vmbus.PageSize, 0)
			m.Store32(6*vmbus.PageSize+4, 0)
			frame := make([]byte, 60)
			copy(frame, []byte{2, 0, 0, 0, 0, 1})
			frame[12] = 8
			packet := msg(1, packetHeader+len(frame))
			le.PutUint32(packet[8:], packetHeader-8)
			le.PutUint32(packet[12:], uint32(len(frame)))
			copy(packet[packetHeader:], frame)
			if err := m.Write(50*vmbus.PageSize, packet); err != nil {
				t.Fatal(err)
			}
			desc := make([]byte, 24)
			le.PutUint32(desc[4:], 1)
			le.PutUint32(desc[8:], uint32(len(packet)))
			le.PutUint64(desc[16:], 50)
			for i := 0; i < 32; i++ {
				guestSend(t, m, vmbus.PacketGPADirect, vmbus.CompletionRequested, uint64(100+i), desc, reqNVSP(107, 0, ^uint32(0), 0))
			}
			sink := &budgetFrameSink{blockLast: mode == "backend-blocked"}
			s.sender = sink
			if mode == "ring-full" {
				m.Store32(6*vmbus.PageSize+4, 32*56)
			}
			events, err := s.Step()
			if err != nil {
				t.Fatal(err)
			}
			wantFrames, wantCompletions := 32, 32
			if mode == "backend-blocked" {
				wantFrames, wantCompletions = 31, 31
			}
			if mode == "ring-full" {
				wantCompletions = 31
			}
			write, _ := m.Load32(6 * vmbus.PageSize)
			if len(sink.frames) != wantFrames || write != uint32(wantCompletions*56) || len(events) > 1 {
				t.Fatalf("frames=%d write=%d events=%+v", len(sink.frames), write, events)
			}
			count := func() uint64 {
				out, err := s.nvsp.rndis.Control(oidReq(4, 0x00020101, nil))
				if err != nil || len(out) != 32 {
					t.Fatalf("transmit counter: %x %v", out, err)
				}
				return le.Uint64(out[24:])
			}
			if got := count(); got != uint64(wantFrames) {
				t.Fatalf("transmit counter = %d, want %d", got, wantFrames)
			}
			for i := 0; i < wantCompletions; i++ {
				var raw [56]byte
				if err := m.Read(7*vmbus.PageSize+uint64(i*56), raw[:]); err != nil {
					t.Fatal(err)
				}
				if le.Uint16(raw[:]) != vmbus.PacketCompletion || le.Uint64(raw[8:]) != uint64(100+i) || le.Uint32(raw[16:]) != 108 {
					t.Fatalf("completion %d: %x", i, raw[:24])
				}
			}
			if mode != "available" {
				if mode == "ring-full" {
					m.Store32(6*vmbus.PageSize+4, write)
				}
				sink.blockLast = false
				if _, err := s.Step(); err != nil {
					t.Fatal(err)
				}
				write, _ = m.Load32(6 * vmbus.PageSize)
				if len(sink.frames) != 32 || write != 32*56 {
					t.Fatalf("retry frames=%d write=%d", len(sink.frames), write)
				}
				var last [56]byte
				if err := m.Read(7*vmbus.PageSize+31*56, last[:]); err != nil {
					t.Fatal(err)
				}
				if le.Uint64(last[8:]) != 131 || le.Uint32(last[16:]) != 108 {
					t.Fatalf("last completion: %x", last[:24])
				}
				if _, err := s.Step(); err != nil || len(sink.frames) != 32 {
					t.Fatalf("duplicate send: frames=%d err=%v", len(sink.frames), err)
				}
				if got := count(); got != 32 {
					t.Fatalf("transmit counter after retry = %d, want 32", got)
				}
			}
		})
	}
}

func TestReceiveStatisticWaitsForRingPublication(t *testing.T) {
	s, _, m, _ := serviceReady(t)
	if out, err := s.nvsp.rndis.Control(oidReq(5, 0x0001010e, word(filterDirected))); err != nil || le.Uint32(out[12:]) != statusSuccess {
		t.Fatalf("enable receive: %x %v", out, err)
	}
	// Leave only eight bytes free in the guest receive ring.
	if err := m.Store32(6*vmbus.PageSize, 0); err != nil {
		t.Fatal(err)
	}
	if err := m.Store32(6*vmbus.PageSize+4, 8); err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 60)
	copy(frame, []byte{2, 0, 0, 0, 0, 1})
	frame[12] = 8
	if err := s.QueueFrame(frame); err != nil {
		t.Fatal(err)
	}
	count := func() uint64 {
		out, err := s.nvsp.rndis.Control(oidReq(4, 0x00020102, nil))
		if err != nil || len(out) != 32 {
			t.Fatalf("receive counter: %x %v", out, err)
		}
		return le.Uint64(out[24:])
	}
	for i := 0; i < 2; i++ {
		runService(t, s)
		if got := count(); got != 0 {
			t.Fatalf("unpublished frame counted: %d", got)
		}
	}
	if err := m.Store32(6*vmbus.PageSize+4, 0); err != nil {
		t.Fatal(err)
	}
	runService(t, s)
	id, _ := expectIndication(t, m, 1)
	if got := count(); got != 1 {
		t.Fatalf("published frame count: %d", got)
	}
	guestAck(t, m, id)
	runService(t, s)
	if got := count(); got != 1 {
		t.Fatalf("frame counted again after completion: %d", got)
	}
}

// HALT followed by a receive-buffer revoke with an indication outstanding must
// not fault the NIC channel (and with it the VMBus adapter). The revoke
// releases the GPADL pin at once, and the late guest completion is ignored.
func TestServiceRevokeWithOutstandingIndication(t *testing.T) {
	s, bus, m, _ := serviceReady(t)
	guestDirect(t, m, 5, oidReq(4, 0x01010102, nil))
	runService(t, s)
	expectCompletion(t, m, 5, 108)
	late, _ := expectIndication(t, m, 0x80000004)
	guestDirect(t, m, 6, request(3, 0, 12))
	runService(t, s)
	expectCompletion(t, m, 6, 108)
	revoke := reqNVSP(103)
	le.PutUint16(revoke[4:], ReceiveBufferID)
	guestInband(t, m, 7, 0, revoke)
	runService(t, s)
	out := postBus(t, bus, busControl(vmbus.GPADLTeardown, 1, 101))
	if len(out) != 1 || le.Uint32(out[0].Payload) != vmbus.GPADLTorndown {
		t.Fatalf("receive buffer still pinned after revoke: %v", out)
	}
	guestAck(t, m, late)
	runService(t, s)
	if err := s.Reset(); err != nil {
		t.Fatal(err)
	}
}
