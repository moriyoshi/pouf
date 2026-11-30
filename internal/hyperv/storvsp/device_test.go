// SPDX-License-Identifier: MIT OR Apache-2.0

package storvsp

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"pouf/internal/hyperv/vmbus"
)

type leasedDisk struct {
	*memoryDisk
	closes    int
	failClose bool
}

func (d *leasedDisk) Close() error {
	d.closes++
	if d.failClose {
		return fmt.Errorf("disk close failed")
	}
	return nil
}

type testRAM struct {
	mu   sync.Mutex
	data []byte
}

func (m *testRAM) Validate(gpa, size uint64) error {
	if gpa > uint64(len(m.data)) || size > uint64(len(m.data))-gpa {
		return fmt.Errorf("not RAM")
	}
	return nil
}
func (m *testRAM) Read(gpa uint64, p []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.Validate(gpa, uint64(len(p))); err != nil {
		return err
	}
	copy(p, m.data[gpa:])
	return nil
}
func (m *testRAM) Write(gpa uint64, p []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.Validate(gpa, uint64(len(p))); err != nil {
		return err
	}
	copy(m.data[gpa:], p)
	return nil
}
func (m *testRAM) Load32(gpa uint64) (uint32, error) {
	var p [4]byte
	err := m.Read(gpa, p[:])
	return le.Uint32(p[:]), err
}
func (m *testRAM) Store32(gpa uint64, v uint32) error {
	var p [4]byte
	le.PutUint32(p[:], v)
	return m.Write(gpa, p[:])
}

type testSink struct {
	messages []vmbus.Message
	events   []vmbus.Event
}

func (s *testSink) TryMessage(m vmbus.Message) (bool, error) {
	s.messages = append(s.messages, m)
	return true, nil
}
func (s *testSink) Signal(e vmbus.Event) error { s.events = append(s.events, e); return nil }
func (s *testSink) Reset(uint64) error         { return nil }
func controlMsg(kind uint32, fields ...uint32) []byte {
	p := make([]byte, 8+4*len(fields))
	le.PutUint32(p, kind)
	for i, v := range fields {
		le.PutUint32(p[8+i*4:], v)
	}
	return p
}

type storageAdapter interface {
	PostMessage(uint64, []byte) (vmbus.Status, error)
	SignalEvent(uint64, uint64) (vmbus.Status, error)
	Tick(uint64, time.Time) error
	Reset() (uint64, error)
}

func postMsg(t *testing.T, a storageAdapter, p []byte) {
	t.Helper()
	call := make([]byte, 256)
	le.PutUint32(call, 1)
	le.PutUint32(call[8:], 1)
	le.PutUint32(call[12:], uint32(len(p)))
	copy(call[16:], p)
	if status, err := a.PostMessage(1, call); status != vmbus.Success || err != nil {
		t.Fatalf("post %d: %d %v", le.Uint32(p), status, err)
	}
}
func mappingMsg(id, handle uint32, pages ...uint64) []byte {
	p := make([]byte, 28+len(pages)*8)
	le.PutUint32(p, 8)
	le.PutUint32(p[8:], id)
	le.PutUint32(p[12:], handle)
	le.PutUint16(p[16:], uint16(8+len(pages)*8))
	le.PutUint16(p[18:], 1)
	le.PutUint32(p[20:], uint32(len(pages))*vmbus.PageSize)
	for i, v := range pages {
		le.PutUint64(p[28+i*8:], v)
	}
	return p
}
func guestPacket(t *testing.T, m *testRAM, id uint64, p []byte, direct bool) {
	t.Helper()
	guestPacketWithDirectLength(t, m, id, p, direct, 512)
}

func guestPacketWithDirectLength(t *testing.T, m *testRAM, id uint64, p []byte, direct bool, lengthBytes uint32) {
	t.Helper()
	hlen := 16
	if direct {
		hlen = 40
		if lengthBytes > 128 {
			hlen = 48
		}
	}
	length := hlen + len(p)
	raw := make([]byte, length+8)
	kind := vmbus.PacketInband
	if direct {
		kind = vmbus.PacketGPADirect
	}
	le.PutUint16(raw, kind)
	le.PutUint16(raw[2:], uint16(hlen/8))
	le.PutUint16(raw[4:], uint16(length/8))
	le.PutUint16(raw[6:], vmbus.CompletionRequested)
	le.PutUint64(raw[8:], id)
	if direct {
		le.PutUint32(raw[20:], 1)
		le.PutUint32(raw[24:], lengthBytes)
		le.PutUint32(raw[28:], vmbus.PageSize-128)
		le.PutUint64(raw[32:], 20)
		if hlen == 48 {
			le.PutUint64(raw[40:], 30)
		}
	}
	copy(raw[hlen:], p)
	write, _ := m.Load32(4 * vmbus.PageSize)
	if int(write)+len(raw) > vmbus.PageSize {
		t.Fatal("guest ring exhausted")
	}
	le.PutUint64(raw[length:], uint64(write)<<32)
	if err := m.Write(5*vmbus.PageSize+uint64(write), raw); err != nil {
		t.Fatal(err)
	}
	m.Store32(4*vmbus.PageSize, write+uint32(len(raw)))
}
func guestCompletion(t *testing.T, m *testRAM, id uint64) []byte {
	t.Helper()
	write, _ := m.Load32(6 * vmbus.PageSize)
	read, _ := m.Load32(6*vmbus.PageSize + 4)
	if read == write {
		t.Fatal("missing completion")
	}
	raw := make([]byte, 80)
	if err := m.Read(7*vmbus.PageSize+uint64(read), raw); err != nil {
		t.Fatal(err)
	}
	if le.Uint16(raw) != vmbus.PacketCompletion || le.Uint64(raw[8:]) != id || le.Uint16(raw[4:]) != 10 {
		t.Fatalf("bad completion %x", raw)
	}
	m.Store32(6*vmbus.PageSize+4, read+88)
	return raw[16:]
}
func tick(t *testing.T, a storageAdapter) {
	t.Helper()
	if err := a.Tick(1, time.Now()); err != nil {
		t.Fatal(err)
	}
}
func storageFixture(t *testing.T) (*vmbus.Adapter, *testRAM, *leasedDisk, *testSink) {
	t.Helper()
	disk := &leasedDisk{memoryDisk: &memoryDisk{p: make([]byte, 1<<20)}}
	a, m, sink := storageFixtureWithFactory(t, func() (Backend, error) { return disk, nil })
	return a, m, disk, sink
}
func storageFixtureWithFactory(t *testing.T, factory BackendFactory) (*vmbus.Adapter, *testRAM, *testSink) {
	t.Helper()
	return storageFixtureWithGeometry(t, factory, BlockSize)
}

type discardLease struct{ *discardTestDisk }

func (d *discardLease) Close() error { return nil }

func TestAdapterMultiRangeUnmapAcrossGuestPages(t *testing.T) {
	disk := &discardLease{&discardTestDisk{memoryDisk: &memoryDisk{p: bytes.Repeat([]byte{0x5a}, 16*BlockSize)}, supported: true}}
	a, m, _ := storageFixtureWithFactory(t, func() (Backend, error) { return disk, nil })
	for i, op := range []uint32{OpBegin, OpVersion, OpProperties, OpEnd} {
		p := request(op)
		if op == OpVersion {
			le.PutUint16(p[12:], ProtocolVersion)
		}
		guestPacket(t, m, uint64(i+1), p, false)
		tick(t, a)
		if out := guestCompletion(t, m, uint64(i+1)); le.Uint32(out[8:]) != 0 {
			t.Fatalf("negotiation %d: %x", op, out)
		}
	}
	param := make([]byte, 8+10*16)
	be.PutUint16(param, uint16(len(param)-2))
	be.PutUint16(param[2:], uint16(len(param)-8))
	be.PutUint64(param[8:], 2)
	be.PutUint32(param[16:], 2)
	be.PutUint64(param[8+9*16:], 8)
	be.PutUint32(param[16+9*16:], 2)
	if err := m.Write(20*vmbus.PageSize+vmbus.PageSize-128, param[:128]); err != nil {
		t.Fatal(err)
	}
	if err := m.Write(30*vmbus.PageSize, param[128:]); err != nil {
		t.Fatal(err)
	}
	cdb := make([]byte, 10)
	cdb[0] = 0x42
	be.PutUint16(cdb[7:], uint16(len(param)))
	guestPacketWithDirectLength(t, m, 10, srb(cdb, DataWrite, len(param)), true, uint32(len(param)))
	tick(t, a)
	out := guestCompletion(t, m, 10)
	if out[14] != 1 || le.Uint32(out[24:]) != uint32(len(param)) || disk.calls != 2 ||
		disk.p[2*BlockSize] != 0 || disk.p[8*BlockSize] != 0 || disk.p[4*BlockSize] != 0x5a {
		t.Fatalf("UNMAP completion=%x calls=%d", out, disk.calls)
	}
}

func storageFixtureWithGeometry(t *testing.T, factory BackendFactory, blockSize int64) (*vmbus.Adapter, *testRAM, *testSink) {
	t.Helper()
	return storageFixtureWithPages(t, factory, blockSize, 2, []uint64{4, 5, 6, 7})
}

func storageFixtureWithPages(t *testing.T, factory BackendFactory, blockSize int64, split uint32, pages []uint64) (*vmbus.Adapter, *testRAM, *testSink) {
	t.Helper()
	heart, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	instance := heart
	instance[15]++
	dev, err := NewDeviceWithBlockSize(instance, "disk-01", blockSize, factory)
	if err != nil {
		t.Fatal(err)
	}
	m := &testRAM{data: make([]byte, 1024*1024)}
	sink := &testSink{}
	a, err := vmbus.NewAdapter(vmbus.AdapterConfig{Memory: m, VPCount: 1, HeartbeatInstance: heart, Sink: sink, Devices: []vmbus.AdapterDevice{dev}})
	if err != nil {
		t.Fatal(err)
	}
	postMsg(t, a, controlMsg(14, 3<<16, 0, 0x1000, 0, 0x2000, 0, 0x3000, 0))
	postMsg(t, a, controlMsg(3))
	postMsg(t, a, mappingMsg(2, 100, pages...))
	open := make([]byte, 148)
	le.PutUint32(open, 5)
	le.PutUint32(open[8:], 2)
	le.PutUint32(open[12:], 42)
	le.PutUint32(open[16:], 100)
	le.PutUint32(open[24:], split)
	postMsg(t, a, open)
	tick(t, a)
	return a, m, sink
}
func TestAdapterStorageNegotiationAndScatterIO(t *testing.T) {
	a, m, disk, sink := storageFixture(t)
	for i, op := range []uint32{OpBegin, OpVersion, OpProperties, OpEnd} {
		p := request(op)
		if op == OpVersion {
			le.PutUint16(p[12:], ProtocolVersion)
		}
		guestPacket(t, m, uint64(i+1), p, false)
		tick(t, a)
		out := guestCompletion(t, m, uint64(i+1))
		if le.Uint32(out) != OpComplete || le.Uint32(out[8:]) != 0 {
			t.Fatalf("negotiation %d: %x", op, out)
		}
	}
	data := bytes.Repeat([]byte{0x5a}, 512)
	m.Write(20*vmbus.PageSize+vmbus.PageSize-128, data[:128])
	m.Write(30*vmbus.PageSize, data[128:])
	cdb := []byte{0x2a, 0, 0, 0, 0, 2, 0, 0, 1, 0}
	guestPacket(t, m, 10, srb(cdb, DataWrite, 512), true)
	// Reset the empty completion ring to force temporary backpressure.
	m.Store32(6*vmbus.PageSize, 0)
	m.Store32(6*vmbus.PageSize+4, 16)
	tick(t, a)
	if disk.writes != 1 || !bytes.Equal(disk.p[1024:1536], data) {
		t.Fatal("write not executed")
	}
	if w, _ := m.Load32(6 * vmbus.PageSize); w != 0 {
		t.Fatal("completion published to full ring")
	}
	m.Store32(6*vmbus.PageSize+4, 0)
	tick(t, a)
	out := guestCompletion(t, m, 10)
	if out[14] != 1 || le.Uint32(out[24:]) != 512 {
		t.Fatalf("write completion: %x", out)
	}
	tick(t, a)
	if disk.writes != 1 {
		t.Fatal("write retried")
	}
	m.Write(20*vmbus.PageSize+vmbus.PageSize-128, make([]byte, 128))
	m.Write(30*vmbus.PageSize, make([]byte, 384))
	cdb[0] = 0x28
	guestPacket(t, m, 11, srb(cdb, DataRead, 512), true)
	tick(t, a)
	out = guestCompletion(t, m, 11)
	if out[14] != 1 || !bytes.Equal(m.data[20*vmbus.PageSize+vmbus.PageSize-128:21*vmbus.PageSize], data[:128]) || !bytes.Equal(m.data[30*vmbus.PageSize:30*vmbus.PageSize+384], data[128:]) {
		t.Fatal("scatter read failed")
	}
	if len(sink.events) == 0 || sink.events[len(sink.events)-1].Flag != 2 {
		t.Fatal("storage event missing")
	}
	postMsg(t, a, controlMsg(7, 2))
	if disk.closes != 1 {
		t.Fatal("disk lease not closed")
	}
	if _, err := a.Reset(); err != nil {
		t.Fatal(err)
	}
}

func TestAdapterPublishesSavedModeSenseFailure(t *testing.T) {
	a, m, _, _ := storageFixture(t)
	for i, op := range []uint32{OpBegin, OpVersion, OpProperties, OpEnd} {
		p := request(op)
		if op == OpVersion {
			le.PutUint16(p[12:], ProtocolVersion)
		}
		guestPacket(t, m, uint64(i+1), p, false)
		tick(t, a)
		guestCompletion(t, m, uint64(i+1))
	}
	address := uint64(20*vmbus.PageSize + vmbus.PageSize - 128)
	marker := bytes.Repeat([]byte{0xa5}, 64)
	if err := m.Write(address, marker); err != nil {
		t.Fatal(err)
	}
	cdb := []byte{0x5a, 8, 0xc8, 0, 0, 0, 0, 0, 64, 0}
	guestPacketWithDirectLength(t, m, 10, srb(cdb, DataRead, len(marker)), true, uint32(len(marker)))
	tick(t, a)
	var completion [64]byte
	copy(completion[:], guestCompletion(t, m, 10))
	check(t, completion, 5, 0x39)
	got := make([]byte, len(marker))
	if err := m.Read(address, got); err != nil || !bytes.Equal(got, marker) {
		t.Fatalf("failed command modified DMA buffer: %x %v", got, err)
	}
}

func TestAdapterStorageCloseFailureCanBeRetried(t *testing.T) {
	a, _, disk, _ := storageFixture(t)
	disk.failClose = true
	p := controlMsg(7, 2)
	call := make([]byte, 256)
	le.PutUint32(call, 1)
	le.PutUint32(call[8:], 1)
	le.PutUint32(call[12:], uint32(len(p)))
	copy(call[16:], p)
	if status, err := a.PostMessage(1, call); status != vmbus.Success || !errors.Is(err, vmbus.ErrAdapterFailed) {
		t.Fatalf("close failure: %d %v", status, err)
	}
	if disk.closes != 1 {
		t.Fatal("disk close not attempted")
	}
	disk.failClose = false
	if _, err := a.Reset(); err != nil {
		t.Fatalf("retry cleanup: %v", err)
	}
	if disk.closes != 2 {
		t.Fatalf("disk close count %d", disk.closes)
	}
}

func guestLargePacket(t *testing.T, m *testRAM, id uint64, p []byte, firstPage uint64) {
	t.Helper()
	const count = MaxTransfer / vmbus.PageSize
	hlen := 32 + count*8
	length := hlen + len(p)
	raw := make([]byte, length+8)
	le.PutUint16(raw, vmbus.PacketGPADirect)
	le.PutUint16(raw[2:], uint16(hlen/8))
	le.PutUint16(raw[4:], uint16(length/8))
	le.PutUint16(raw[6:], vmbus.CompletionRequested)
	le.PutUint64(raw[8:], id)
	le.PutUint32(raw[20:], 1)
	le.PutUint32(raw[24:], MaxTransfer)
	for i := 0; i < count; i++ {
		le.PutUint64(raw[32+i*8:], firstPage+uint64(i))
	}
	copy(raw[hlen:], p)
	write, _ := m.Load32(4 * vmbus.PageSize)
	if int(write)+len(raw) > vmbus.PageSize {
		t.Fatal("guest ring exhausted")
	}
	le.PutUint64(raw[length:], uint64(write)<<32)
	if err := m.Write(5*vmbus.PageSize+uint64(write), raw); err != nil {
		t.Fatal(err)
	}
	m.Store32(4*vmbus.PageSize, write+uint32(len(raw)))
}
func TestAdapterStorageMaximumTransfer(t *testing.T) {
	a, m, disk, _ := storageFixture(t)
	for i, op := range []uint32{OpBegin, OpVersion, OpProperties, OpEnd} {
		p := request(op)
		if op == OpVersion {
			le.PutUint16(p[12:], ProtocolVersion)
		}
		guestPacket(t, m, uint64(i+1), p, false)
		tick(t, a)
		guestCompletion(t, m, uint64(i+1))
	}
	data := make([]byte, MaxTransfer)
	for i := range data {
		data[i] = byte(i/4096) ^ byte(i)
	}
	if err := m.Write(100*vmbus.PageSize, data); err != nil {
		t.Fatal(err)
	}
	// WRITE(6) count zero encodes 256 blocks.
	guestLargePacket(t, m, 5, srb([]byte{0x0a, 0, 0, 2, 0, 0}, DataWrite, MaxTransfer), 100)
	tick(t, a)
	out := guestCompletion(t, m, 5)
	if out[14] != 1 || le.Uint32(out[24:]) != MaxTransfer || !bytes.Equal(disk.p[1024:1024+MaxTransfer], data) {
		t.Fatal("maximum write failed")
	}
	guestLargePacket(t, m, 6, srb([]byte{0x08, 0, 0, 2, 0, 0}, DataRead, MaxTransfer), 200)
	tick(t, a)
	out = guestCompletion(t, m, 6)
	if out[14] != 1 || le.Uint32(out[24:]) != MaxTransfer || !bytes.Equal(m.data[200*vmbus.PageSize:200*vmbus.PageSize+MaxTransfer], data) {
		t.Fatal("maximum read failed")
	}
	if _, err := a.Reset(); err != nil {
		t.Fatal(err)
	}
}

func TestStorageFailedOpenRetainsBackendForCleanup(t *testing.T) {
	instance, _ := vmbus.ParseGUID("01234567-89ab-cdef-0123-456789abcdef")
	disk := &leasedDisk{memoryDisk: &memoryDisk{p: make([]byte, 4096)}, failClose: true}
	want := errors.New("open failed")
	device, err := NewDevice(instance, "disk-01", func() (Backend, error) { return disk, want })
	if err != nil {
		t.Fatal(err)
	}
	offer := device.Offer()
	service, err := device.Open(&vmbus.Bus{}, vmbus.ChannelInfo{Open: true, Type: offer.Type, Instance: offer.Instance})
	if !errors.Is(err, want) || service == nil || disk.closes != 1 {
		t.Fatalf("partial open: %v", err)
	}
	disk.failClose = false
	if err := service.Reset(); err != nil || disk.closes != 2 {
		t.Fatalf("cleanup retry: %v", err)
	}
}

// The request body and multi-page direct buffer follow the NetBSD hvs(4)
// wire convention; this exercises the adapter and guest DMA, not the driver.
func TestAdapterNetBSDStorageScatterIO(t *testing.T) {
	a, m, disk, sink := storageFixture(t)
	for i, op := range []uint32{OpBegin, OpVersion, OpProperties, OpEnd} {
		p := request(op)
		if op == OpVersion {
			le.PutUint16(p[12:], 0x602)
		}
		guestPacket(t, m, uint64(i+1), p, false)
		tick(t, a)
		if out := guestCompletion(t, m, uint64(i+1)); le.Uint32(out[8:]) != 0 {
			t.Fatalf("initialization %d: %x", op, out)
		}
	}
	input := bytes.Repeat([]byte{0x7b}, 512)
	if err := m.Write(20*vmbus.PageSize+vmbus.PageSize-128, input[:128]); err != nil {
		t.Fatal(err)
	}
	if err := m.Write(30*vmbus.PageSize, input[128:]); err != nil {
		t.Fatal(err)
	}
	cdb := []byte{0x2a, 0, 0, 0, 0, 2, 0, 0, 1, 0}
	makeRequest := func(dir byte) []byte {
		p := srb(cdb, dir, 512)
		le.PutUint16(p[12:], 64)
		le.PutUint32(p[52:], le.Uint32(p[52:])|8)
		le.PutUint32(p[56:], 60)
		return p
	}
	guestPacket(t, m, 10, makeRequest(DataWrite), true)
	tick(t, a)
	if out := guestCompletion(t, m, 10); le.Uint32(out[8:]) != 0 || out[14] != 1 || le.Uint16(out[12:]) != 64 || !bytes.Equal(disk.p[1024:1536], input) {
		t.Fatalf("write completion: %x", out)
	}
	if err := m.Write(20*vmbus.PageSize+vmbus.PageSize-128, make([]byte, 128)); err != nil {
		t.Fatal(err)
	}
	if err := m.Write(30*vmbus.PageSize, make([]byte, 384)); err != nil {
		t.Fatal(err)
	}
	cdb[0] = 0x28
	guestPacket(t, m, 11, makeRequest(DataRead), true)
	tick(t, a)
	if out := guestCompletion(t, m, 11); le.Uint32(out[8:]) != 0 || out[14] != 1 || le.Uint16(out[12:]) != 64 || !bytes.Equal(m.data[20*vmbus.PageSize+vmbus.PageSize-128:21*vmbus.PageSize], input[:128]) || !bytes.Equal(m.data[30*vmbus.PageSize:30*vmbus.PageSize+384], input[128:]) {
		t.Fatalf("read completion: %x", out)
	}
	if len(sink.events) == 0 || sink.events[len(sink.events)-1].Flag != 2 {
		t.Fatal("missing storage event")
	}
	if _, err := a.Reset(); err != nil {
		t.Fatal(err)
	}
}

func TestAdapterStorage4KGeometryAndScatterIO(t *testing.T) {
	disk := &leasedDisk{memoryDisk: &memoryDisk{p: make([]byte, 4*4096)}}
	a, m, _ := storageFixtureWithGeometry(t, func() (Backend, error) { return disk, nil }, 4096)
	for i, op := range []uint32{OpBegin, OpVersion, OpProperties, OpEnd} {
		p := request(op)
		if op == OpVersion {
			le.PutUint16(p[12:], ProtocolVersion)
		}
		guestPacket(t, m, uint64(i+1), p, false)
		tick(t, a)
		if out := guestCompletion(t, m, uint64(i+1)); le.Uint32(out[8:]) != 0 {
			t.Fatalf("negotiation %d: %x", op, out)
		}
	}
	// Capacity is four logical blocks, not thirty-two 512-byte sectors.
	guestPacketWithDirectLength(t, m, 5, srb([]byte{0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0}, DataRead, 4096), true, 4096)
	tick(t, a)
	out := guestCompletion(t, m, 5)
	start := 20*vmbus.PageSize + vmbus.PageSize - 128
	if out[14] != 1 || le.Uint32(out[24:28]) != 8 || be.Uint32(m.data[start:start+4]) != 3 || be.Uint32(m.data[start+4:start+8]) != 4096 {
		t.Fatalf("4 KiB capacity: %x %x", out, m.data[start:start+8])
	}
	payload := bytes.Repeat([]byte{0xa5}, 4096)
	if err := m.Write(uint64(start), payload[:128]); err != nil {
		t.Fatal(err)
	}
	if err := m.Write(30*vmbus.PageSize, payload[128:]); err != nil {
		t.Fatal(err)
	}
	write := []byte{0x2a, 0, 0, 0, 0, 1, 0, 0, 1, 0}
	guestPacketWithDirectLength(t, m, 6, srb(write, DataWrite, 4096), true, 4096)
	tick(t, a)
	if out = guestCompletion(t, m, 6); out[14] != 1 || le.Uint32(out[24:28]) != 4096 || !bytes.Equal(disk.p[4096:8192], payload) {
		t.Fatalf("4 KiB scatter write: %x", out)
	}
	clear(m.data[start : start+128])
	clear(m.data[30*vmbus.PageSize : 30*vmbus.PageSize+3968])
	read := []byte{0x28, 0, 0, 0, 0, 1, 0, 0, 1, 0}
	guestPacketWithDirectLength(t, m, 7, srb(read, DataRead, 4096), true, 4096)
	tick(t, a)
	if out = guestCompletion(t, m, 7); out[14] != 1 || le.Uint32(out[24:28]) != 4096 || !bytes.Equal(m.data[start:start+128], payload[:128]) || !bytes.Equal(m.data[30*vmbus.PageSize:30*vmbus.PageSize+3968], payload[128:]) {
		t.Fatalf("4 KiB scatter read: %x", out)
	}
	if _, err := a.Reset(); err != nil {
		t.Fatal(err)
	}
}

func TestStoragePublishesCompletionAtWorkBudget(t *testing.T) {
	for _, blocked := range []bool{false, true} {
		t.Run(fmt.Sprintf("blocked=%v", blocked), func(t *testing.T) {
			disk := &leasedDisk{memoryDisk: &memoryDisk{p: make([]byte, 1<<20)}}
			a, m, _ := storageFixtureWithPages(t, func() (Backend, error) { return disk, nil }, BlockSize, 3, []uint64{4, 5, 6, 7, 8, 9})
			// Both rings have two contiguous data pages. The input header is
			// page 4, output header page 7; each packet occupies 88 bytes.
			submit := func(id uint64, p []byte) {
				t.Helper()
				write, _ := m.Load32(4 * vmbus.PageSize)
				raw := make([]byte, 88)
				le.PutUint16(raw, vmbus.PacketInband)
				le.PutUint16(raw[2:], 2)
				le.PutUint16(raw[4:], 10)
				le.PutUint16(raw[6:], vmbus.CompletionRequested)
				le.PutUint64(raw[8:], id)
				copy(raw[16:], p)
				le.PutUint64(raw[80:], uint64(write)<<32)
				if int(write)+len(raw) > 2*vmbus.PageSize {
					t.Fatal("test ring full")
				}
				if err := m.Write(5*vmbus.PageSize+uint64(write), raw); err != nil {
					t.Fatal(err)
				}
				if err := m.Store32(4*vmbus.PageSize, write+88); err != nil {
					t.Fatal(err)
				}
			}
			for i, op := range []uint32{OpBegin, OpVersion, OpProperties, OpEnd} {
				req := request(op)
				if op == OpVersion {
					le.PutUint16(req[12:], ProtocolVersion)
				}
				submit(uint64(i+1), req)
				tick(t, a)
			}
			// Drain the handshake and start both empty rings at index zero.
			outWrite, _ := m.Load32(7 * vmbus.PageSize)
			if outWrite != 4*88 {
				t.Fatalf("handshake completions %d", outWrite)
			}
			m.Store32(4*vmbus.PageSize, 0)
			m.Store32(4*vmbus.PageSize+4, 0)
			m.Store32(7*vmbus.PageSize, 0)
			m.Store32(7*vmbus.PageSize+4, 0)
			for i := 0; i < 64; i++ {
				submit(uint64(100+i), srb([]byte{0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0}, DataUnknown, 0))
			}
			if blocked {
				m.Store32(7*vmbus.PageSize+4, 64*88)
			}
			tick(t, a)
			if disk.flushes != 64 {
				t.Fatalf("executed %d requests", disk.flushes)
			}
			outWrite, _ = m.Load32(7 * vmbus.PageSize)
			want := uint32(64 * 88)
			if blocked {
				want = 63 * 88
			}
			if outWrite != want {
				t.Fatalf("published %d bytes, want %d", outWrite, want)
			}
			for i := 0; i < int(want/88); i++ {
				var p [88]byte
				if err := m.Read(8*vmbus.PageSize+uint64(i*88), p[:]); err != nil {
					t.Fatal(err)
				}
				if le.Uint16(p[:]) != vmbus.PacketCompletion || le.Uint64(p[8:]) != uint64(100+i) || p[30] != 1 {
					t.Fatalf("completion %d: %x", i, p[:32])
				}
			}
			if blocked {
				// Simulate the guest consuming the full ring, then retry only
				// the already-executed completion; never repeat its flush.
				m.Store32(7*vmbus.PageSize+4, outWrite)
				tick(t, a)
				after, _ := m.Load32(7 * vmbus.PageSize)
				if after != 64*88 || disk.flushes != 64 {
					t.Fatalf("retry: write=%d flushes=%d", after, disk.flushes)
				}
				var last [88]byte
				if err := m.Read(8*vmbus.PageSize+uint64(63*88), last[:]); err != nil {
					t.Fatal(err)
				}
				if le.Uint64(last[8:]) != 163 || last[30] != 1 {
					t.Fatalf("last completion: %x", last[:32])
				}
			}
		})
	}
}
