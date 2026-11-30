// SPDX-License-Identifier: MIT OR Apache-2.0

package ena

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestRSSToeplitzKnownVector(t *testing.T) {
	// Standard IPv4/TCP Toeplitz test vector for the fixed key.
	tuple := []byte{66, 9, 149, 187, 161, 142, 100, 80, 0x0a, 0xea, 0x06, 0xe6}
	if got := rssHash(tuple); got != 0x51ccc178 {
		t.Fatalf("hash %08x", got)
	}
}

func TestRSSInlineUpdateDefaultsAndRollback(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0x9000)}}
	d, _ := NewAdminDevice([6]byte{2, 0, 0, 0, 0, 7})
	a, _ := NewAdminQueue(m, d, 8, 0x1000, 0x2000)
	mgr, _ := a.EnableQueues()
	for i := 0; i < 3; i++ {
		mgr.cq[i] = &completionQueue{owner: i}
		mgr.sq[i] = &submissionQueue{queue: &IOQueue{tx: i == 0}}
	}
	var get [64]byte
	get[2], get[3], get[17] = 8, 4, 12
	binary.LittleEndian.PutUint32(get[4:], rssEntries*4)
	binary.LittleEndian.PutUint32(get[8:], 0x5000)
	var reply [64]byte
	if _, _, err := mgr.prepareRSS(get[:], &reply); err != nil || reply[2] != 0 || reply[14] != 1 {
		t.Fatalf("default table GET: %x %v", reply, err)
	}
	for i := 0; i < rssEntries; i++ {
		if binary.LittleEndian.Uint16(m.data[0x5000+i*4:]) != 1 {
			t.Fatal("default table did not use the first RX queue")
		}
	}
	req := m.data[0x1000:0x1040]
	req[2], req[3], req[17] = 9, 1, 12
	binary.LittleEndian.PutUint16(req[24:], rssLogSize)
	binary.LittleEndian.PutUint32(req[28:], 3)
	binary.LittleEndian.PutUint16(req[32:], 2)
	if err := a.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	m.failAt = 0x2003
	if n, err := a.Process(1); n != 0 || !errors.Is(err, errDMA) || mgr.rssConfigured {
		t.Fatal("failed inline completion committed table")
	}
	m.failAt = 0
	if n, err := a.Process(1); n != 1 || err != nil || !mgr.rssConfigured {
		t.Fatalf("inline update: %d %v", n, err)
	}
	for i, cq := range mgr.rssTable {
		want := uint16(1)
		if i == 3 {
			want = 2
		}
		if cq != want {
			t.Fatalf("bucket %d: got CQ %d want %d", i, cq, want)
		}
	}
	second := append([]byte(nil), req...)
	binary.LittleEndian.PutUint32(second[28:], 4)
	binary.LittleEndian.PutUint16(second[32:], 2)
	var secondReply [64]byte
	commit, rollback, err := mgr.prepareRSS(second, &secondReply)
	if err != nil || secondReply[2] != 0 || commit == nil || rollback == nil {
		t.Fatalf("second inline update: %x %v", secondReply, err)
	}
	commit()
	if mgr.rssTable[3] != 2 || mgr.rssTable[4] != 2 || mgr.rssTable[5] != 1 {
		t.Fatal("second inline update changed the wrong buckets")
	}
	rollback()
	if mgr.rssTable[3] != 2 || mgr.rssTable[4] != 1 {
		t.Fatal("inline rollback lost existing table")
	}
	reply = [64]byte{}
	if _, _, err := mgr.prepareRSS(get[:], &reply); err != nil || reply[2] != 0 ||
		binary.LittleEndian.Uint16(m.data[0x5000+3*4:]) != 2 ||
		binary.LittleEndian.Uint16(m.data[0x5000+4*4:]) != 1 {
		t.Fatal("GET did not return the committed inline table")
	}
	for name, mutate := range map[string]func([]byte){
		"out of range":     func(b []byte) { binary.LittleEndian.PutUint32(b[28:], rssEntries) },
		"TX queue":         func(b []byte) { binary.LittleEndian.PutUint16(b[32:], 0) },
		"missing queue":    func(b []byte) { binary.LittleEndian.PutUint16(b[32:], 7) },
		"reserved entry":   func(b []byte) { b[34] = 1 },
		"control buffer":   func(b []byte) { b[3] |= 4 },
		"reserved flags":   func(b []byte) { b[26] = 2 },
		"reserved address": func(b []byte) { b[8] = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := append([]byte(nil), req...)
			mutate(bad)
			var response [64]byte
			commit, _, err := mgr.prepareRSS(bad, &response)
			if err != nil || response[2] != AdminStatusIllegal || commit != nil || mgr.rssTable[3] != 2 {
				t.Fatalf("invalid inline request accepted: %x %v", response, err)
			}
		})
	}
}

func TestRSSAdminTableRollbackAndDMA(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0xb000)}}
	d, _ := NewAdminDevice([6]byte{2, 0, 0, 0, 0, 7})
	a, err := NewAdminQueue(m, d, 8, 0x1000, 0x2000)
	if err != nil {
		t.Fatal(err)
	}
	manager, err := a.EnableQueues()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		io, e := NewIOQueue(m, 2, uint64(0x6000+i*0x2000), uint64(0x7000+i*0x2000), 16, uint16(i), false)
		if e != nil {
			t.Fatal(e)
		}
		manager.cq[i] = &completionQueue{owner: i}
		manager.sq[i] = &submissionQueue{queue: io}
	}
	for i := 0; i < rssEntries; i++ {
		binary.LittleEndian.PutUint16(m.data[0x5000+i*4:], uint16(i&1))
	}
	req := m.data[0x1000:0x1040]
	req[2], req[3], req[17] = 9, 5, 12
	binary.LittleEndian.PutUint32(req[4:], rssEntries*4)
	binary.LittleEndian.PutUint32(req[8:], 0x5000)
	binary.LittleEndian.PutUint16(req[24:], rssLogSize)
	binary.LittleEndian.PutUint32(req[28:], ^uint32(0))
	if err := a.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	m.failAt = 0x2003
	if n, err := a.Process(1); n != 0 || !errors.Is(err, errDMA) || manager.rssConfigured {
		t.Fatal("failed completion committed table")
	}
	m.failAt = 0
	if n, err := a.Process(1); n != 1 || err != nil || !manager.rssConfigured || manager.rssTable[1] != 1 {
		t.Fatalf("set table %d %v", n, err)
	}
	// Mutating the control buffer cannot change the committed table.
	binary.LittleEndian.PutUint16(m.data[0x5004:], 0)
	if manager.rssTable[1] != 1 {
		t.Fatal("table not snapshotted")
	}
	// Invalid queue identifiers are rejected without replacing the old table.
	req = m.data[0x1040:0x1080]
	copy(req, m.data[0x1000:0x1040])
	binary.LittleEndian.PutUint16(m.data[0x5000:], 7)
	if err := a.Doorbell(2); err != nil {
		t.Fatal(err)
	}
	if n, err := a.Process(1); n != 1 || err != nil || m.data[0x2042] != AdminStatusIllegal || manager.rssTable[1] != 1 {
		t.Fatal("invalid table accepted")
	}
	get := m.data[0x1080:0x10c0]
	get[2], get[3], get[17] = 8, 5, 12
	binary.LittleEndian.PutUint32(get[4:], rssEntries*4)
	binary.LittleEndian.PutUint32(get[8:], 0x5800)
	if err := a.Doorbell(3); err != nil {
		t.Fatal(err)
	}
	if n, err := a.Process(1); n != 1 || err != nil || m.data[0x2082] != 0 || binary.LittleEndian.Uint16(m.data[0x5804:]) != 1 {
		t.Fatal("GET did not return committed table")
	}
	get[8], get[9] = 0, 0x10 // admin SQ overlaps the destination buffer
	var response [AdminCompletionSize]byte
	if _, _, err := manager.prepareRSS(get, &response); err != nil || response[2] != AdminStatusIllegal {
		t.Fatal("GET permitted admin-ring overwrite")
	}
	a.Reset()
	if manager.rssConfigured {
		t.Fatal("reset retained RSS table")
	}
}

func TestRSSHashKeyAdminAndRollback(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0x9000)}}
	d, _ := NewAdminDevice([6]byte{2, 0, 0, 0, 0, 7})
	a, err := NewAdminQueue(m, d, 8, 0x1000, 0x2000)
	if err != nil {
		t.Fatal(err)
	}
	manager, err := a.EnableQueues()
	if err != nil {
		t.Fatal(err)
	}
	get := m.data[0x1000:0x1040]
	get[2], get[3], get[17] = 8, 5, 10
	binary.LittleEndian.PutUint32(get[4:], 48)
	binary.LittleEndian.PutUint32(get[8:], 0x5000)
	if err := a.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	if n, err := a.Process(1); n != 1 || err != nil {
		t.Fatalf("GET: %d %v", n, err)
	}
	if binary.LittleEndian.Uint32(m.data[0x2008:]) != 2 || binary.LittleEndian.Uint32(m.data[0x200c:]) != 2 || binary.LittleEndian.Uint32(m.data[0x5000:]) != 10 || m.data[0x5008] != rssKey[39] || m.data[0x502f] != rssKey[0] {
		t.Fatal("GET key mismatch")
	}
	// NetBSD 10 may reapply the current key with an unset hash selection.
	legacy := append([]byte(nil), get...)
	legacy[2] = 9
	binary.LittleEndian.PutUint32(legacy[24:], 1)
	var legacyResponse [AdminCompletionSize]byte
	commit, _, err := manager.prepareRSSHash(legacy, &legacyResponse)
	if err != nil || legacyResponse[2] != 0 || commit != nil || manager.rssKey != rssKey {
		t.Fatal("unchanged legacy request was not a no-op")
	}
	m.data[0x5008] ^= 1
	legacyResponse = [AdminCompletionSize]byte{}
	if _, _, err := manager.prepareRSSHash(legacy, &legacyResponse); err != nil || legacyResponse[2] != AdminStatusIllegal {
		t.Fatal("legacy request changed the key")
	}
	m.data[0x5008] ^= 1
	binary.LittleEndian.PutUint32(legacy[28:], 1)
	legacyResponse = [AdminCompletionSize]byte{}
	if _, _, err := manager.prepareRSSHash(legacy, &legacyResponse); err != nil || legacyResponse[2] != AdminStatusIllegal {
		t.Fatal("legacy request changed the initialization value")
	}
	set := m.data[0x1040:0x1080]
	copy(set, get)
	set[2] = 9
	binary.LittleEndian.PutUint32(set[24:], 2)
	binary.LittleEndian.PutUint32(set[28:], 0xffffffff)
	clear(m.data[0x5008:0x5030])
	if err := a.Doorbell(2); err != nil {
		t.Fatal(err)
	}
	m.failAt = 0x2043
	if n, err := a.Process(1); n != 0 || !errors.Is(err, errDMA) || manager.rssKey != rssKey {
		t.Fatal("failed completion committed key")
	}
	m.failAt = 0
	if n, err := a.Process(1); n != 1 || err != nil || manager.rssKey != [40]byte{} || manager.rssInit != 0xffffffff {
		t.Fatalf("SET: %d %v", n, err)
	}
	if got := rssPacketHashWithKey(validIPv4UDP(), &manager.rssKey); got != 0 {
		t.Fatalf("zero key produced hash %x", got)
	}
	var response [AdminCompletionSize]byte
	if _, _, err := manager.prepareRSSHash(get, &response); err != nil || response[2] != 0 || binary.LittleEndian.Uint32(response[16:]) != 0xffffffff || string(m.data[0x5008:0x5030]) != string(make([]byte, 40)) {
		t.Fatal("GET did not return programmed key")
	}
	binary.LittleEndian.PutUint32(set[24:], 4) // CRC32 is not advertised.
	response = [AdminCompletionSize]byte{}
	if _, _, err := manager.prepareRSSHash(set, &response); err != nil || response[2] != AdminStatusIllegal || manager.rssKey != [40]byte{} {
		t.Fatal("unsupported hash function accepted")
	}
	binary.LittleEndian.PutUint32(set[24:], 2)
	other, _ := NewQueueManager(m)
	if other.rssKey != rssKey {
		t.Fatal("key leaked between devices")
	}
	bad := m.data[0x1080:0x10c0]
	copy(bad, set)
	binary.LittleEndian.PutUint32(m.data[0x5000:], 9)
	if err := a.Doorbell(3); err != nil {
		t.Fatal(err)
	}
	if n, err := a.Process(1); n != 1 || err != nil || m.data[0x2082] != AdminStatusIllegal || manager.rssKey != [40]byte{} {
		t.Fatal("invalid key accepted")
	}
	binary.LittleEndian.PutUint32(get[8:], 0x1000)
	response = [AdminCompletionSize]byte{}
	if _, _, err := manager.prepareRSSHash(get, &response); err != nil || response[2] != AdminStatusIllegal {
		t.Fatal("GET permitted admin-ring overwrite")
	}
	a.Reset()
	if manager.rssKey != rssKey || manager.rssInit != 0 {
		t.Fatal("reset retained key")
	}
}

func TestRSSHashKeyWireByteOrder(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0x6000)}}
	manager, _ := NewQueueManager(m)
	manager.rssKey = [40]byte{}
	binary.LittleEndian.PutUint32(m.data[0x5000:], 10)
	for i, b := range rssKey {
		m.data[0x5008+39-i] = b
	}
	var req [AdminDescriptorSize]byte
	req[2], req[3], req[17] = 9, 4, 10
	binary.LittleEndian.PutUint32(req[4:], 48)
	binary.LittleEndian.PutUint32(req[8:], 0x5000)
	binary.LittleEndian.PutUint32(req[24:], 2)
	var resp [AdminCompletionSize]byte
	commit, _, err := manager.prepareRSSHash(req[:], &resp)
	if err != nil || resp[2] != 0 || commit == nil {
		t.Fatal("set key failed")
	}
	commit()
	tuple := []byte{66, 9, 149, 187, 161, 142, 100, 80, 0x0a, 0xea, 0x06, 0xe6}
	if got := rssHashWithKey(tuple, &manager.rssKey); got != 0x51ccc178 {
		t.Fatalf("wire key hash %08x", got)
	}
	clear(m.data[0x5000:0x5030])
	req[2] = 8
	if _, _, err := manager.prepareRSSHash(req[:], &resp); err != nil || resp[2] != 0 {
		t.Fatal("get key failed")
	}
	for i, b := range rssKey {
		if m.data[0x5008+39-i] != b {
			t.Fatal("wire key byte order")
		}
	}
}

func TestRSSInputAdminRollbackAndValidation(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0x9000)}}
	d, _ := NewAdminDevice([6]byte{2, 0, 0, 0, 0, 7})
	a, _ := NewAdminQueue(m, d, 8, 0x1000, 0x2000)
	manager, _ := a.EnableQueues()
	get := m.data[0x1000:0x1040]
	get[2], get[3], get[17] = 8, 5, 18
	binary.LittleEndian.PutUint32(get[4:], 256)
	binary.LittleEndian.PutUint32(get[8:], 0x5000)
	if err := a.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	if n, err := a.Process(1); n != 1 || err != nil || binary.LittleEndian.Uint16(m.data[0x2008:]) != 6 || binary.LittleEndian.Uint16(m.data[0x5004:]) != 0x3c {
		t.Fatalf("GET input: %d %v", n, err)
	}
	set := m.data[0x1040:0x1080]
	copy(set, get)
	set[2] = 9
	binary.LittleEndian.PutUint16(set[22:], 6)
	binary.LittleEndian.PutUint16(m.data[0x5044:], 8) // UDP4 source address only.
	if err := a.Doorbell(2); err != nil {
		t.Fatal(err)
	}
	m.failAt = 0x2043
	if n, err := a.Process(1); n != 0 || !errors.Is(err, errDMA) || manager.rssFields[1] != 0x3c || manager.rssSort != 0 {
		t.Fatal("failed completion committed input")
	}
	m.failAt = 0
	if n, err := a.Process(1); n != 1 || err != nil || manager.rssFields[1] != 8 || manager.rssSort != 6 {
		t.Fatalf("SET input: %d %v", n, err)
	}
	bad := m.data[0x1080:0x10c0]
	copy(bad, set)
	binary.LittleEndian.PutUint16(m.data[0x5044:], 1) // Ethernet field unsupported for UDP4.
	if err := a.Doorbell(3); err != nil {
		t.Fatal(err)
	}
	if n, err := a.Process(1); n != 1 || err != nil || m.data[0x2082] != AdminStatusIllegal || manager.rssFields[1] != 8 {
		t.Fatal("invalid input accepted")
	}
	binary.LittleEndian.PutUint32(get[8:], 0x1000)
	var response [AdminCompletionSize]byte
	if _, _, err := manager.prepareRSSInput(get, &response); err != nil || response[2] != AdminStatusIllegal {
		t.Fatal("GET permitted admin-ring overwrite")
	}
	a.Reset()
	if manager.rssFields != rssSupportedFields || manager.rssSort != 0 {
		t.Fatal("reset retained input configuration")
	}
}

func TestRSSInputFieldsSortingAndExtensions(t *testing.T) {
	p := validIPv4UDP()
	fields := rssSupportedFields
	fields[1] = 8
	if got, want := rssPacketHashConfigured(p, &rssKey, &fields, 0), rssHash(p[26:30]); got != want {
		t.Fatalf("source-only: %08x != %08x", got, want)
	}
	reverse := append([]byte(nil), p...)
	copy(reverse[26:30], p[30:34])
	copy(reverse[30:34], p[26:30])
	copy(reverse[34:36], p[36:38])
	copy(reverse[36:38], p[34:36])
	fields[1] = 0x3c
	if a, b := rssPacketHashConfigured(p, &rssKey, &fields, 6), rssPacketHashConfigured(reverse, &rssKey, &fields, 6); a != b {
		t.Fatalf("sorting differs: %08x != %08x", a, b)
	}
	fields[1] = 0
	if got := rssPacketHashConfigured(p, &rssKey, &fields, 0); got != 0 {
		t.Fatal("empty field selection hashes data")
	}
	fragment := append([]byte(nil), p...)
	fragment[20] = 0x20
	if got, want := rssPacketHashConfigured(fragment, &rssKey, &fields, 0), rssHash(fragment[26:34]); got != want {
		t.Fatal("IPv4 fragment classification")
	}
	v6 := validIPv6UDP()
	ext := append(append([]byte(nil), v6[:54]...), append([]byte{17, 0, 0, 0, 0, 0, 0, 0}, v6[54:]...)...)
	ext[20] = 0
	binary.BigEndian.PutUint16(ext[18:], 21)
	if got, want := rssPacketHashConfigured(ext, &rssKey, &fields, 0), rssHash(ext[22:54]); got != want {
		t.Fatal("IPv6 extension classification")
	}
	// A TCP extension uses its own field selection, including ports.
	ext[54] = 6
	fields[8] = 8 | 32
	wantTuple := append(append([]byte(nil), ext[22:38]...), ext[62:64]...)
	if got, want := rssPacketHashConfigured(ext, &rssKey, &fields, 0), rssHash(wantTuple); got != want {
		t.Fatal("TCPv6 extension fields")
	}
	nonIP := make([]byte, 14)
	copy(nonIP[:12], []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12})
	if got, want := rssPacketHashConfigured(nonIP, &rssKey, &fields, 0), rssHash([]byte{7, 8, 9, 10, 11, 12, 1, 2, 3, 4, 5, 6}); got != want {
		t.Fatal("non-IP fields")
	}
	ext[55] = 255
	if got := rssPacketHashConfigured(ext, &rssKey, &fields, 0); got != 0 {
		t.Fatal("truncated extension accepted")
	}
}

func TestRSSRoutesCompletionToSelectedQueue(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0xc000)}}
	irq := &interruptCapture{}
	r, _ := NewRegisters(m, [6]byte{2, 0, 0, 0, 0, 7}, irq)
	r.queues, _ = NewQueueManager(m)
	for i := 0; i < 2; i++ {
		sq, cq, buffer := uint64(0x1000+i*0x2000), uint64(0x2000+i*0x2000), uint32(0x7000+i*0x1000)
		io, err := NewIOQueue(m, 2, sq, cq, 16, uint16(i), false)
		if err != nil {
			t.Fatal(err)
		}
		io.rxOffloads = 15
		desc := m.data[sq : sq+16]
		desc[3] = 0x1d
		binary.LittleEndian.PutUint16(desc[:2], 2048)
		binary.LittleEndian.PutUint32(desc[8:], buffer)
		if err := io.Doorbell(1); err != nil {
			t.Fatal(err)
		}
		r.queues.cq[i] = &completionQueue{owner: i, config: QueueConfig{Vector: uint32(i + 1), Interrupt: true}}
		r.queues.sq[i] = &submissionQueue{queue: io, config: QueueConfig{CompletionID: uint16(i)}}
	}
	r.syncCQs()
	packet := validIPv4UDP()
	hash := rssPacketHash(packet)
	r.queues.rssConfigured = true
	r.queues.rssTable[hash&(rssEntries-1)] = 1
	m.failAt = 0x4003
	id, accepted, err := r.ReceiveAuto(packet)
	if id != 1 || !accepted || !errors.Is(err, errDMA) {
		t.Fatalf("RX %d %v %v", id, accepted, err)
	}
	m.failAt = 0
	if err := r.RetryIO(id); err != nil {
		t.Fatal(err)
	}
	if string(m.data[0x8000:0x8000+len(packet)]) != string(packet) || binary.LittleEndian.Uint32(m.data[0x4008:]) != hash {
		t.Fatal("RSS packet or hash mismatch")
	}
	if m.data[0x2003] != 0 {
		t.Fatal("packet delivered to wrong queue")
	}
	r.queues.sq[1] = nil
	if _, ok, err := r.ReceiveAuto(packet); ok || !errors.Is(err, ErrNoReceiveBuffer) {
		t.Fatal("stale table fell back to another queue")
	}
}

func FuzzRSSPacketHash(f *testing.F) {
	f.Add(validIPv4UDP())
	f.Add(validIPv6UDP())
	f.Add([]byte{0, 1, 2})
	f.Fuzz(func(t *testing.T, packet []byte) {
		if len(packet) > 65535 {
			return
		}
		a, b := rssPacketHash(packet), rssPacketHash(packet)
		fields := rssSupportedFields
		fields[1] = 8
		_ = rssPacketHashConfigured(packet, &rssKey, &fields, 6)
		if a != b {
			t.Fatal("RSS hash is not deterministic")
		}
	})
}
