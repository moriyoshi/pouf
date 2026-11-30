// SPDX-License-Identifier: MIT OR Apache-2.0

package gvnic

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestGQIMTUAdminRollbackAndLimits(t *testing.T) {
	mem := &adminMemory{memory: memory{bytes: make([]byte, 0x9000)}}
	a, _ := NewAdminQueue(mem, 16, 0x1000)
	m, _ := a.EnableGQI(3)
	if m.frameLimit() != 9022 {
		t.Fatal("bad default MTU")
	}
	cmd := mem.bytes[0x1000:0x1040]
	binary.BigEndian.PutUint32(cmd, 11)
	binary.BigEndian.PutUint32(cmd[8:], 1)
	binary.BigEndian.PutUint64(cmd[16:], 2000)
	if err := a.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	mem.failAddr = 0x1004
	if n, err := a.Process(1); n != 0 || !errors.Is(err, fault) || m.mtu != DefaultMTU {
		t.Fatal("failed MTU status committed")
	}
	mem.failAddr = 0
	if n, err := a.Process(1); n != 1 || err != nil || m.frameLimit() != 2022 {
		t.Fatal("jumbo MTU rejected")
	}
	bad := mem.bytes[0x1040:0x1080]
	copy(bad, cmd)
	binary.BigEndian.PutUint64(bad[16:], MaxMTU+1)
	if err := a.Doorbell(2); err != nil {
		t.Fatal(err)
	}
	if n, err := a.Process(1); n != 1 || err != nil || binary.BigEndian.Uint32(bad[4:]) != StatusInvalid || m.mtu != 2000 {
		t.Fatal("invalid MTU accepted")
	}
	m.rx[0].queue = &GQIRxQueue{pending: &rxPending{}}
	binary.BigEndian.PutUint64(bad[16:], 1400)
	if status, _, _, _ := m.prepare(bad); status != StatusPrecondition || m.mtu != 2000 {
		t.Fatal("changed MTU with pending receive")
	}
	a.Reset()
	if m.mtu != DefaultMTU {
		t.Fatal("reset retained MTU")
	}
}

func TestGQILinkSpeedAdminDMA(t *testing.T) {
	mem := &adminMemory{memory: memory{bytes: make([]byte, 0x9000)}}
	a, _ := NewAdminQueue(mem, 3, 0x1000)
	m, _ := a.EnableGQI(3)
	cmd := mem.bytes[0x1000:0x1040]
	binary.BigEndian.PutUint32(cmd, 13)
	binary.BigEndian.PutUint64(cmd[8:], 0x5000)
	if err := a.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	mem.failAddr = 0x5000
	if n, err := a.Process(1); n != 0 || !errors.Is(err, fault) {
		t.Fatal("link-speed DMA fault was not retriable")
	}
	mem.failAddr = 0
	if n, err := a.Process(1); n != 1 || err != nil || binary.BigEndian.Uint64(mem.bytes[0x5000:]) != 10000 {
		t.Fatal("link speed response")
	}
	binary.BigEndian.PutUint64(cmd[8:], 0x1000)
	if status, _, _, _ := m.prepare(cmd); status != StatusInvalid {
		t.Fatal("link speed allowed admin-ring overwrite")
	}
}

func TestGQIJumboDiscoveryAndShortBuffer(t *testing.T) {
	mem := &adminMemory{memory: memory{bytes: make([]byte, 0x9000)}}
	a, _ := NewAdminQueue(mem, 16, 0x1000)
	if err := a.EnableDiscovery([6]byte{2, 0, 0, 0, 0, 9}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.EnableGQI(3); err != nil {
		t.Fatal(err)
	}
	for i, length := range []uint32{40, 68, 80} {
		cmd := mem.bytes[0x1000+i*64 : 0x1040+i*64]
		binary.BigEndian.PutUint32(cmd, 1)
		binary.BigEndian.PutUint64(cmd[8:], uint64(0x5000+i*0x100))
		binary.BigEndian.PutUint32(cmd[16:], 1)
		binary.BigEndian.PutUint32(cmd[20:], length)
		if err := a.Doorbell(uint32(i + 1)); err != nil {
			t.Fatal(err)
		}
		if n, err := a.Process(1); n != 1 || err != nil || binary.BigEndian.Uint32(cmd[4:]) != StatusPassed {
			t.Fatalf("description: %d %v", n, err)
		}
		out := mem.bytes[0x5000+i*0x100:]
		if binary.BigEndian.Uint16(out[32:]) != uint16(length) {
			t.Fatal("wrong description length")
		}
		if i == 0 && binary.BigEndian.Uint16(out[30:]) != 0 {
			t.Fatal("short response contains options")
		}
		if i > 0 && (binary.BigEndian.Uint16(out[30:]) != uint16(i+1) || binary.BigEndian.Uint16(out[52:]) != 8 || binary.BigEndian.Uint16(out[64:]) != MaxMTU || binary.BigEndian.Uint32(out[48:]) != 4) {
			t.Fatal("jumbo option missing")
		}
		if i == 2 && (binary.BigEndian.Uint16(out[68:]) != 2 || binary.BigEndian.Uint16(out[70:]) != 4) {
			t.Fatal("raw addressing option missing")
		}
	}
}

func TestGQIMaxMTUReceiveAcrossPages(t *testing.T) {
	mem := &adminMemory{memory: memory{bytes: make([]byte, 0x10000)}}
	a, _ := NewAdminQueue(mem, 16, 0x1000)
	m, _ := a.EnableGQI(3)
	for i := 0; i < 5; i++ {
		binary.BigEndian.PutUint64(mem.bytes[0x3000+i*8:], uint64(0x8000+i*PageSize))
		binary.BigEndian.PutUint64(mem.bytes[0x5000+i*8:], uint64(i*PageSize))
	}
	if err := a.pages.Register(mem, 1, 5, 0x3000); err != nil {
		t.Fatal(err)
	}
	q, err := NewGQIRxQueue(mem, a.pages, 1, 0x4000, 0x5000, 8, 2048)
	if err != nil {
		t.Fatal(err)
	}
	m.rx[0].queue = q
	if err := q.Doorbell(5); err != nil {
		t.Fatal(err)
	}
	if ok, err := m.Receive(make([]byte, MaxMTU+ethernetOverhead+1)); !ok || err != nil || m.rx[0].oversizeDrops != 1 || q.head != 0 {
		t.Fatal("over-MTU packet not dropped")
	}
	packet := make([]byte, MaxMTU+ethernetOverhead)
	for i := range packet {
		packet[i] = byte(i)
	}
	if ok, err := m.Receive(packet); !ok || err != nil {
		t.Fatalf("max MTU: %v %v", ok, err)
	}
	if q.head != 5 {
		t.Fatalf("expected five descriptors, got %d", q.head)
	}
	var output []byte
	for i := 0; i < 5; i++ {
		desc := mem.bytes[0x4000+i*64:]
		length := int(binary.BigEndian.Uint16(desc[60:]))
		flags := binary.BigEndian.Uint16(desc[62:])
		if i < 4 && flags&0x2000 == 0 || i == 4 && flags&0x2000 != 0 {
			t.Fatalf("bad continuation on %d", i)
		}
		output = append(output, mem.bytes[0x8000+i*PageSize:0x8000+i*PageSize+length]...)
	}
	if len(output) != len(packet)+2 || string(output[2:]) != string(packet) {
		t.Fatal("maximum MTU packet mismatch")
	}
}

func TestGQIMaxMTUTransmitAcrossPages(t *testing.T) {
	mem := &adminMemory{memory: memory{bytes: make([]byte, 0x10000)}}
	a, _ := NewAdminQueue(mem, 16, 0x1000)
	m, _ := a.EnableGQI(3)
	for i := 0; i < 3; i++ {
		binary.BigEndian.PutUint64(mem.bytes[0x3000+i*8:], uint64(0x8000+i*PageSize))
	}
	if err := a.pages.Register(mem, 1, 3, 0x3000); err != nil {
		t.Fatal(err)
	}
	q, err := NewGQITxQueue(mem, a.pages, 1, 0x4000, 0x5000, 4)
	if err != nil {
		t.Fatal(err)
	}
	m.tx[0].queue = q
	frame := make([]byte, MaxMTU+ethernetOverhead)
	for i := range frame {
		frame[i] = byte(i)
	}
	copy(mem.bytes[0x8000:], frame)
	for i, segment := range []struct {
		offset uint64
		length uint16
	}{{0, 4000}, {4000, 4000}, {8000, 1022}} {
		desc := mem.bytes[0x4000+i*16 : 0x4010+i*16]
		if i == 0 {
			desc[3] = 3
			binary.BigEndian.PutUint16(desc[4:], uint16(len(frame)))
		} else {
			desc[0] = 0x20
		}
		binary.BigEndian.PutUint16(desc[6:], segment.length)
		binary.BigEndian.PutUint64(desc[8:], segment.offset)
	}
	if err := q.Doorbell(3); err != nil {
		t.Fatal(err)
	}
	sender := &txCapture{}
	if err := m.PumpTX(sender); err != nil {
		t.Fatal(err)
	}
	if len(sender.frames) != 1 || string(sender.frames[0]) != string(frame) || binary.BigEndian.Uint32(mem.bytes[0x5000:]) != 3 {
		t.Fatal("maximum MTU transmit mismatch")
	}
}

func TestGQIMTULimitedByPageBudget(t *testing.T) {
	mem := &adminMemory{memory: memory{bytes: make([]byte, 0x8000)}}
	a, _ := NewAdminQueue(mem, 3, 0x1000)
	m, _ := a.EnableGQI(3)
	if m.frameLimit() != 1522 {
		t.Fatal("small page budget advertised jumbo")
	}
	var cmd [64]byte
	binary.BigEndian.PutUint32(cmd[:], 11)
	binary.BigEndian.PutUint32(cmd[8:], 1)
	binary.BigEndian.PutUint64(cmd[16:], 9000)
	if status, _, _, _ := m.prepare(cmd[:]); status != StatusInvalid {
		t.Fatal("jumbo allowed without TX page capacity")
	}
}

func TestGQIDiscoveryRingAndJumboPageBudget(t *testing.T) {
	for _, tc := range []struct{ pages, tx, rx, mtu uint32 }{
		{3, 1, 2, 1500}, {8, 6, 2, 1500}, {10, 8, 2, 1500},
		{11, 3, 8, MaxMTU}, {24, 16, 8, MaxMTU}, {272, 16, 256, MaxMTU},
	} {
		mem := &adminMemory{memory: memory{bytes: make([]byte, 0x2000)}}
		a, err := NewAdminQueue(mem, tc.pages, 0x1000)
		if err != nil {
			t.Fatal(err)
		}
		if err := a.EnableDiscovery([6]byte{2, 0, 0, 0, 0, 9}); err != nil {
			t.Fatal(err)
		}
		m, err := a.EnableGQI(3)
		if err != nil {
			t.Fatal(err)
		}
		desc := a.deviceDescription()
		tx, rx := uint32(binary.BigEndian.Uint16(desc[20:22])), uint32(binary.BigEndian.Uint16(desc[22:24]))
		ring, options := uint32(binary.BigEndian.Uint16(desc[12:14])), binary.BigEndian.Uint16(desc[30:32])
		if tx != tc.tx || rx != tc.rx || ring != rx || m.maximumMTU() != tc.mtu || (options == 3) != (tc.mtu == MaxMTU) {
			t.Fatalf("pages=%d tx=%d rx=%d ring=%d mtu=%d options=%d", tc.pages, tx, rx, ring, m.maximumMTU(), options)
		}
	}
}
