// SPDX-License-Identifier: MIT OR Apache-2.0

package gvnic

import (
	"encoding/binary"
	"errors"
	"testing"
)

var testRSSKey = [rssKeySize]byte{
	0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2,
	0x41, 0x67, 0x25, 0x3d, 0x43, 0xa3, 0x8f, 0xb0,
	0xd0, 0xca, 0x2b, 0xcb, 0xae, 0x7b, 0x30, 0xb4,
	0x77, 0xcb, 0x2d, 0xa3, 0x80, 0x30, 0xf2, 0x0c,
	0x6a, 0x42, 0xb7, 0x3b, 0xbe, 0xac, 0x01, 0xfa,
}

func rssIPv4TCP() []byte {
	p := make([]byte, 54)
	binary.BigEndian.PutUint16(p[12:], 0x0800)
	p[14], p[23] = 0x45, 6
	binary.BigEndian.PutUint16(p[16:], 40)
	copy(p[26:], []byte{66, 9, 149, 187, 161, 142, 100, 80, 0x0a, 0xea, 0x06, 0xe6})
	p[46] = 0x50
	return p
}

func TestRSSToeplitzAndPacketTypes(t *testing.T) {
	cfg := &rssConfig{key: testRSSKey, types: 0x1ff}
	p := rssIPv4TCP()
	if got, flags := rssPacket(p, cfg); got != 0x51ccc178 || flags != 1<<7|1<<9 {
		t.Fatalf("IPv4 TCP hash %08x flags %x", got, flags)
	}
	cfg.types = 1
	if got, flags := rssPacket(p, cfg); got != toeplitz(&cfg.key, p[26:34]) || flags != 1<<7|1<<9 {
		t.Fatal("IPv4 address-only selection")
	}
	p[20] = 0x20
	if _, flags := rssPacket(p, cfg); flags != 1<<7|1<<6 {
		t.Fatal("fragment classification")
	}
	cfg.types = 0
	if hash, flags := rssPacket(p, cfg); hash != 0 || flags != 0 {
		t.Fatal("disabled hash type")
	}
}

func TestRSSAdminSnapshotAndRollback(t *testing.T) {
	mem := &adminMemory{memory: memory{bytes: make([]byte, 0xa000)}}
	a, _ := NewAdminQueue(mem, 6, 0x1000)
	m, _ := a.EnableGQI(5)
	copy(mem.bytes[0x5000:], testRSSKey[:])
	for i := 0; i < rssTableSize; i++ {
		binary.BigEndian.PutUint32(mem.bytes[0x6000+i*4:], uint32(i&1))
	}
	cmd := mem.bytes[0x1000:0x1040]
	binary.BigEndian.PutUint32(cmd, 10)
	binary.BigEndian.PutUint16(cmd[8:], 0x1ff)
	cmd[10] = 1
	binary.BigEndian.PutUint16(cmd[12:], rssKeySize)
	binary.BigEndian.PutUint16(cmd[14:], rssTableSize)
	binary.BigEndian.PutUint64(cmd[16:], 0x5000)
	binary.BigEndian.PutUint64(cmd[24:], 0x6000)
	if err := a.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	mem.failAddr = 0x1004
	if n, err := a.Process(1); n != 0 || !errors.Is(err, fault) || m.rss != nil {
		t.Fatal("RSS status fault committed state")
	}
	mem.failAddr = 0
	if n, err := a.Process(1); n != 1 || err != nil || m.rss == nil || m.rss.table[1] != 1 || m.rss.key != testRSSKey {
		t.Fatal("RSS setup failed")
	}
	mem.bytes[0x5000] ^= 0xff
	binary.BigEndian.PutUint32(mem.bytes[0x6004:], 0)
	if m.rss.key != testRSSKey || m.rss.table[1] != 1 {
		t.Fatal("RSS buffers were not snapshotted")
	}
	bad := mem.bytes[0x1040:0x1080]
	copy(bad, cmd)
	binary.BigEndian.PutUint32(mem.bytes[0x6000:], 2)
	if err := a.Doorbell(2); err != nil {
		t.Fatal(err)
	}
	if n, err := a.Process(1); n != 1 || err != nil || binary.BigEndian.Uint32(bad[4:]) != StatusInvalid || m.rss.table[1] != 1 {
		t.Fatal("invalid RSS queue accepted")
	}
	binary.BigEndian.PutUint64(bad[16:], 0x1000)
	if status, _, _, _ := m.prepareRSS(bad); status != StatusInvalid {
		t.Fatal("RSS key overlapped admin queue")
	}
	a.Reset()
	if m.rss != nil {
		t.Fatal("reset retained RSS configuration")
	}
}

func TestRSSReceiveCompletionAndRetry(t *testing.T) {
	mem := &adminMemory{memory: memory{bytes: make([]byte, 0xb000)}}
	pages, _ := NewPageLists(2)
	binary.BigEndian.PutUint64(mem.bytes[0x5000:], 0x6000)
	binary.BigEndian.PutUint64(mem.bytes[0x5008:], 0x8000)
	for i := 0; i < 2; i++ {
		if err := pages.Register(mem, uint32(i+1), 1, uint64(0x5000+i*8)); err != nil {
			t.Fatal(err)
		}
	}
	m := &GQIManager{mem: mem, pages: pages, vectors: 5, rss: &rssConfig{key: testRSSKey, types: 0x1ff}}
	for i := range m.rss.table {
		m.rss.table[i] = 1
	}
	for i := 0; i < 2; i++ {
		q, err := NewGQIRxQueue(mem, pages, uint32(i+1), uint64(0x1000+i*0x2000), uint64(0x2000+i*0x2000), 2, 2048)
		if err != nil {
			t.Fatal(err)
		}
		if err := q.Doorbell(1); err != nil {
			t.Fatal(err)
		}
		m.rx[i].queue = q
	}
	mem.failAddr = 0x303c
	if ok, err := m.Receive(rssIPv4TCP()); !ok || !errors.Is(err, fault) {
		t.Fatalf("receive: %v %v", ok, err)
	}
	m.rss.key = [rssKeySize]byte{} // already accepted metadata must not change
	mem.failAddr = 0
	if err := m.RetryRX(); err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint32(mem.bytes[0x3030:]) != 0x51ccc178 || binary.BigEndian.Uint16(mem.bytes[0x303e:]) != 1|1<<7|1<<9 {
		t.Fatal("RSS completion metadata mismatch")
	}
	if mem.bytes[0x103f] != 0 {
		t.Fatal("RSS frame reached wrong queue")
	}
}

func FuzzRSSPacket(f *testing.F) {
	f.Add(rssIPv4TCP(), uint16(0x1ff))
	f.Add([]byte{0, 1, 2}, uint16(0))
	f.Fuzz(func(t *testing.T, packet []byte, types uint16) {
		if len(packet) > 65535 {
			return
		}
		cfg := &rssConfig{key: testRSSKey, types: types & 0x1ff}
		a, b := rssPacket(packet, cfg)
		c, d := rssPacket(packet, cfg)
		if a != c || b != d {
			t.Fatal("non-deterministic RSS hash")
		}
	})
}

func TestRSSUDPAndIPv6Extensions(t *testing.T) {
	cfg := &rssConfig{key: testRSSKey, types: 1<<6 | 1<<8 | 1<<3}
	v4 := make([]byte, 42)
	binary.BigEndian.PutUint16(v4[12:], 0x0800)
	v4[14], v4[23] = 0x45, 17
	binary.BigEndian.PutUint16(v4[16:], 28)
	copy(v4[26:38], []byte{192, 0, 2, 1, 192, 0, 2, 2, 0x12, 0x34, 0x56, 0x78})
	binary.BigEndian.PutUint16(v4[38:], 8)
	if got, flags := rssPacket(v4, cfg); got != toeplitz(&cfg.key, v4[26:38]) || flags != 1<<7|1<<10 {
		t.Fatal("IPv4 UDP RSS")
	}
	v6 := make([]byte, 14+40+8+8)
	binary.BigEndian.PutUint16(v6[12:], 0x86dd)
	v6[14], v6[20] = 0x60, 0
	binary.BigEndian.PutUint16(v6[18:], 16)
	for i := 22; i < 54; i++ {
		v6[i] = byte(i)
	}
	v6[54] = 17
	copy(v6[62:66], []byte{1, 2, 3, 4})
	binary.BigEndian.PutUint16(v6[66:], 8)
	tuple := append(append([]byte(nil), v6[22:54]...), v6[62:66]...)
	if got, flags := rssPacket(v6, cfg); got != toeplitz(&cfg.key, tuple) || flags != 1<<8|1<<10 {
		t.Fatal("IPv6 extension UDP RSS")
	}
	v6[20], v6[54] = 44, 17
	if got, flags := rssPacket(v6, cfg); got != toeplitz(&cfg.key, v6[22:54]) || flags != 1<<8|1<<6 {
		t.Fatal("IPv6 fragment RSS")
	}
	v6[20], v6[55] = 0, 255
	if got, flags := rssPacket(v6, cfg); got != 0 || flags != 0 {
		t.Fatal("truncated IPv6 extension accepted")
	}
}

func TestRSSMetadataOnlyOnFirstFragment(t *testing.T) {
	mem := &adminMemory{memory: memory{bytes: make([]byte, 0x8000)}}
	pages, _ := NewPageLists(1)
	binary.BigEndian.PutUint64(mem.bytes[0x3000:], 0x4000)
	if err := pages.Register(mem, 1, 1, 0x3000); err != nil {
		t.Fatal(err)
	}
	q, err := NewGQIRxQueue(mem, pages, 1, 0x1000, 0x2000, 4, 64)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		binary.BigEndian.PutUint64(mem.bytes[0x2000+i*8:], uint64(i*64))
	}
	if err := q.Doorbell(3); err != nil {
		t.Fatal(err)
	}
	if ok, err := q.receiveWithRSS(make([]byte, 150), 0x12345678, 1<<7|1<<9); !ok || err != nil {
		t.Fatalf("receive: %v %v", ok, err)
	}
	for i := 0; i < 3; i++ {
		desc := mem.bytes[0x1000+i*64:]
		hash, flags := binary.BigEndian.Uint32(desc[48:]), binary.BigEndian.Uint16(desc[62:])
		if i == 0 {
			if hash != 0x12345678 || flags&(1<<7|1<<9) != 1<<7|1<<9 {
				t.Fatal("first fragment lost RSS metadata")
			}
		} else if hash != 0 || flags&(1<<7|1<<9) != 0 {
			t.Fatal("later fragment repeated RSS metadata")
		}
	}
}
