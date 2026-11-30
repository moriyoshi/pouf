// SPDX-License-Identifier: MIT OR Apache-2.0

package ena

import (
	"encoding/binary"
	"errors"
	"net"
	"testing"
)

func validIPv4UDP() []byte {
	p := ipv4UDPPacket()
	binary.BigEndian.PutUint16(p[12:], 0x0800)
	binary.BigEndian.PutUint16(p[24:], 0xf6c8)
	binary.BigEndian.PutUint16(p[40:], 0x1cfe)
	return p
}

func validIPv6UDP() []byte {
	p := make([]byte, 14+40+8+5)
	binary.BigEndian.PutUint16(p[12:], 0x86dd)
	p[14], p[20], p[21] = 0x60, 17, 64
	binary.BigEndian.PutUint16(p[18:], 13)
	copy(p[22:38], net.ParseIP("2001:db8::1").To16())
	copy(p[38:54], net.ParseIP("2001:db8::2").To16())
	binary.BigEndian.PutUint16(p[54:], 1234)
	binary.BigEndian.PutUint16(p[56:], 5678)
	binary.BigEndian.PutUint16(p[58:], 13)
	binary.BigEndian.PutUint16(p[60:], 0x458d)
	copy(p[62:], "hello")
	return p
}

func validIPv4TCP() []byte {
	p := make([]byte, 59)
	binary.BigEndian.PutUint16(p[12:], 0x0800)
	p[14], p[22], p[23] = 0x45, 64, 6
	binary.BigEndian.PutUint16(p[16:], 45)
	binary.BigEndian.PutUint16(p[24:], 0xf6c7)
	copy(p[26:34], []byte{192, 0, 2, 1, 192, 0, 2, 2})
	binary.BigEndian.PutUint16(p[34:], 1234)
	binary.BigEndian.PutUint16(p[36:], 80)
	binary.BigEndian.PutUint32(p[38:], 1)
	p[46], p[47] = 0x50, 0x10
	binary.BigEndian.PutUint16(p[48:], 4096)
	binary.BigEndian.PutUint16(p[50:], 0xd2d6)
	copy(p[54:], "hello")
	return p
}

func TestReceiveChecksumStatus(t *testing.T) {
	const ipv4 = uint32(8 | 13<<8)
	const ipv6 = uint32(11 | 13<<8)
	const checked = uint32(1 << 16)
	type check struct {
		name          string
		packet        []byte
		enabled, want uint32
	}
	var tests []check
	good := validIPv4UDP()
	badIP := append([]byte(nil), good...)
	badIP[22]--
	badUDP := append([]byte(nil), good...)
	badUDP[46] ^= 1
	zeroUDP := append([]byte(nil), good...)
	binary.BigEndian.PutUint16(zeroUDP[40:], 0)
	fragment := append([]byte(nil), good...)
	binary.BigEndian.PutUint16(fragment[20:], 0x2000)
	binary.BigEndian.PutUint16(fragment[24:], 0)
	binary.BigEndian.PutUint16(fragment[24:], checksumFold(checksumWords(0, fragment[14:34])))
	shortUDP := append([]byte(nil), good...)
	binary.BigEndian.PutUint16(shortUDP[38:], 100)
	v6 := validIPv6UDP()
	v6Bad := append([]byte(nil), v6...)
	v6Bad[66] ^= 1
	v6Zero := append([]byte(nil), v6...)
	binary.BigEndian.PutUint16(v6Zero[60:], 0)
	v6Ext := append([]byte(nil), v6...)
	v6Ext[20] = 0
	hop := append(append([]byte(nil), v6[:54]...), []byte{17, 0, 0, 0, 0, 0, 0, 0}...)
	hop = append(hop, v6[54:]...)
	hop[20] = 0
	binary.BigEndian.PutUint16(hop[18:], uint16(len(hop)-54))
	hopBad := append([]byte(nil), hop...)
	hopBad[len(hopBad)-1] ^= 1
	malformedHop := append([]byte(nil), hop...)
	malformedHop[55] = 10
	fragmentV6 := append([]byte(nil), hop...)
	fragmentV6[20] = 44
	activeRoute := append([]byte(nil), hop...)
	activeRoute[20], activeRoute[57] = 43, 1
	homeAddress := append([]byte(nil), hop...)
	homeAddress[20], homeAddress[56], homeAddress[57] = 60, 0xc9, 0
	chained := append(append([]byte(nil), hop[:62]...), []byte{17, 0, 0, 0, 0, 0, 0, 0}...)
	chained[54] = 60
	chained = append(chained, hop[62:]...)
	binary.BigEndian.PutUint16(chained[18:], uint16(len(chained)-54))
	lateHop := append([]byte(nil), chained...)
	lateHop[20], lateHop[54] = 60, 0
	twoTags := append(append([]byte(nil), hop[:12]...), []byte{0x88, 0xa8, 0, 1, 0x81, 0x00, 0, 2, 0x86, 0xdd}...)
	twoTags = append(twoTags, hop[14:]...)
	withOptions := func(options []byte) []byte {
		p := append(append([]byte(nil), good[:34]...), options...)
		p = append(p, good[34:]...)
		p[14] += byte(len(options) / 4)
		binary.BigEndian.PutUint16(p[16:], uint16(len(p)-14))
		binary.BigEndian.PutUint16(p[24:], 0)
		binary.BigEndian.PutUint16(p[24:], checksumFold(checksumWords(0, p[14:34+len(options)])))
		return p
	}
	safeOptions := withOptions([]byte{1, 1, 0, 0})
	sourceRoute := withOptions([]byte{0x83, 3, 4, 0})
	malformedOptions := withOptions([]byte{0x44, 8, 0, 0})
	tcp := validIPv4TCP()
	tcpBad := append([]byte(nil), tcp...)
	tcpBad[58] ^= 1
	vlan := append(append([]byte(nil), good[:12]...), []byte{0x81, 0x00, 0, 1, 0x08, 0x00}...)
	vlan = append(vlan, good[14:]...)
	tests = append(tests,
		check{"ipv4", good, 7, ipv4 | checked},
		check{"bad IPv4", badIP, 7, ipv4 | checked | 1<<13},
		check{"bad UDP", badUDP, 7, ipv4 | checked | 1<<14},
		check{"IPv4 zero UDP", zeroUDP, 7, ipv4},
		check{"fragment", fragment, 7, 8 | 1<<15},
		check{"truncated UDP", shortUDP, 7, ipv4},
		check{"IPv6", v6, 7, ipv6 | checked},
		check{"bad IPv6 UDP", v6Bad, 7, ipv6 | checked | 1<<14},
		check{"IPv6 zero UDP", v6Zero, 7, ipv6 | checked | 1<<14},
		check{"IPv6 extension", v6Ext, 7, 11},
		check{"IPv6 hop-by-hop UDP", hop, 7, ipv6 | checked},
		check{"IPv6 hop-by-hop bad UDP", hopBad, 7, ipv6 | checked | 1<<14},
		check{"malformed IPv6 extension", malformedHop, 7, 11},
		check{"IPv6 fragment", fragmentV6, 7, 11},
		check{"IPv6 active route", activeRoute, 7, 11},
		check{"IPv6 home address", homeAddress, 7, 11},
		check{"IPv6 chained extensions", chained, 7, ipv6 | checked},
		check{"misplaced hop-by-hop", lateHop, 7, 11},
		check{"double VLAN IPv6 extension", twoTags, 7, ipv6 | checked | 2<<5},
		check{"safe IPv4 options", safeOptions, 7, ipv4 | checked},
		check{"IPv4 source route", sourceRoute, 7, 8},
		check{"malformed IPv4 options", malformedOptions, 7, 8},
		check{"IPv4 TCP", tcp, 7, 8 | 12<<8 | checked},
		check{"bad IPv4 TCP", tcpBad, 7, 8 | 12<<8 | checked | 1<<14},
		check{"VLAN IPv4 UDP", vlan, 7, ipv4 | checked | 1<<5},
		check{"disabled", good, 0, 0},
		check{"unchecked IPv4", good, 2, ipv4 | checked | 1<<13},
	)
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := receiveChecksumStatus(test.packet, test.enabled); got != test.want {
				t.Fatalf("got %08x want %08x", got, test.want)
			}
		})
	}
}

func TestReceiveChecksumCompletionRetry(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0x6000)}}
	q, err := NewIOQueue(m, 2, 0x1000, 0x2000, 16, 3, false)
	if err != nil {
		t.Fatal(err)
	}
	q.rxOffloads = 7
	desc := m.data[0x1000:0x1010]
	desc[3] = 0x1d
	binary.LittleEndian.PutUint16(desc[:2], 2048)
	binary.LittleEndian.PutUint32(desc[8:], 0x4000)
	if err := q.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	p := validIPv4UDP()
	m.failAt = 0x2003
	if err := q.Receive(p); !errors.Is(err, errDMA) || q.pending == nil {
		t.Fatalf("completion fault %v", err)
	}
	p[46] ^= 1
	m.failAt = 0
	if err := q.Flush(); err != nil {
		t.Fatal(err)
	}
	status := binary.LittleEndian.Uint32(m.data[0x2000:])
	if status&0x1ffff != 8|13<<8|1<<16 {
		t.Fatalf("checksum completion %08x", status)
	}
}

func TestReceiveIPv6ExtensionCompletion(t *testing.T) {
	base := validIPv6UDP()
	packet := append(append([]byte(nil), base[:54]...), []byte{17, 0, 0, 0, 0, 0, 0, 0}...)
	packet = append(packet, base[54:]...)
	packet[20] = 0
	binary.BigEndian.PutUint16(packet[18:], uint16(len(packet)-54))
	for _, corrupt := range []bool{false, true} {
		m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0x6000)}}
		q, err := NewIOQueue(m, 2, 0x1000, 0x2000, 16, 3, false)
		if err != nil {
			t.Fatal(err)
		}
		q.rxOffloads = 7
		desc := m.data[0x1000:0x1010]
		desc[3] = 0x1d
		binary.LittleEndian.PutUint16(desc[:2], 2048)
		binary.LittleEndian.PutUint32(desc[8:], 0x4000)
		if err := q.Doorbell(1); err != nil {
			t.Fatal(err)
		}
		p := append([]byte(nil), packet...)
		if corrupt {
			p[len(p)-1] ^= 1
		}
		if err := q.Receive(p); err != nil {
			t.Fatal(err)
		}
		status := binary.LittleEndian.Uint32(m.data[0x2000:]) & 0x1ffff
		want := uint32(11 | 13<<8 | 1<<16)
		if corrupt {
			want |= 1 << 14
		}
		if status != want {
			t.Fatalf("corrupt=%v: completion %08x, want %08x", corrupt, status, want)
		}
	}
}

func FuzzReceiveChecksumStatus(f *testing.F) {
	f.Add(validIPv4UDP(), uint8(7))
	f.Add(validIPv6UDP(), uint8(7))
	base := validIPv6UDP()
	ext := append(append([]byte(nil), base[:54]...), []byte{17, 0, 0, 0, 0, 0, 0, 0}...)
	ext = append(ext, base[54:]...)
	ext[20] = 0
	binary.BigEndian.PutUint16(ext[18:], uint16(len(ext)-54))
	f.Add(ext, uint8(7))
	f.Add([]byte{0, 1, 2}, uint8(0))
	f.Fuzz(func(t *testing.T, packet []byte, enabled uint8) {
		if len(packet) > 65535 {
			return
		}
		status := receiveChecksumStatus(packet, uint32(enabled)&7)
		if status&(1<<14) != 0 && status&(1<<16) == 0 {
			t.Fatal("L4 error without validation")
		}
		if status&(1<<13) != 0 && status&31 != 8 {
			t.Fatal("IPv4 error on non-IPv4 packet")
		}
		if status&(1<<16) != 0 && status>>8&31 != 12 && status>>8&31 != 13 {
			t.Fatal("checked unknown transport")
		}
	})
}
