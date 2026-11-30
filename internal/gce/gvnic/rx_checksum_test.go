// SPDX-License-Identifier: MIT OR Apache-2.0

package gvnic

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"
)

func checksumFixture(t *testing.T, raw string) []byte {
	t.Helper()
	b, err := hex.DecodeString(raw)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestReceiveChecksumKnownPackets(t *testing.T) {
	ipv4 := checksumFixture(t, "020000000007020000000001080045000021123400004011e494c0000201c000020204d2162e000d1cfe68656c6c6f")
	ipv6 := checksumFixture(t, "02000000000702000000000186dd60000000000d114020010db800000000000000000000000120010db800000000000000000000000204d2162e000d458d68656c6c6f")
	tcp := checksumFixture(t, "02000000000702000000000108004500002d123400004006e493c0000201c000020204d20050000000640000000050101000d273000068656c6c6f")
	vlan := checksumFixture(t, "02000000000702000000000181000064080045000021123400004011e494c0000201c000020204d2162e000d1cfe68656c6c6f")
	ext := checksumFixture(t, "02000000000702000000000186dd600000000015004020010db800000000000000000000000120010db8000000000000000000000002110000000000000004d2162e000d458d68656c6c6f")
	if got := receiveChecksum(vlan); got != 0x8441 {
		t.Fatalf("VLAN checksum %04x", got)
	}
	if got := receiveChecksum(ext); got != 0x7137 {
		t.Fatalf("IPv6 extension checksum %04x", got)
	}
	home := append(append(append([]byte(nil), ipv6[:54]...), []byte{17, 2, 0xc9, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}...), ipv6[54:]...)
	home[20] = 60
	binary.BigEndian.PutUint16(home[18:], 37)
	if got := receiveChecksum(home); got != 0 {
		t.Fatalf("home-address option marked verified: %04x", got)
	}
	sourceRoute := append(append(append([]byte(nil), ipv4[:34]...), []byte{0x83, 3, 4, 0}...), ipv4[34:]...)
	sourceRoute[14] = 0x46
	binary.BigEndian.PutUint16(sourceRoute[16:], 37)
	binary.BigEndian.PutUint16(sourceRoute[24:], 0)
	binary.BigEndian.PutUint16(sourceRoute[24:], checksumResult(checksumSum(0, sourceRoute[14:38])))
	if got := receiveChecksum(sourceRoute); got != 0 {
		t.Fatalf("source route marked verified: %04x", got)
	}
	routing := append([]byte(nil), ext...)
	routing[20] = 43
	if got := receiveChecksum(routing); got != 0x9c37 {
		t.Fatalf("completed routing checksum %04x", got)
	}
	auth := append(append(append([]byte(nil), ipv6[:54]...), []byte{17, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}...), ipv6[54:]...)
	auth[20] = 51
	binary.BigEndian.PutUint16(auth[18:], 25)
	if got := receiveChecksum(auth); got != 0xa43c {
		t.Fatalf("authentication header checksum %04x", got)
	}
	double := append(append(append([]byte(nil), vlan[:12]...), []byte{0x88, 0xa8, 0x00, 0x0a}...), vlan[12:]...)
	if got := receiveChecksum(double); got != 0x054c {
		t.Fatalf("double VLAN checksum %04x", got)
	}

	if got := receiveChecksum(tcp); got != 0x7bdc {
		t.Fatalf("IPv4 TCP checksum %04x", got)
	}
	if got := receiveChecksum(ipv4); got != 0x7bdd {
		t.Fatalf("IPv4 checksum %04x", got)
	}
	if got := receiveChecksum(ipv6); got != 0x712f {
		t.Fatalf("IPv6 checksum %04x", got)
	}
	for _, tt := range []struct {
		name   string
		packet []byte
		change func([]byte)
	}{
		{"bad TCP", tcp, func(b []byte) { b[len(b)-1] ^= 1 }},
		{"bad IPv4 header", ipv4, func(b []byte) { b[22] ^= 1 }},
		{"bad IPv4 UDP payload", ipv4, func(b []byte) { b[len(b)-1] ^= 1 }},
		{"missing IPv4 UDP checksum", ipv4, func(b []byte) { b[40], b[41] = 0, 0 }},
		{"fragment", ipv4, func(b []byte) { b[20] = 0x20 }},
		{"truncated IPv4", ipv4, func(b []byte) { b[16], b[17] = 0xff, 0xff }},
		{"bad IPv6 UDP", ipv6, func(b []byte) { b[len(b)-1] ^= 1 }},
		{"IPv6 truncated extension", ipv6, func(b []byte) { b[20] = 60 }},
		{"IPv6 short authentication header", auth, func(b []byte) { b[55] = 0 }},
		{"IPv6 fragment", ext, func(b []byte) { b[20] = 44 }},
		{"IPv6 active routing", ext, func(b []byte) { b[20], b[57] = 43, 1 }},
		{"IPv6 oversized extension", ext, func(b []byte) { b[55] = 255 }},
		{"IPv6 malformed option", ext, func(b []byte) { b[56], b[57] = 1, 7 }},
		{"IPv6 jumbo option", ext, func(b []byte) { b[56], b[57] = 0xc2, 4 }},
		{"IPv6 late hop-by-hop", ext, func(b []byte) { b[20], b[54] = 60, 0 }},
		{"bad VLAN packet", vlan, func(b []byte) { b[len(b)-1] ^= 1 }},
		{"IPv6 UDP checksum absent", ipv6, func(b []byte) { b[60], b[61] = 0, 0 }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b := append([]byte(nil), tt.packet...)
			tt.change(b)
			if c := receiveChecksum(b); c != 0 {
				t.Fatalf("invalid packet checksum %04x", c)
			}
		})
	}
	for i := 0; i < len(ipv4); i++ {
		_ = receiveChecksum(ipv4[:i])
	}
	for i := 0; i < len(ipv6); i++ {
		_ = receiveChecksum(ipv6[:i])
	}
	for i := 0; i < len(ext); i++ {
		_ = receiveChecksum(ext[:i])
	}
	for i := 0; i < len(vlan); i++ {
		_ = receiveChecksum(vlan[:i])
	}
}

func TestReceiveChecksumSnapshotAndFragmentPublication(t *testing.T) {
	frame := checksumFixture(t, "020000000007020000000001080045000021123400004011e494c0000201c000020204d2162e000d1cfe68656c6c6f")
	frame = append(frame, make([]byte, 50)...)
	mem := &adminMemory{memory: memory{bytes: make([]byte, 0x6000)}}
	pages, _ := NewPageLists(1)
	q, err := NewGQIRxQueue(mem, pages, RawAddressingID, 0x1000, 0x2000, 4, 64)
	if err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint64(mem.bytes[0x2000:], 0x3000)
	binary.BigEndian.PutUint64(mem.bytes[0x2008:], 0x4000)
	if err := q.Doorbell(2); err != nil {
		t.Fatal(err)
	}
	mem.failAddr = 0x103c
	if ok, err := q.Receive(frame); !ok || !errors.Is(err, fault) {
		t.Fatalf("fault: %v %v", ok, err)
	}
	clear(frame)
	mem.failAddr = 0
	if err := q.Flush(); err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint16(mem.bytes[0x103a:]); got != 0x7bdd {
		t.Fatalf("snapshot checksum %04x", got)
	}
	if got := binary.BigEndian.Uint16(mem.bytes[0x107a:]); got != 0 {
		t.Fatalf("checksum repeated on later fragment %04x", got)
	}
}
