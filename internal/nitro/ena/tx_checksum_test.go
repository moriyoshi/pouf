// SPDX-License-Identifier: MIT OR Apache-2.0

package ena

import (
	"encoding/binary"
	"errors"
	"net"
	"testing"
)

func txMetaDescriptor(l3Offset, l3Length, l4Words uint32) []byte {
	raw := make([]byte, 16)
	binary.LittleEndian.PutUint32(raw, 1<<14|1<<20|1<<21|1<<23|1<<24|1<<26)
	binary.LittleEndian.PutUint32(raw[8:], l3Length|l3Offset<<8|l4Words<<16)
	return raw
}

func ipv4UDPPacket() []byte {
	p := make([]byte, 47)
	p[14], p[22], p[23] = 0x45, 64, 17
	binary.BigEndian.PutUint16(p[16:], 33)
	copy(p[26:34], []byte{192, 0, 2, 1, 192, 0, 2, 2})
	binary.BigEndian.PutUint16(p[34:], 1234)
	binary.BigEndian.PutUint16(p[36:], 5678)
	binary.BigEndian.PutUint16(p[38:], 13)
	copy(p[42:], "hello")
	return p
}

func TestTXChecksumMetadataCacheAndRetry(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0x8000)}}
	q, err := NewIOQueue(m, 8, 0x1000, 0x2000, 8, 3, true)
	if err != nil {
		t.Fatal(err)
	}
	copy(m.data[0x1000:], txMetaDescriptor(14, 20, 2))
	frame := ipv4UDPPacket()
	copy(m.data[0x4000:], frame)
	desc := txDescriptor(0x4000, uint16(len(frame)), 9, 1<<24|1<<27|1<<28)
	binary.LittleEndian.PutUint32(desc[4:], binary.LittleEndian.Uint32(desc[4:])|8|13<<8|1<<13|1<<14)
	copy(m.data[0x1010:], desc)
	if err := q.Doorbell(2); err != nil {
		t.Fatal(err)
	}
	sender := &captureSender{fail: true}
	if sent, err := q.Transmit(sender, 1522); sent || !errors.Is(err, errDMA) || q.txMetaValid {
		t.Fatal("failed backend committed metadata")
	}
	sender.fail = false
	m.failAt = 0x2003
	if sent, err := q.Transmit(sender, 1522); !sent || !errors.Is(err, errDMA) || !q.txMetaValid {
		t.Fatalf("completion failure: %v %v", sent, err)
	}
	if len(sender.frames) != 1 || binary.BigEndian.Uint16(sender.frames[0][24:]) != 0xf6c8 || binary.BigEndian.Uint16(sender.frames[0][40:]) != 0x1cfe {
		t.Fatalf("bad checksums: %x", sender.frames)
	}
	if binary.BigEndian.Uint16(m.data[0x4000+24:]) != 0 || binary.BigEndian.Uint16(m.data[0x4000+40:]) != 0 {
		t.Fatal("guest packet modified")
	}
	m.failAt = 0
	if err := q.Flush(); err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint16(m.data[0x2006:]) != 2 {
		t.Fatal("metadata descriptor not consumed")
	}
	// The next packet omits metadata and reuses the queue's stored offsets.
	copy(m.data[0x1020:], desc)
	m.data[0x1023] |= 1 << 2 // first flag
	if err := q.Doorbell(3); err != nil {
		t.Fatal(err)
	}
	if sent, err := q.Transmit(sender, 1522); !sent || err != nil || len(sender.frames) != 2 {
		t.Fatalf("cached meta %v %v", sent, err)
	}
	if binary.BigEndian.Uint16(sender.frames[1][40:]) != 0x1cfe {
		t.Fatal("cached metadata checksum")
	}
	q.Reset()
	if q.txMetaValid {
		t.Fatal("reset retained metadata")
	}
}

func TestTXIPv6PartialChecksumAndBounds(t *testing.T) {
	p := make([]byte, 14+40+8+5)
	p[14], p[20], p[21] = 0x60, 17, 64
	binary.BigEndian.PutUint16(p[18:], 13)
	copy(p[22:38], net.ParseIP("2001:db8::1").To16())
	copy(p[38:54], net.ParseIP("2001:db8::2").To16())
	binary.BigEndian.PutUint16(p[54:], 1234)
	binary.BigEndian.PutUint16(p[56:], 5678)
	binary.BigEndian.PutUint16(p[58:], 13)
	binary.BigEndian.PutUint16(p[60:], 0x5b93)
	copy(p[62:], "hello")
	d := TransmitDescriptor{L3Protocol: 11, L4Protocol: 13, L4Checksum: true, PartialChecksum: true}
	meta := txMetadata{l3Offset: 14, l3Length: 40, l4Length: 8}
	if err := applyTXChecksum(p, d, meta); err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint16(p[60:]); got != 0x458d {
		t.Fatalf("checksum %x", got)
	}
	meta.l3Offset = 200
	if err := applyTXChecksum(p, d, meta); !errors.Is(err, ErrPacketDescriptor) {
		t.Fatal("invalid metadata accepted")
	}
}

func TestTXIPv6FullChecksumWithExtensions(t *testing.T) {
	base := validIPv6UDP()
	p := append(append([]byte(nil), base[:54]...), []byte{17, 0, 0, 0, 0, 0, 0, 0}...)
	p = append(p, base[54:]...)
	p[20] = 0
	binary.BigEndian.PutUint16(p[18:], uint16(len(p)-54))
	binary.BigEndian.PutUint16(p[68:], 0)
	d := TransmitDescriptor{L3Protocol: 11, L4Protocol: 13, L4Checksum: true}
	meta := txMetadata{l3Offset: 14, l3Length: 48, l4Length: 8}
	if err := applyTXChecksum(p, d, meta); err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint16(p[68:]); got != 0x458d {
		t.Fatalf("extension UDP checksum %x", got)
	}
	for name, mutate := range map[string]func([]byte){
		"active route": func(p []byte) { p[20], p[57] = 43, 1 },
		"fragment":     func(p []byte) { p[20] = 44 },
		"malformed":    func(p []byte) { p[55] = 5 },
		"wrong next":   func(p []byte) { p[54] = 6 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := append([]byte(nil), p...)
			mutate(bad)
			if err := applyTXChecksum(bad, d, meta); err == nil {
				t.Fatal("accepted invalid full-offload headers")
			}
		})
	}
}

func TestTXIPv4SourceRouteFullChecksumRejected(t *testing.T) {
	base := ipv4UDPPacket()
	p := append(append([]byte(nil), base[:34]...), []byte{0x83, 3, 4, 0}...)
	p = append(p, base[34:]...)
	p[14] = 0x46
	binary.BigEndian.PutUint16(p[16:], uint16(len(p)-14))
	d := TransmitDescriptor{L3Protocol: 8, L4Protocol: 13, L4Checksum: true}
	meta := txMetadata{l3Offset: 14, l3Length: 24, l4Length: 8}
	if err := applyTXChecksum(p, d, meta); !errors.Is(err, ErrPacketUnsupported) {
		t.Fatal("source-route full checksum accepted")
	}
}

func TestTXUDPChecksumUsesDatagramLength(t *testing.T) {
	packet := append(ipv4UDPPacket(), 1, 2, 3, 4)
	binary.BigEndian.PutUint16(packet[16:], uint16(len(packet)-14))
	d := TransmitDescriptor{L3Protocol: 8, L4Protocol: 13, L4Checksum: true}
	meta := txMetadata{l3Offset: 14, l3Length: 20, l4Length: 8}
	if err := applyTXChecksum(packet, d, meta); err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint16(packet[40:]); got != 0x1cfe {
		t.Fatalf("UDP checksum includes trailing IP bytes: %x", got)
	}
	for _, length := range []uint16{0, 7, 100} {
		binary.BigEndian.PutUint16(packet[38:], length)
		if err := applyTXChecksum(packet, d, meta); !errors.Is(err, ErrPacketDescriptor) {
			t.Fatalf("accepted UDP length %d: %v", length, err)
		}
	}
}

func TestTXIPv4PartialChecksumAndFragmentRejection(t *testing.T) {
	p := ipv4UDPPacket()
	binary.BigEndian.PutUint16(p[40:], 0x8422) // uncomplemented pseudo-header seed
	d := TransmitDescriptor{L3Protocol: 8, L4Protocol: 13, L4Checksum: true, PartialChecksum: true}
	meta := txMetadata{l3Offset: 14, l3Length: 20, l4Length: 8}
	if err := applyTXChecksum(p, d, meta); err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint16(p[40:]); got != 0x1cfe {
		t.Fatalf("partial checksum %x", got)
	}
	binary.BigEndian.PutUint16(p[20:], 0x2000)
	if err := applyTXChecksum(p, d, meta); !errors.Is(err, ErrPacketUnsupported) {
		t.Fatal("fragment checksum accepted")
	}
}
