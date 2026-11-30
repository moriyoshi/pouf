// SPDX-License-Identifier: MIT OR Apache-2.0

package ena

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func txDescriptor(addr uint64, length uint16, id uint16, flags uint32) []byte {
	b := make([]byte, 16)
	binary.LittleEndian.PutUint32(b[:4], uint32(length)|uint32(id>>10)<<16|flags)
	binary.LittleEndian.PutUint32(b[4:8], uint32(id&1023)<<22)
	binary.LittleEndian.PutUint32(b[8:12], uint32(addr))
	binary.LittleEndian.PutUint32(b[12:16], uint32(addr>>32))
	return b
}

func TestTransmitAssembly(t *testing.T) {
	m := &testAdminMemory{data: make([]byte, 0x4000)}
	copy(m.data[0x1000:], "hello")
	copy(m.data[0x2000:], " world")
	d1 := txDescriptor(0x1000, 5, 0xbabe, 1<<24|1<<26|1<<28)
	d2 := txDescriptor(0x2000, 6, 0, 1<<24|1<<27)
	packet, id, err := ReadTransmit(m, [][]byte{d1, d2}, []bool{true, true}, 1514)
	if err != nil || string(packet) != "hello world" || id != 0xbabe {
		t.Fatalf("%q %x %v", packet, id, err)
	}
	cq := TransmitCompletion(id, 3, 2, true)
	if !bytes.Equal(cq[:], []byte{0xbe, 0xba, 0, 1, 3, 0, 2, 0}) {
		t.Fatalf("%x", cq)
	}
	m.failRead = true
	if _, _, err := ReadTransmit(m, [][]byte{d1, d2}, []bool{true, true}, 1514); !errors.Is(err, errDMA) {
		t.Fatal(err)
	}
	if _, _, err := ReadTransmit(m, [][]byte{d1, d2}, []bool{true, false}, 1514); !errors.Is(err, ErrPacketPhase) {
		t.Fatal(err)
	}
	if _, _, err := ReadTransmit(m, [][]byte{d1, d2}, []bool{true, true}, 10); !errors.Is(err, ErrPacketDescriptor) {
		t.Fatal(err)
	}
	d2[3] |= 0x10
	if _, _, err := ReadTransmit(m, [][]byte{d1, d2}, []bool{true, true}, 1514); !errors.Is(err, ErrPacketDescriptor) {
		t.Fatal(err)
	}
}

func TestTransmitRejectsUnsupportedAndBadRanges(t *testing.T) {
	d := txDescriptor(0x1000, 12, 1, 1<<24|1<<26|1<<27|1<<28)
	for _, bit := range []uint{23, 22, 25, 29, 30, 31} {
		raw := append([]byte(nil), d...)
		v := binary.LittleEndian.Uint32(raw[:4]) | 1<<bit
		binary.LittleEndian.PutUint32(raw[:4], v)
		if _, err := ParseTransmit(raw, true); err == nil {
			t.Fatalf("accepted bit %d", bit)
		}
	}
	raw := txDescriptor((1<<48)-8, 16, 0, 1<<24)
	if _, err := ParseTransmit(raw, true); !errors.Is(err, ErrPacketDescriptor) {
		t.Fatal(err)
	}
	raw = append([]byte(nil), d...)
	raw[4] |= 0x80
	if _, err := ParseTransmit(raw, true); !errors.Is(err, ErrPacketUnsupported) {
		t.Fatal(err)
	}
}

func TestReceiveDescriptorAndCompletion(t *testing.T) {
	raw := make([]byte, 16)
	raw[3] = 0x1d
	binary.LittleEndian.PutUint16(raw[4:6], 0x1234)
	binary.LittleEndian.PutUint32(raw[8:12], 0x2000)
	b, err := ReceiveBuffer(raw, true)
	if err != nil || b.Length != 65536 || b.RequestID != 0x1234 || b.Address != 0x2000 {
		t.Fatalf("%+v %v", b, err)
	}
	cq, err := ReceiveCompletion(b, 1400, 7, true)
	if err != nil || binary.LittleEndian.Uint32(cq[:4]) != 0x4d000000 || binary.LittleEndian.Uint16(cq[4:6]) != 1400 || binary.LittleEndian.Uint16(cq[6:8]) != 0x1234 || binary.LittleEndian.Uint16(cq[12:14]) != 7 {
		t.Fatalf("%x %v", cq, err)
	}
	if _, err := ReceiveCompletion(b, 65536, 0, true); !errors.Is(err, ErrPacketDescriptor) {
		t.Fatal(err)
	}
	if _, err := ReceiveBuffer(raw, false); !errors.Is(err, ErrPacketPhase) {
		t.Fatal(err)
	}
	raw[14] = 1
	if _, err := ReceiveBuffer(raw, true); !errors.Is(err, ErrPacketDescriptor) {
		t.Fatal(err)
	}
}

func TestWriteReceiveFaultAndBounds(t *testing.T) {
	m := &testAdminMemory{data: make([]byte, 0x4000)}
	buf := PacketBuffer{Address: 0x2000, Length: 8, RequestID: 9}
	packet := []byte("ethernet")
	m.failWrite = true
	if _, err := WriteReceive(m, buf, packet, 3, true); !errors.Is(err, errDMA) {
		t.Fatal(err)
	}
	if !bytes.Equal(m.data[0x2000:0x2008], make([]byte, 8)) {
		t.Fatal("fault changed RAM")
	}
	m.failWrite = false
	if _, err := WriteReceive(m, buf, append(packet, 0), 3, true); !errors.Is(err, ErrPacketDescriptor) {
		t.Fatal(err)
	}
	completion, err := WriteReceive(m, buf, packet, 3, true)
	if err != nil || !bytes.Equal(m.data[0x2000:0x2008], packet) || binary.LittleEndian.Uint16(completion[6:8]) != 9 {
		t.Fatalf("%x %v", completion, err)
	}
}

func TestTransmitAllowsProtocolHintsAndHeaderLength(t *testing.T) {
	raw := txDescriptor(0x1000, 12, 1, 1<<24|1<<26|1<<27|1<<28)
	meta := binary.LittleEndian.Uint32(raw[4:8]) | 8 | 1<<4 | 12<<8
	binary.LittleEndian.PutUint32(raw[4:8], meta)
	raw[15] = 54
	desc, err := ParseTransmit(raw, true)
	if err != nil || desc.RequestID != 1 || desc.Length != 12 {
		t.Fatalf("%+v %v", desc, err)
	}
}
