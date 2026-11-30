// SPDX-License-Identifier: MIT OR Apache-2.0

package netvsp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

func packetWithInfo(frame []byte, records ...[2]uint32) []byte {
	const recordSize = 16
	start := packetHeader + len(records)*recordSize
	p := msg(1, start+len(frame))
	le.PutUint32(p[8:], uint32(start-8))
	le.PutUint32(p[12:], uint32(len(frame)))
	if len(records) != 0 {
		le.PutUint32(p[28:], packetHeader-8)
		le.PutUint32(p[32:], uint32(len(records)*recordSize))
	}
	for i, record := range records {
		off := packetHeader + i*recordSize
		le.PutUint32(p[off:], recordSize)
		le.PutUint32(p[off+4:], record[0])
		le.PutUint32(p[off+8:], 12)
		le.PutUint32(p[off+12:], record[1])
	}
	copy(p[start:], frame)
	return p
}

func TestRNDISTransmitMetadata(t *testing.T) {
	r := initDevice(t)
	if _, err := r.Control(oidReq(5, 0x0001010e, word(filterDirected))); err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 60)
	copy(frame, []byte{2, 0, 0, 0, 0, 1})
	binary.BigEndian.PutUint16(frame[12:], 0x0800)
	frame[14] = 0x45
	// Some Hyper-V guests leave an offset for an empty info area.
	empty := packetWithInfo(frame)
	le.PutUint32(empty[28:], packetHeader-8)
	if got, err := r.UnwrapFrame(empty); err != nil || !bytes.Equal(got, frame) {
		t.Fatalf("empty packet info: %x %v", got, err)
	}
	// NDIS stores priority in bits 0..2, CFI in bit 3, VLAN ID in 4..15.
	packet := packetWithInfo(frame, [2]uint32{8, 0x12345678}, [2]uint32{6, 5 | 8 | 123<<4})
	before := append([]byte(nil), packet...)
	got, err := r.UnwrapFrame(packet)
	if err != nil || len(got) != len(frame)+4 || !bytes.Equal(got[:12], frame[:12]) ||
		binary.BigEndian.Uint16(got[12:]) != 0x8100 || binary.BigEndian.Uint16(got[14:]) != 0xb07b ||
		!bytes.Equal(got[16:], frame[12:]) || !bytes.Equal(packet, before) {
		t.Fatalf("VLAN packet: %x %v", got, err)
	}
	got[0]++
	if !bytes.Equal(packet, before) {
		t.Fatal("returned frame aliases guest message")
	}
}

func TestRNDISRejectsInvalidTransmitMetadata(t *testing.T) {
	r := initDevice(t)
	if _, err := r.Control(oidReq(5, 0x0001010e, word(filterDirected))); err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 60)
	base := packetWithInfo(frame, [2]uint32{6, 12 << 4})
	cases := []struct {
		name string
		make func() []byte
	}{
		{"truncated", func() []byte { p := append([]byte(nil), base...); le.PutUint32(p[32:], 12); return p }},
		{"zero record", func() []byte { p := append([]byte(nil), base...); le.PutUint32(p[44:], 0); return p }},
		{"unaligned size", func() []byte { p := append([]byte(nil), base...); le.PutUint32(p[44:], 15); return p }},
		{"bad record offset", func() []byte { p := append([]byte(nil), base...); le.PutUint32(p[52:], 16); return p }},
		{"overlap frame", func() []byte { p := append([]byte(nil), base...); le.PutUint32(p[28:], le.Uint32(p[8:])); return p }},
		{"overflow", func() []byte { p := append([]byte(nil), base...); le.PutUint32(p[28:], ^uint32(0)); return p }},
		{"reserved VLAN bits", func() []byte { p := append([]byte(nil), base...); le.PutUint32(p[56:], 1<<16); return p }},
		{"checksum offload", func() []byte { return packetWithInfo(frame, [2]uint32{0, 0}) }},
		{"large send offload", func() []byte { return packetWithInfo(frame, [2]uint32{2, 0}) }},
		{"duplicate VLAN", func() []byte { return packetWithInfo(frame, [2]uint32{6, 0}, [2]uint32{6, 0}) }},
		{"duplicate hash", func() []byte { return packetWithInfo(frame, [2]uint32{8, 0}, [2]uint32{8, 1}) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := r.UnwrapFrame(tc.make()); !errors.Is(err, ErrMessage) {
				t.Fatalf("expected malformed packet rejection, got %v", err)
			}
		})
	}
}

func TestNVSPTransmitMetadata(t *testing.T) {
	n, rx, _ := newReadyNVSP(t)
	id := initNVSP(t, n, rx)
	if err := n.CompleteIndication(id, nvspStatus(108, nvspOK)); err != nil {
		t.Fatal(err)
	}
	set := directRNDIS(t, n, oidReq(5, 0x0001010e, word(filterDirected)), 1)
	if err := n.CompleteIndication(set.Indication.TransactionID, nvspStatus(108, nvspOK)); err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 60)
	binary.BigEndian.PutUint16(frame[12:], 0x0800)
	packet := packetWithInfo(frame, [2]uint32{8, 17}, [2]uint32{6, 42 << 4})
	result := directRNDIS(t, n, packet, 0)
	if len(result.Frame) != 64 || binary.BigEndian.Uint16(result.Frame[12:]) != 0x8100 ||
		binary.BigEndian.Uint16(result.Frame[14:]) != 42 || binary.BigEndian.Uint16(result.Frame[16:]) != 0x0800 ||
		le.Uint32(result.Completion) != 108 {
		t.Fatalf("unexpected NVSP result: %+v", result)
	}
}

func TestRNDISFullSizedVLAN(t *testing.T) {
	r := initDevice(t)
	if _, err := r.Control(oidReq(5, 0x0001010e, word(filterDirected))); err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, maxFrame)
	copy(frame, []byte{2, 0, 0, 0, 0, 1})
	binary.BigEndian.PutUint16(frame[12:], 0x0800)
	packet := packetWithInfo(frame, [2]uint32{6, 99 << 4})
	wire, err := r.UnwrapFrame(packet)
	if err != nil || len(wire) != maxWireFrame || binary.BigEndian.Uint16(wire[14:]) != 99 {
		t.Fatalf("full-sized tagged transmit: %d %v", len(wire), err)
	}
	wrapped, err := r.WrapFrame(wire)
	if err != nil || len(wrapped) != packetHeader+len(wire) || !bytes.Equal(wrapped[packetHeader:], wire) {
		t.Fatalf("full-sized tagged receive: %d %v", len(wrapped), err)
	}
	tooLong := append(frame, 0)
	if _, err := r.UnwrapFrame(packetWithInfo(tooLong, [2]uint32{6, 99 << 4})); !errors.Is(err, ErrMessage) {
		t.Fatalf("oversized tagged transmit: %v", err)
	}
}

func TestRNDISReceiveRespectsGuestTransferLimit(t *testing.T) {
	r, err := NewRNDIS([6]byte{2, 0, 0, 0, 0, 1})
	if err != nil {
		t.Fatal(err)
	}
	init := request(2, 42, 24)
	le.PutUint32(init[12:], 1)
	le.PutUint32(init[20:], packetHeader+maxFrame)
	if _, err := r.Control(init); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Control(oidReq(5, 0x0001010e, word(filterDirected))); err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, maxWireFrame)
	copy(frame, []byte{2, 0, 0, 0, 0, 1})
	binary.BigEndian.PutUint16(frame[12:], 0x8100)
	if p, err := r.WrapFrame(frame); err != nil || p != nil {
		t.Fatalf("oversized transfer must be dropped, got %d bytes, %v", len(p), err)
	}
	if p, err := r.WrapFrame(frame[:maxFrame]); err != nil || len(p) != packetHeader+maxFrame {
		t.Fatalf("subsequent valid frame: %d %v", len(p), err)
	}
}
