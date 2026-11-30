// SPDX-License-Identifier: MIT OR Apache-2.0

package storvsp

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// NetBSD's hvs(4) uses the full command size in the SRB length, and sets
// DISABLE_SYNCH_TRANSFER together with the direction flag. These packets are
// independently encoded from its BSD-licensed protocol declarations:
// https://github.com/NetBSD/src/blob/netbsd-10/sys/dev/hyperv/hvs.c
// This tests the wire contract, not a running NetBSD guest.
func TestNetBSDStorageRequests(t *testing.T) {
	disk := &memoryDisk{p: make([]byte, 4096)}
	c, err := New(disk, "netbsd-test")
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range []uint32{7, 9, 10, 8} {
		p := make([]byte, 64)
		binary.LittleEndian.PutUint32(p, op)
		binary.LittleEndian.PutUint32(p[4:], 1)
		if op == 9 {
			binary.LittleEndian.PutUint16(p[12:], 0x602)
		}
		out, err := c.Process(p, nil)
		if err != nil || binary.LittleEndian.Uint32(out[8:]) != 0 {
			t.Fatalf("operation %d: %x %v", op, out, err)
		}
	}
	scsi := func(cdb []byte, dir byte, data *buffer) {
		t.Helper()
		p := make([]byte, 64)
		binary.LittleEndian.PutUint32(p, 3)
		binary.LittleEndian.PutUint32(p[4:], 1)
		binary.LittleEndian.PutUint16(p[12:], 64)
		p[20], p[21], p[22] = byte(len(cdb)), 20, dir
		binary.LittleEndian.PutUint32(p[24:], uint32(len(data.p)))
		copy(p[28:], cdb)
		flags := uint32(8)
		if dir == 1 {
			flags |= 0x40
		}
		if dir == 0 {
			flags |= 0x80
		}
		binary.LittleEndian.PutUint32(p[52:], flags)
		binary.LittleEndian.PutUint32(p[56:], 60)
		out, err := c.Process(p, data)
		if err != nil || binary.LittleEndian.Uint32(out[8:]) != 0 || out[14] != 1 || binary.LittleEndian.Uint16(out[12:]) != 64 {
			t.Fatalf("SCSI %x: %x %v", cdb, out, err)
		}
	}
	write := &buffer{p: bytes.Repeat([]byte{0x5a}, 512)}
	scsi([]byte{0x2a, 0, 0, 0, 0, 0, 0, 0, 1, 0}, 0, write)
	read := &buffer{p: make([]byte, 512)}
	scsi([]byte{0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0}, 1, read)
	if !bytes.Equal(read.p, write.p) {
		t.Fatal("NetBSD-format write/read mismatch")
	}
	bad := srb([]byte{0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0}, DataRead, 512)
	binary.LittleEndian.PutUint16(bad[12:], 63)
	out, err := c.Process(bad, &buffer{p: make([]byte, 512)})
	if err != nil || binary.LittleEndian.Uint32(out[8:]) != StatusInvalidParameter {
		t.Fatalf("invalid SRB length accepted: %x %v", out, err)
	}
}
