// SPDX-License-Identifier: MIT OR Apache-2.0

package storvsp

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"testing"
)

type memoryDisk struct {
	p                               []byte
	ro                              bool
	shortRead, shortWrite, failSync bool
	reads, writes, flushes          int
}

func (d *memoryDisk) Capacity() int64 { return int64(len(d.p)) }
func (d *memoryDisk) ReadOnly() bool  { return d.ro }
func (d *memoryDisk) Sync() error {
	d.flushes++
	if d.failSync {
		return errors.New("sync failed")
	}
	return nil
}
func (d *memoryDisk) ReadAt(p []byte, off int64) (int, error) {
	d.reads++
	if d.shortRead {
		return 0, io.EOF
	}
	return copy(p, d.p[off:]), nil
}
func (d *memoryDisk) WriteAt(p []byte, off int64) (int, error) {
	d.writes++
	if d.shortWrite {
		return 0, io.ErrShortWrite
	}
	if d.ro {
		panic("write reached read-only disk")
	}
	return copy(d.p[off:], p), nil
}

type buffer struct {
	p                   []byte
	failRead, failWrite bool
}

func (b *buffer) Len() int { return len(b.p) }
func (b *buffer) ReadAt(p []byte, off int64) (int, error) {
	if b.failRead {
		return 0, io.ErrUnexpectedEOF
	}
	return copy(p, b.p[off:]), nil
}
func (b *buffer) WriteAt(p []byte, off int64) (int, error) {
	if b.failWrite {
		return 0, io.ErrShortWrite
	}
	return copy(b.p[off:], p), nil
}
func request(op uint32) []byte {
	p := make([]byte, 64)
	le.PutUint32(p[:4], op)
	p[4] = 1
	return p
}
func srb(cdb []byte, dir byte, n int) []byte {
	p := request(OpExecute)
	s := p[12:]
	le.PutUint16(s[:2], 52)
	s[8] = byte(len(cdb))
	s[9] = 20
	s[10] = dir
	le.PutUint32(s[12:16], uint32(n))
	copy(s[16:32], cdb)
	if n > 0 {
		if dir == DataRead {
			s[40] = 0x40
		} else if dir == DataWrite {
			s[40] = 0x80
		}
	}
	return p
}
func raw(t *testing.T, c *Controller, p []byte, b Buffer) [64]byte {
	t.Helper()
	r, e := c.Process(p, b)
	if e != nil {
		t.Fatal(e)
	}
	return r
}
func ready(t *testing.T, d *memoryDisk) *Controller {
	t.Helper()
	c, e := New(d, "test-disk-01")
	if e != nil {
		t.Fatal(e)
	}
	for _, op := range []uint32{OpBegin, OpVersion, OpProperties, OpEnd} {
		p := request(op)
		if op == OpVersion {
			le.PutUint16(p[12:14], ProtocolVersion)
		}
		r := raw(t, c, p, nil)
		if le.Uint32(r[8:12]) != 0 {
			t.Fatalf("init %d: %x", op, r)
		}
	}
	return c
}
func check(t *testing.T, r [64]byte, key, asc byte) {
	t.Helper()
	if r[14] != 0x84 || r[15] != 2 || r[21] != 18 || r[30] != key || r[40] != asc || le.Uint32(r[24:28]) != 0 {
		t.Fatalf("expected sense %x/%x, got %x", key, asc, r)
	}
}

// Requests captured at the VSTOR boundary of an Ubuntu ARM64 guest. The two
// discovery errors are reported as successful by that guest, whereas the two
// controls reach userspace as CHECK CONDITION. Preserve the actual request
// fields here while checking the emulator's complete wire response.
func TestGuestErrorCompletionPackets(t *testing.T) {
	cases := []struct {
		name, request, completion string
		size                      int
	}{
		{"saved mode sense", "03000000010000000000000034000000000000000a140100400000005a08c8000000000040000000000000000000000000000000480000003c00000000000000", "01000000000000000000000034008402000000000a12010000000000700005000000000a00000000390000000000000000000000000000000000000000000000", 64},
		{"unsupported inquiry", "030000000100000000000000340000000000000006140100400000001201ff004000000000000000000000000000000000000000480000003c00000000000000", "01000000000000000000000034008402000000000612010000000000700005000000000a00000000240000000000000000000000000000000000000000000000", 64},
		{"invalid capacity", "03000000010000000000000034000000000000000a14010008000000250100000000000000000000000000000000000000000000480000003c00000000000000", "01000000000000000000000034008402000000000a12010000000000700005000000000a00000000240000000000000000000000000000000000000000000000", 8},
		{"out of range read", "03000000010000000000000034000000000000000a140100000200002800ffffffff000001000000000000000000000000000000480000003c00000000000000", "01000000000000000000000034008402000000000a12010000000000700005000000000a00000000210000000000000000000000000000000000000000000000", 512},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			packet, err := hex.DecodeString(tc.request)
			if err != nil {
				t.Fatal(err)
			}
			want, err := hex.DecodeString(tc.completion)
			if err != nil {
				t.Fatal(err)
			}
			c := ready(t, &memoryDisk{p: make([]byte, 4096)})
			data := &buffer{p: bytes.Repeat([]byte{0xa5}, tc.size)}
			got := raw(t, c, packet, data)
			if !bytes.Equal(got[:], want) {
				t.Fatalf("completion: got %x, want %x", got, want)
			}
			if !bytes.Equal(data.p, bytes.Repeat([]byte{0xa5}, tc.size)) {
				t.Fatal("rejected command modified guest data")
			}
		})
	}
}

func TestModeSensePageControls(t *testing.T) {
	for _, opcode := range []byte{0x1a, 0x5a} {
		for _, readOnly := range []bool{false, true} {
			c := ready(t, &memoryDisk{p: make([]byte, 4096), ro: readOnly})
			for control := byte(0); control < 4; control++ {
				cdb := make([]byte, 6)
				header := 4
				if opcode == 0x5a {
					cdb, header = make([]byte, 10), 8
					be.PutUint16(cdb[7:9], 64)
				} else {
					cdb[4] = 64
				}
				cdb[0], cdb[1], cdb[2] = opcode, 8, control<<6|0x3f
				buf := &buffer{p: make([]byte, 64)}
				out := raw(t, c, srb(cdb, DataRead, len(buf.p)), buf)
				if control == 3 {
					check(t, out, 5, 0x39)
					continue
				}
				if out[14] != 1 || le.Uint32(out[24:28]) != uint32(header+44) {
					t.Fatalf("opcode=%#x readonly=%v control=%d response=%x", opcode, readOnly, control, out)
				}
				pages := buf.p[header : header+44]
				wantWCE := byte(4)
				if readOnly || control == 1 {
					wantWCE = 0
				}
				wantDisable := byte(8)
				if control == 1 {
					wantDisable = 0
				}
				if pages[0] != 8 || pages[1] != 18 || pages[2] != wantWCE || !zero(pages[3:20]) ||
					pages[20] != 0x0a || pages[21] != 10 || !zero(pages[22:32]) ||
					pages[32] != 0x1c || pages[33] != 10 || pages[34] != wantDisable || !zero(pages[35:]) {
					t.Fatalf("opcode=%#x readonly=%v control=%d pages=%x", opcode, readOnly, control, pages)
				}
			}
		}
	}
}

func TestModeSenseZeroAllocationWithoutDataDirection(t *testing.T) {
	c := ready(t, &memoryDisk{p: make([]byte, 4096)})
	for _, cdb := range [][]byte{
		{0x1a, 8, 8, 0, 0, 0},
		{0x5a, 8, 8, 0, 0, 0, 0, 0, 0, 0},
	} {
		out := raw(t, c, srb(cdb, DataUnknown, 0), nil)
		if out[14] != 1 || le.Uint32(out[24:28]) != 0 {
			t.Fatalf("zero allocation for %#x: %x", cdb[0], out)
		}
		if cdb[0] == 0x1a {
			cdb[4] = 1
		} else {
			cdb[8] = 1
		}
		check(t, raw(t, c, srb(cdb, DataUnknown, 0), nil), 5, 0x24)
	}
}

func TestModeSenseInformationalExceptionsPage(t *testing.T) {
	c := ready(t, &memoryDisk{p: make([]byte, 4096)})
	for _, opcode := range []byte{0x1a, 0x5a} {
		for control := byte(0); control < 4; control++ {
			cdb, header := make([]byte, 6), 4
			if opcode == 0x5a {
				cdb, header = make([]byte, 10), 8
				cdb[8] = 64
			} else {
				cdb[4] = 64
			}
			cdb[0], cdb[1], cdb[2] = opcode, 8, control<<6|0x1c
			buf := &buffer{p: make([]byte, 64)}
			out := raw(t, c, srb(cdb, DataRead, 64), buf)
			if control == 3 {
				check(t, out, 5, 0x39)
				continue
			}
			want := byte(8)
			if control == 1 {
				want = 0
			}
			p := buf.p[header : header+12]
			if out[14] != 1 || le.Uint32(out[24:28]) != uint32(header+12) || p[0] != 0x1c || p[1] != 10 || p[2] != want || !zero(p[3:]) {
				t.Fatalf("opcode=%x control=%d: completion=%x page=%x", opcode, control, out, p)
			}
		}
	}
}
func TestLinuxWireNegotiation(t *testing.T) {
	d := &memoryDisk{p: make([]byte, 4096)}
	c, _ := New(d, "test")
	r := raw(t, c, request(OpEnd), nil)
	if le.Uint32(r[8:12]) != StatusInvalidState {
		t.Fatalf("%x", r)
	}
	raw(t, c, request(OpBegin), nil)
	p := request(OpVersion)
	le.PutUint16(p[12:14], 0x0501)
	r = raw(t, c, p, nil)
	if le.Uint32(r[8:12]) != StatusRevisionMismatch || c.Snapshot().Version != 0 {
		t.Fatalf("%x", r)
	}
	le.PutUint16(p[12:14], 0x0602)
	raw(t, c, p, nil)
	r = raw(t, c, request(OpProperties), nil)
	// Independently encoded Linux vstor_packet: COMPLETE_IO + 24-byte
	// properties with max_transfer_bytes at absolute byte 24; no subchannels.
	want, _ := hex.DecodeString("01000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000000000000000")
	if !bytes.Equal(r[:], want) {
		t.Fatalf("properties: %x", r)
	}
	raw(t, c, request(OpEnd), nil)
	if c.Snapshot().Phase != "ready" {
		t.Fatal(c.Snapshot())
	}
	if e := c.Reset(); e != nil {
		t.Fatal(e)
	}
	r = raw(t, c, srb([]byte{0, 0, 0, 0, 0, 0}, DataUnknown, 0), nil)
	if le.Uint32(r[8:12]) != StatusInvalidState || d.reads+d.writes != 0 {
		t.Fatal("I/O before renegotiation")
	}
}

func TestZeroLengthReadWriteWithoutDataDirection(t *testing.T) {
	d := &memoryDisk{p: make([]byte, 4096)}
	c := ready(t, d)
	for _, tc := range []struct {
		opcode byte
		size   int
	}{
		{0x28, 10}, {0x2a, 10},
		{0xa8, 12}, {0xaa, 12},
		{0x88, 16}, {0x8a, 16},
	} {
		cmd := make([]byte, tc.size)
		cmd[0] = tc.opcode
		response := raw(t, c, srb(cmd, DataUnknown, 0), nil)
		if le.Uint32(response[8:12]) != 0 || response[14] != 1 || response[15] != 0 || le.Uint32(response[24:28]) != 0 {
			t.Errorf("opcode %#x: %x", tc.opcode, response)
		}
	}
	// A zero count in READ/WRITE (6) means 256 blocks, not zero blocks.
	for _, op := range []byte{0x08, 0x0a} {
		check(t, raw(t, c, srb([]byte{op, 0, 0, 0, 0, 0}, DataUnknown, 0), nil), 5, 0x24)
	}
	// A nonzero CDB block count is inconsistent with a zero-length SRB.
	check(t, raw(t, c, srb([]byte{0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0}, DataUnknown, 0), nil), 5, 0x24)
	if d.reads != 0 || d.writes != 0 || d.flushes != 0 {
		t.Fatalf("zero-length requests reached backend: %+v", d)
	}
}
func TestReadWriteRoundTrip(t *testing.T) {
	d := &memoryDisk{p: make([]byte, 1<<20)}
	c := ready(t, d)
	for _, size := range []int{6, 10, 16} {
		w := make([]byte, size)
		r := make([]byte, size)
		switch size {
		case 6:
			w[0] = 0x0a
			r[0] = 8
			w[3] = 2
			r[3] = 2
			w[4] = 1
			r[4] = 1
		case 10:
			w[0] = 0x2a
			r[0] = 0x28
			w[1] = 8
			w[5] = 2
			r[5] = 2
			w[8] = 1
			r[8] = 1
		case 16:
			w[0] = 0x8a
			r[0] = 0x88
			w[9] = 2
			r[9] = 2
			w[13] = 1
			r[13] = 1
		}
		src := bytes.Repeat([]byte{byte(size)}, 512)
		b := &buffer{p: src}
		out := raw(t, c, srb(w, DataWrite, 512), b)
		if out[14] != 1 || le.Uint32(out[24:28]) != 512 {
			t.Fatalf("%x", out)
		}
		b = &buffer{p: make([]byte, 512)}
		out = raw(t, c, srb(r, DataRead, 512), b)
		if out[14] != 1 || !bytes.Equal(src, b.p) {
			t.Fatalf("read mismatch: %x", out)
		}
	}
	// WRITE(6) count zero means 256 blocks, not zero blocks.
	p := srb([]byte{0x0a, 0, 0, 0, 0, 0}, DataWrite, MaxTransfer)
	out := raw(t, c, p, &buffer{p: bytes.Repeat([]byte{7}, MaxTransfer)})
	if out[14] != 1 || d.writes != 4 || d.flushes != 1 {
		t.Fatalf("counts: %+v %x", d, out)
	}
	state := c.Snapshot()
	if state.BytesWritten != 3*512+MaxTransfer || state.Reads != 3 || state.Flushes != 1 {
		t.Fatal(state)
	}
}

func TestWrite12FUAAndValidation(t *testing.T) {
	d := &memoryDisk{p: make([]byte, 4096)}
	c := ready(t, d)
	write := []byte{0xaa, 0x08, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0}
	read := []byte{0xa8, 0, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0}
	src := &buffer{p: bytes.Repeat([]byte{0x5a}, 512)}
	r := raw(t, c, srb(write, DataWrite, 512), src)
	if r[14] != 1 || le.Uint32(r[24:28]) != 512 || d.writes != 1 || d.flushes != 1 {
		t.Fatalf("WRITE(12) FUA: %x, writes=%d flushes=%d", r, d.writes, d.flushes)
	}
	dst := &buffer{p: make([]byte, 512)}
	if r = raw(t, c, srb(read, DataRead, 512), dst); r[14] != 1 || !bytes.Equal(src.p, dst.p) {
		t.Fatalf("READ(12) after write: %x", r)
	}
	bad := append([]byte(nil), write...)
	bad[5] = 8 // First block past the end of this disk.
	check(t, raw(t, c, srb(bad, DataWrite, 512), src), 5, 0x21)
	check(t, raw(t, c, srb(write, DataRead, 512), dst), 5, 0x24)
	if d.writes != 1 || d.flushes != 1 {
		t.Fatal("invalid WRITE(12) reached the backend")
	}
	d.failSync = true
	check(t, raw(t, c, srb(write, DataWrite, 512), src), 4, 0x44)
	if d.writes != 2 || d.flushes != 2 {
		t.Fatal("FUA write did not attempt a flush")
	}
	ro := &memoryDisk{p: make([]byte, 4096), ro: true}
	check(t, raw(t, ready(t, ro), srb(write, DataWrite, 512), src), 7, 0x27)
	if ro.writes != 0 {
		t.Fatal("read-only WRITE(12) reached the backend")
	}
}

func TestReadOnlyOpticalDiscoveryAndIO(t *testing.T) {
	if _, err := NewOptical(&memoryDisk{p: make([]byte, 4096)}, "cd"); err == nil {
		t.Fatal("writable optical media accepted")
	}
	d := &memoryDisk{p: make([]byte, 4*OpticalBlockSize), ro: true}
	copy(d.p[OpticalBlockSize:], []byte("optical sector"))
	c, err := NewOptical(d, "cd-01")
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range []uint32{OpBegin, OpVersion, OpProperties, OpEnd} {
		p := request(op)
		if op == OpVersion {
			le.PutUint16(p[12:14], ProtocolVersion)
		}
		if r := raw(t, c, p, nil); le.Uint32(r[8:12]) != 0 {
			t.Fatalf("optical negotiation: %x", r)
		}
	}
	inq := &buffer{p: make([]byte, 36)}
	if r := raw(t, c, srb([]byte{0x12, 0, 0, 0, 36, 0}, DataRead, 36), inq); r[14] != 1 || inq.p[0] != 5 || inq.p[1]&0x80 == 0 || string(inq.p[8:36]) != "Msft    Virtual CD/ROM  1.0 " {
		t.Fatalf("optical inquiry: %x %x", r, inq.p)
	}
	cap := &buffer{p: make([]byte, 8)}
	if r := raw(t, c, srb([]byte{0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0}, DataRead, 8), cap); r[14] != 1 || be.Uint32(cap.p[:4]) != 3 || be.Uint32(cap.p[4:]) != OpticalBlockSize {
		t.Fatalf("optical capacity: %x %x", r, cap.p)
	}
	for _, action := range []byte{0, 1, 3} {
		if r := raw(t, c, srb([]byte{0x1b, 0, 0, 0, action, 0}, DataUnknown, 0), nil); r[14] != 1 {
			t.Fatalf("optical start/stop action %#x: %x", action, r)
		}
	}
	check(t, raw(t, c, srb([]byte{0x1b, 0, 0, 0, 2, 0}, DataUnknown, 0), nil), 5, 0x53)
	check(t, raw(t, c, srb([]byte{0x1b, 0, 0, 0, 7, 0}, DataUnknown, 0), nil), 5, 0x24)
	check(t, raw(t, c, srb([]byte{0x1b, 0, 0, 0, 2, 0}, DataRead, 1), &buffer{p: make([]byte, 1)}), 5, 0x24)
	if r := raw(t, c, srb([]byte{0x00, 0, 0, 0, 0, 0}, DataUnknown, 0), nil); r[14] != 1 || string(d.p[OpticalBlockSize:OpticalBlockSize+14]) != "optical sector" {
		t.Fatalf("optical media changed after eject: %x", r)
	}
	fixedDisk := ready(t, &memoryDisk{p: make([]byte, 4096)})
	check(t, raw(t, fixedDisk, srb([]byte{0x1b, 0, 0, 0, 3, 0}, DataUnknown, 0), nil), 5, 0x24)
	// Standard disc information describes a finalized single-session CD-ROM.
	wantDisc := make([]byte, 34)
	wantDisc[1], wantDisc[2] = 32, 0x0e
	copy(wantDisc[3:7], []byte{1, 1, 1, 1})
	copy(wantDisc[17:20], []byte{0xff, 0xff, 0xff})
	copy(wantDisc[21:24], []byte{0xff, 0xff, 0xff})
	for _, alloc := range []int{0, 2, 7, 34, 64} {
		b := &buffer{p: bytes.Repeat([]byte{0xcc}, 64)}
		cdb := []byte{0x51, 0, 0, 0, 0, 0, 0, 0, byte(alloc), 0}
		r := raw(t, c, srb(cdb, DataRead, len(b.p)), b)
		n := min(alloc, len(wantDisc))
		if r[14] != 1 || le.Uint32(r[24:28]) != uint32(n) || !bytes.Equal(b.p[:n], wantDisc[:n]) || !bytes.Equal(b.p[n:], bytes.Repeat([]byte{0xcc}, len(b.p)-n)) {
			t.Fatalf("optical disc information allocation %d: %x %x", alloc, r, b.p)
		}
	}
	if r := raw(t, c, srb([]byte{0x51, 0, 0, 0, 0, 0, 0, 0, 0, 0}, DataUnknown, 0), nil); r[14] != 1 {
		t.Fatalf("zero-length disc information: %x", r)
	}
	badDisc := &buffer{p: make([]byte, 34)}
	check(t, raw(t, c, srb([]byte{0x51, 1, 0, 0, 0, 0, 0, 0, 34, 0}, DataRead, 34), badDisc), 5, 0x24)
	check(t, raw(t, c, srb([]byte{0x51, 0, 0, 0, 0, 0, 0, 0, 34, 0}, DataWrite, 34), badDisc), 5, 0x24)
	check(t, raw(t, ready(t, &memoryDisk{p: make([]byte, 4096)}), srb([]byte{0x51, 0, 0, 0, 0, 0, 0, 0, 34, 0}, DataRead, 34), badDisc), 5, 0x20)
	wantTrack := make([]byte, 28)
	wantTrack[1], wantTrack[2], wantTrack[3], wantTrack[5], wantTrack[6], wantTrack[27] = 26, 1, 1, 4, 1, 4
	for _, selector := range []struct{ mode, address byte }{{0, 0}, {0, 3}, {1, 1}} {
		for _, alloc := range []int{0, 2, 8, 28, 64} {
			b := &buffer{p: bytes.Repeat([]byte{0xcc}, 64)}
			cdb := []byte{0x52, selector.mode, 0, 0, 0, selector.address, 0, 0, byte(alloc), 0}
			r := raw(t, c, srb(cdb, DataRead, len(b.p)), b)
			n := min(alloc, len(wantTrack))
			if r[14] != 1 || le.Uint32(r[24:28]) != uint32(n) || !bytes.Equal(b.p[:n], wantTrack[:n]) || !bytes.Equal(b.p[n:], bytes.Repeat([]byte{0xcc}, len(b.p)-n)) {
				t.Fatalf("optical track information mode %d address %d allocation %d: %x %x", selector.mode, selector.address, alloc, r, b.p)
			}
		}
	}
	if r := raw(t, c, srb([]byte{0x52, 1, 0, 0, 0, 1, 0, 0, 0, 0}, DataUnknown, 0), nil); r[14] != 1 {
		t.Fatalf("zero-length track information: %x", r)
	}
	badTrack := &buffer{p: make([]byte, 28)}
	for _, cdb := range [][]byte{
		{0x52, 1, 0, 0, 0, 2, 0, 0, 28, 0},
		{0x52, 1, 0, 0, 0, 0xff, 0, 0, 28, 0},
		{0x52, 2, 0, 0, 0, 1, 0, 0, 28, 0},
		{0x52, 1, 0, 0, 0, 1, 1, 0, 28, 0},
	} {
		check(t, raw(t, c, srb(cdb, DataRead, 28), badTrack), 5, 0x24)
	}
	check(t, raw(t, c, srb([]byte{0x52, 0, 0, 0, 0, 4, 0, 0, 28, 0}, DataRead, 28), badTrack), 5, 0x21)
	check(t, raw(t, c, srb([]byte{0x52, 1, 0, 0, 0, 1, 0, 0, 28, 0}, DataWrite, 28), badTrack), 5, 0x24)
	check(t, raw(t, ready(t, &memoryDisk{p: make([]byte, 4096)}), srb([]byte{0x52, 1, 0, 0, 0, 1, 0, 0, 28, 0}, DataRead, 28), badTrack), 5, 0x20)
	read := &buffer{p: make([]byte, OpticalBlockSize)}
	if r := raw(t, c, srb([]byte{0x28, 0, 0, 0, 0, 1, 0, 0, 1, 0}, DataRead, len(read.p)), read); r[14] != 1 || string(read.p[:14]) != "optical sector" {
		t.Fatalf("optical read: %x %q", r, read.p[:14])
	}
	clear(read.p)
	if r := raw(t, c, srb([]byte{0xa8, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0}, DataRead, len(read.p)), read); r[14] != 1 || string(read.p[:14]) != "optical sector" {
		t.Fatalf("optical read12: %x %q", r, read.p[:14])
	}
	write := raw(t, c, srb([]byte{0x2a, 0, 0, 0, 0, 1, 0, 0, 1, 0}, DataWrite, len(read.p)), read)
	check(t, write, 7, 0x27)
	if d.writes != 0 {
		t.Fatal("optical write reached backend")
	}
	toc := &buffer{p: make([]byte, 20)}
	if r := raw(t, c, srb([]byte{0x43, 0, 0, 0, 0, 0, 0, 0, 20, 0}, DataRead, 20), toc); r[14] != 1 || toc.p[6] != 1 || toc.p[14] != 0xaa || be.Uint32(toc.p[16:]) != 4 {
		t.Fatalf("optical TOC: %x %x", r, toc.p)
	}
	for _, cdb := range [][]byte{
		{0x43, 0, 0, 0, 0, 0, 0, 0, 12, 0x40}, // NetBSD legacy session request
		{0x43, 0, 1, 0, 0, 0, 0, 0, 12, 0},    // standard session format
	} {
		b := &buffer{p: make([]byte, 12)}
		if r := raw(t, c, srb(cdb, DataRead, 12), b); r[14] != 1 || !bytes.Equal(b.p, []byte{0, 10, 1, 1, 0, 0x14, 1, 0, 0, 0, 0, 0}) {
			t.Fatalf("optical session TOC %x: %x %x", cdb, r, b.p)
		}
	}
	msf := &buffer{p: make([]byte, 12)}
	if r := raw(t, c, srb([]byte{0x43, 2, 1, 0, 0, 0, 0, 0, 12, 0}, DataRead, 12), msf); r[14] != 1 || !bytes.Equal(msf.p, []byte{0, 10, 1, 1, 0, 0x14, 1, 0, 0, 0, 2, 0}) {
		t.Fatalf("optical session MSF: %x %x", r, msf.p)
	}
	leadout := &buffer{p: make([]byte, 12)}
	if r := raw(t, c, srb([]byte{0x43, 0, 0, 0, 0, 0, 0xaa, 0, 12, 0}, DataRead, 12), leadout); r[14] != 1 || !bytes.Equal(leadout.p, []byte{0, 10, 1, 1, 0, 0x14, 0xaa, 0, 0, 0, 0, 4}) {
		t.Fatalf("optical lead-out TOC: %x %x", r, leadout.p)
	}
	clear(leadout.p)
	if r := raw(t, c, srb([]byte{0x43, 2, 0, 0, 0, 0, 0xaa, 0, 12, 0}, DataRead, 12), leadout); r[14] != 1 || !bytes.Equal(leadout.p, []byte{0, 10, 1, 1, 0, 0x14, 0xaa, 0, 0, 0, 2, 4}) {
		t.Fatalf("optical lead-out MSF: %x %x", r, leadout.p)
	}
	for _, cdb := range [][]byte{
		{0x43, 0, 1, 0, 0, 0, 1, 0, 12, 0},
		{0x43, 0, 1, 0, 0, 0, 0, 0, 12, 0x40},
		{0x43, 0, 0, 0, 0, 0, 0, 0, 12, 0x80},
	} {
		check(t, raw(t, c, srb(cdb, DataRead, 12), leadout), 5, 0x24)
	}
	// NetBSD asks for the eight-byte configuration header while mounting OVF.
	config := &buffer{p: make([]byte, 16)}
	if r := raw(t, c, srb([]byte{0x46, 0, 0, 0, 0, 0, 0, 0, 8, 0}, DataRead, 16), config); r[14] != 1 || le.Uint32(r[24:28]) != 8 || !bytes.Equal(config.p[:8], []byte{0, 0, 0, 12, 0, 0, 0, 8}) {
		t.Fatalf("optical configuration header: %x %x", r, config.p)
	}
	clear(config.p)
	if r := raw(t, c, srb([]byte{0x46, 2, 0, 0, 0, 0, 0, 0, 16, 0}, DataRead, 16), config); r[14] != 1 || !bytes.Equal(config.p, []byte{0, 0, 0, 12, 0, 0, 0, 8, 0, 0, 3, 4, 0, 8, 1, 0}) {
		t.Fatalf("optical profile list: %x %x", r, config.p)
	}
	clear(config.p)
	if r := raw(t, c, srb([]byte{0x46, 0, 0, 1, 0, 0, 0, 0, 16, 0}, DataRead, 16), config); r[14] != 1 || le.Uint32(r[24:28]) != 8 || !bytes.Equal(config.p[:8], []byte{0, 0, 0, 4, 0, 0, 0, 8}) {
		t.Fatalf("optical configuration starting feature: %x %x", r, config.p)
	}
	short := &buffer{p: make([]byte, 8)}
	check(t, raw(t, c, srb([]byte{0x46, 3, 0, 0, 0, 0, 0, 0, 8, 0}, DataRead, 8), short), 5, 0x24)
	check(t, raw(t, c, srb([]byte{0x46, 0, 0, 0, 0, 0, 0, 0, 8, 0}, DataWrite, 8), short), 5, 0x24)
	event := &buffer{p: make([]byte, 8)}
	if r := raw(t, c, srb([]byte{0x4a, 1, 0, 0, 0x10, 0, 0, 0, 8, 0}, DataRead, 8), event); r[14] != 1 || !bytes.Equal(event.p, []byte{0, 6, 4, 0x10, 0, 2, 0, 0}) {
		t.Fatalf("optical event status: %x %x", r, event.p)
	}
}
func TestDiscoveryAndResiduals(t *testing.T) {
	c := ready(t, &memoryDisk{p: make([]byte, 8192), ro: true})
	tests := []struct {
		name      string
		cdb       []byte
		n, actual int
		verify    func(*testing.T, []byte)
	}{
		{"inquiry", []byte{0x12, 0, 0, 0, 96, 0}, 96, 36, func(t *testing.T, p []byte) {
			if string(p[8:36]) != "Msft    Virtual Disk    1.0 " || p[0] != 0 {
				t.Fatal(p)
			}
		}},
		{"vpd-pages", []byte{0x12, 1, 0, 0, 255, 0}, 255, 7, func(t *testing.T, p []byte) {
			if !bytes.Equal(p[4:7], []byte{0, 0x80, 0x83}) {
				t.Fatal(p)
			}
		}},
		{"serial", []byte{0x12, 1, 0x80, 0, 255, 0}, 255, 16, func(t *testing.T, p []byte) {
			if string(p[4:16]) != "test-disk-01" {
				t.Fatal(p)
			}
		}},
		{"identity", []byte{0x12, 1, 0x83, 0, 255, 0}, 255, 28, func(t *testing.T, p []byte) {
			if string(p[8:28]) != "Msft    test-disk-01" {
				t.Fatal(p)
			}
		}},
		{"cap10", []byte{0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 8, 8, func(t *testing.T, p []byte) {
			if be.Uint32(p[:4]) != 15 || be.Uint32(p[4:8]) != 512 {
				t.Fatal(p)
			}
		}},
		{"cap16", []byte{0x9e, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0}, 32, 32, func(t *testing.T, p []byte) {
			if be.Uint64(p[:8]) != 15 || be.Uint32(p[8:12]) != 512 {
				t.Fatal(p)
			}
		}},
		{"luns", []byte{0xa0, 0, 0, 0, 0, 0, 0, 0, 0, 16, 0, 0}, 16, 16, func(t *testing.T, p []byte) {
			if be.Uint32(p[:4]) != 8 || !zero(p[8:16]) {
				t.Fatal(p)
			}
		}},
		{"mode6", []byte{0x1a, 8, 8, 0, 24, 0}, 24, 24, func(t *testing.T, p []byte) {
			if p[2]&0x80 == 0 || p[4] != 8 || p[6]&4 != 0 {
				t.Fatal(p)
			}
		}},
		{"control6", []byte{0x1a, 8, 0x0a, 0, 64, 0}, 64, 16, func(t *testing.T, p []byte) {
			if p[0] != 15 || p[2]&0x80 == 0 || p[4] != 0x0a || p[5] != 0x0a || !zero(p[6:16]) {
				t.Fatal(p)
			}
		}},
		{"control10-truncated", []byte{0x5a, 8, 0x0a, 0, 0, 0, 0, 0, 10, 0}, 32, 10, func(t *testing.T, p []byte) {
			if be.Uint16(p[:2]) != 18 || p[8] != 0x0a || p[9] != 0x0a {
				t.Fatal(p)
			}
		}},
		{"mode10", []byte{0x5a, 0, 0x3f, 0, 0, 0, 0, 0, 64, 0}, 64, 60, func(t *testing.T, p []byte) {
			if be.Uint16(p[:2]) != 58 || p[3]&0x80 == 0 || p[7] != 8 || p[14] != 2 || p[16] != 8 || p[36] != 0x0a || p[37] != 0x0a || p[48] != 0x1c || p[50] != 8 {
				t.Fatal(p)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := &buffer{p: bytes.Repeat([]byte{0xab}, tt.n)}
			out := raw(t, c, srb(tt.cdb, DataRead, tt.n), b)
			if out[14] != 1 || le.Uint32(out[24:28]) != uint32(tt.actual) {
				t.Fatalf("%x", out)
			}
			tt.verify(t, b.p)
			if !bytes.Equal(b.p[tt.actual:], bytes.Repeat([]byte{0xab}, tt.n-tt.actual)) {
				t.Fatal("wrote beyond actual transfer")
			}
		})
	}
}
func TestSCSIFailuresAndSense(t *testing.T) {
	d := &memoryDisk{p: make([]byte, 4096), ro: true}
	c := ready(t, d)
	tests := []struct {
		p        []byte
		b        *buffer
		key, asc byte
	}{
		{srb([]byte{0x2a, 0, 0, 0, 0, 0, 0, 0, 1, 0}, DataWrite, 512), &buffer{p: make([]byte, 512)}, 7, 0x27},
		{srb([]byte{0x28, 0, 0, 0, 0, 8, 0, 0, 1, 0}, DataRead, 512), &buffer{p: make([]byte, 512)}, 5, 0x21},
		{srb([]byte{0x88, 0, 255, 255, 255, 255, 255, 255, 255, 255, 0, 0, 0, 1, 0, 0}, DataRead, 512), &buffer{p: make([]byte, 512)}, 5, 0x21},
		{srb([]byte{0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0}, DataWrite, 512), &buffer{p: make([]byte, 512)}, 5, 0x24},
		{srb([]byte{0xff, 0, 0, 0, 0, 0}, DataUnknown, 0), nil, 5, 0x24},
		{srb([]byte{0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0}, DataUnknown, 0), nil, 5, 0x20},
	}
	for _, tt := range tests {
		var b Buffer
		if tt.b != nil {
			b = tt.b
		}
		check(t, raw(t, c, tt.p, b), tt.key, tt.asc)
	}
	if d.reads+d.writes != 0 {
		t.Fatal("failed requests touched disk")
	}
	p := srb([]byte{0, 0, 0, 0, 0, 0}, DataUnknown, 0)
	p[18] = 1 // target 1
	missing := raw(t, c, p, nil)
	if le.Uint32(missing[8:]) != 0xc00000c0 || missing[14] != 0x20 {
		t.Fatalf("absent target: %x", missing)
	}
	b := &buffer{p: make([]byte, 18)}
	out := raw(t, c, srb([]byte{3, 0, 0, 0, 18, 0}, DataRead, 18), b)
	if out[14] != 1 || b.p[2] != 5 || b.p[12] != 0x20 {
		t.Fatalf("%x %x", out, b.p)
	}
	raw(t, c, srb([]byte{3, 0, 0, 0, 18, 0}, DataRead, 18), b)
	if b.p[2] != 0 {
		t.Fatal("sense not cleared")
	}
}
func TestHostIOFailures(t *testing.T) {
	for _, kind := range []string{"short-read", "short-write", "sync", "dma-read", "dma-write"} {
		t.Run(kind, func(t *testing.T) {
			d := &memoryDisk{p: make([]byte, 4096)}
			c := ready(t, d)
			b := &buffer{p: make([]byte, 512)}
			cmd := []byte{0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0}
			dir := byte(DataRead)
			switch kind {
			case "short-read":
				d.shortRead = true
			case "short-write":
				d.shortWrite = true
				cmd[0] = 0x2a
				dir = DataWrite
			case "sync":
				d.failSync = true
				cmd = []byte{0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0}
				dir = DataUnknown
				b.p = nil
			case "dma-read":
				b.failRead = true
				cmd[0] = 0x2a
				dir = DataWrite
			case "dma-write":
				b.failWrite = true
			}
			out, err := c.Process(srb(cmd, dir, len(b.p)), b)
			if kind == "dma-read" || kind == "dma-write" {
				if err == nil {
					t.Fatal("DMA failure must stop transport")
				}
				if d.writes != 0 {
					t.Fatal("DMA failure wrote disk")
				}
			} else if err != nil || out[14] != 0x84 || le.Uint32(out[24:28]) != 0 {
				t.Fatalf("%v %x", err, out)
			}
		})
	}
}
func TestMalformedRequests(t *testing.T) {
	for _, mutation := range []string{"size", "flags", "status", "srb-size", "cdb-length", "sense-length", "dma-length", "direction-flags", "limit"} {
		t.Run(mutation, func(t *testing.T) {
			d := &memoryDisk{p: make([]byte, 4096)}
			c := ready(t, d)
			p := srb([]byte{0x2a, 0, 0, 0, 0, 0, 0, 0, 1, 0}, DataWrite, 512)
			b := &buffer{p: make([]byte, 512)}
			switch mutation {
			case "size":
				p = p[:63]
			case "flags":
				p[4] = 0
			case "status":
				p[8] = 1
			case "srb-size":
				p[12] = 51
			case "cdb-length":
				p[20] = 17
			case "sense-length":
				p[21] = 21
			case "dma-length":
				b.p = b.p[:511]
			case "direction-flags":
				p[52] = 0x40
			case "limit":
				b.p = make([]byte, MaxTransfer+1)
			}
			out, err := c.Process(p, b)
			if err == nil && le.Uint32(out[8:12]) == 0 {
				t.Fatalf("accepted %s", mutation)
			}
			if d.writes+d.reads != 0 {
				t.Fatal("malformed request reached disk")
			}
		})
	}
}
func FuzzRequest(f *testing.F) {
	f.Add(srb([]byte{0x28, 0, 0, 0, 0, 0, 0, 0, 1, 0}, DataRead, 512), uint16(512))
	f.Add(request(OpBegin), uint16(0))
	f.Fuzz(func(t *testing.T, p []byte, n uint16) {
		d := &memoryDisk{p: make([]byte, 4096)}
		c := ready(t, d)
		b := &buffer{p: make([]byte, int(n))}
		before := append([]byte(nil), p...)
		_, _ = c.Process(p, b)
		if !bytes.Equal(before, p) {
			t.Fatal("mutated request")
		}
	})
}

func TestFirmwareStorageHandshake(t *testing.T) {
	c, err := New(&memoryDisk{p: make([]byte, 4096)}, "test")
	if err != nil {
		t.Fatal(err)
	}
	begin := request(OpBegin)[:FirmwareHandshakeSize]
	reply, err := c.Process(begin, nil)
	if err != nil || le.Uint32(reply[8:]) != 0 {
		t.Fatalf("short begin: %x %v", reply, err)
	}
	version := request(OpVersion)[:FirmwareHandshakeSize]
	le.PutUint16(version[12:], FirmwareProtocolVersion)
	reply, err = c.Process(version, nil)
	if err != nil || le.Uint32(reply[8:]) != 0 || le.Uint16(reply[12:]) != FirmwareProtocolVersion {
		t.Fatalf("firmware version: %x %v", reply, err)
	}
	for _, op := range []uint32{OpProperties, OpEnd} {
		reply, err = c.Process(request(op), nil)
		if err != nil || le.Uint32(reply[8:]) != 0 {
			t.Fatalf("handshake operation %d: %x %v", op, reply, err)
		}
	}
	if c.Snapshot().Phase != "ready" {
		t.Fatal(c.Snapshot())
	}
	if _, err = c.Process(request(OpExecute)[:FirmwareHandshakeSize], nil); err == nil {
		t.Fatal("short execute accepted")
	}
}

func TestFirmwareReportLunsCompatibility(t *testing.T) {
	c, err := New(&memoryDisk{p: make([]byte, 4096)}, "test")
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range []uint32{OpBegin, OpVersion, OpProperties, OpEnd} {
		p := request(op)
		if op == OpVersion {
			le.PutUint16(p[12:], FirmwareProtocolVersion)
		}
		out, err := c.Process(p, nil)
		if err != nil || le.Uint32(out[8:]) != 0 {
			t.Fatalf("init: %x %v", out, err)
		}
	}
	cdb := []byte{0xa0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	for _, target := range []byte{0, 1} {
		p := srb(cdb, DataRead, 2048)
		p[18] = target
		le.PutUint32(p[52:], 0)
		buf := &buffer{p: make([]byte, 2048)}
		out, err := c.Process(p, buf)
		if err != nil || out[14] != 1 {
			t.Fatalf("target %d: %x %v", target, out, err)
		}
		want := uint32(8)
		if target == 1 {
			want = 0
		}
		if got := be.Uint32(buf.p[:4]); got != want {
			t.Fatalf("target %d LUN length=%d", target, got)
		}
	}
	p := srb(append([]byte(nil), cdb...), DataRead, 2048)
	p[18] = 1
	p[28+1] = 1
	le.PutUint32(p[52:], 0)
	out, err := c.Process(p, &buffer{p: make([]byte, 2048)})
	if err != nil || out[15] != 2 {
		t.Fatalf("malformed report LUNS: %x %v", out, err)
	}
}

func TestAbsentTargetInquiry(t *testing.T) {
	c := ready(t, &memoryDisk{p: make([]byte, 4096)})
	for _, addressByte := range []int{17, 18, 19} {
		for _, size := range []int{0, 1, 4, 5, 36, 96} {
			p := srb([]byte{0x12, 0, 0, 0, byte(size), 0}, DataRead, size)
			p[addressByte] = 1
			data := &buffer{p: bytes.Repeat([]byte{0xaa}, size)}
			out, err := c.Process(p, data)
			actual := min(size, 36)
			want := bytes.Repeat([]byte{0xaa}, size)
			clear(want[:actual])
			if actual > 0 {
				want[0] = 0x7f
			}
			if actual >= 5 {
				want[4] = 31
			}
			if err != nil || out[14] != 1 || out[15] != 0 || le.Uint32(out[24:28]) != uint32(actual) || !bytes.Equal(data.p, want) {
				t.Fatalf("absent inquiry address byte %d size %d: %x %x %v", addressByte, size, out, data.p, err)
			}
		}
	}
	p := srb([]byte{0x12, 0, 0, 0, 5, 0}, DataRead, 36)
	p[18] = 1
	data := &buffer{p: bytes.Repeat([]byte{0xaa}, 36)}
	out, err := c.Process(p, data)
	if err != nil || out[14] != 1 || le.Uint32(out[24:28]) != 5 ||
		!bytes.Equal(data.p[:5], []byte{0x7f, 0, 0, 0, 31}) || !bytes.Equal(data.p[5:], bytes.Repeat([]byte{0xaa}, 31)) {
		t.Fatalf("absent inquiry allocation limit: %x %x %v", out, data.p, err)
	}
}

func TestEmptyTargetReportLuns(t *testing.T) {
	c := ready(t, &memoryDisk{p: make([]byte, 4096)})
	p := srb([]byte{0xa0, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0}, DataRead, 32)
	p[17] = 1 // An absent SCSI path also reports an empty LUN list.
	data := &buffer{p: bytes.Repeat([]byte{0xaa}, 32)}
	out, err := c.Process(p, data)
	if err != nil || out[14] != 1 || le.Uint32(out[24:]) != 8 || !bytes.Equal(data.p[:8], make([]byte, 8)) {
		t.Fatalf("empty target report LUNS: %x %x %v", out, data.p, err)
	}
}

type discardTestDisk struct {
	*memoryDisk
	supported bool
	fail      bool
	failAt    int
	calls     int
}

func (d *discardTestDisk) DiscardSupported() bool { return d.supported }
func (d *discardTestDisk) Discard(offset, length int64) error {
	d.calls++
	if d.fail || d.failAt == d.calls {
		return errors.New("discard failed")
	}
	clear(d.p[offset : offset+length])
	return nil
}

func TestSCSIUnmapMultipleRanges(t *testing.T) {
	newRequest := func(count int) ([]byte, []byte) {
		p := make([]byte, 8+16*count)
		be.PutUint16(p, uint16(len(p)-2))
		be.PutUint16(p[2:], uint16(len(p)-8))
		cdb := make([]byte, 10)
		cdb[0] = 0x42
		be.PutUint16(cdb[7:9], uint16(len(p)))
		return cdb, p
	}
	set := func(p []byte, index int, lba uint64, blocks uint32) {
		off := 8 + 16*index
		be.PutUint64(p[off:], lba)
		be.PutUint32(p[off+8:], blocks)
	}
	for _, tc := range []struct {
		name     string
		mutate   func([]byte)
		key, asc byte
		calls    int
	}{
		{"valid", func([]byte) {}, 0, 0, 2},
		{"invalid second range", func(p []byte) { set(p, 1, 15, 2) }, 5, 0x21, 0},
		{"reserved in second range", func(p []byte) { p[36] = 1 }, 5, 0x26, 0},
		{"excess total", func(p []byte) { set(p, 1, 0, maxUnmapBytes/BlockSize) }, 5, 0x26, 0},
		{"zero length ignored", func(p []byte) { set(p, 1, ^uint64(0), 0) }, 0, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &discardTestDisk{memoryDisk: &memoryDisk{p: bytes.Repeat([]byte{0x5a}, 16*BlockSize)}, supported: true}
			c, err := New(d, "multi-unmap")
			if err != nil {
				t.Fatal(err)
			}
			cdb, p := newRequest(2)
			set(p, 0, 2, 2)
			set(p, 1, 8, 2)
			tc.mutate(p)
			result, err := c.command(cdb, DataWrite, len(p), &buffer{p: p})
			if err != nil || result.key != tc.key || result.asc != tc.asc || d.calls != tc.calls {
				t.Fatalf("result=%+v err=%v calls=%d", result, err, d.calls)
			}
			if tc.calls == 0 && !bytes.Equal(d.p, bytes.Repeat([]byte{0x5a}, len(d.p))) {
				t.Fatal("invalid list changed disk")
			}
			if tc.calls > 0 && (!bytes.Equal(d.p[2*BlockSize:4*BlockSize], make([]byte, 2*BlockSize)) || d.p[BlockSize] != 0x5a || d.p[4*BlockSize] != 0x5a) {
				t.Fatal("first range incorrect")
			}
			if tc.calls == 2 && (!bytes.Equal(d.p[8*BlockSize:10*BlockSize], make([]byte, 2*BlockSize)) || d.p[7*BlockSize] != 0x5a || d.p[10*BlockSize] != 0x5a) {
				t.Fatal("second range incorrect")
			}
		})
	}
	d := &discardTestDisk{memoryDisk: &memoryDisk{p: bytes.Repeat([]byte{0x5a}, 16*BlockSize)}, supported: true, failAt: 2}
	c, err := New(d, "failed-unmap")
	if err != nil {
		t.Fatal(err)
	}
	cdb, p := newRequest(2)
	set(p, 0, 2, 2)
	set(p, 1, 8, 2)
	result, err := c.command(cdb, DataWrite, len(p), &buffer{p: p})
	if err != nil || result.key != 3 || result.asc != 0x0c || d.calls != 2 || d.p[2*BlockSize] != 0 || d.p[8*BlockSize] != 0x5a {
		t.Fatalf("backend failure: %+v %v", result, err)
	}
	cdb, p = newRequest(maxUnmapDescriptors)
	result, err = c.command(cdb, DataWrite, len(p), &buffer{p: p})
	if err != nil || result.key != 0 || d.calls != 2 {
		t.Fatalf("maximum descriptors: %+v %v", result, err)
	}
	cdb, p = newRequest(maxUnmapDescriptors + 1)
	result, err = c.command(cdb, DataWrite, len(p), &buffer{p: p})
	if err != nil || result.key != 5 || result.asc != 0x26 || d.calls != 2 {
		t.Fatalf("too many descriptors: %+v %v", result, err)
	}
}

func TestSCSIUnmap(t *testing.T) {
	d := &discardTestDisk{memoryDisk: &memoryDisk{p: bytes.Repeat([]byte{0x5a}, 4096)}, supported: true}
	c, err := New(d, "discard-test")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		page  byte
		size  int
		check func([]byte) bool
	}{
		{0, 9, func(p []byte) bool { return bytes.Equal(p[4:9], []byte{0, 0x80, 0x83, 0xb0, 0xb2}) }},
		{0xb0, 64, func(p []byte) bool {
			return be.Uint32(p[20:24]) == maxUnmapBytes/BlockSize && be.Uint32(p[24:28]) == maxUnmapDescriptors
		}},
		{0xb2, 8, func(p []byte) bool { return p[5] == 0x84 && p[6] == 2 }},
	} {
		result, err := c.command([]byte{0x12, 1, tc.page, 0, byte(tc.size), 0}, DataRead, tc.size, nil)
		if err != nil || result.key != 0 || len(result.data) != tc.size || !tc.check(result.data) {
			t.Fatalf("VPD %#x: %+v %v", tc.page, result, err)
		}
	}
	cdb := []byte{0x42, 0, 0, 0, 0, 0, 0, 0, 24, 0}
	param := make([]byte, 24)
	be.PutUint16(param, 22)
	be.PutUint16(param[2:], 16)
	be.PutUint64(param[8:], 2)
	be.PutUint32(param[16:], 2)
	r, err := c.command(cdb, DataWrite, len(param), &buffer{p: param})
	if err != nil || r.key != 0 || d.calls != 1 || !bytes.Equal(d.p[1024:2048], make([]byte, 1024)) || d.p[1023] != 0x5a || d.p[2048] != 0x5a {
		t.Fatalf("discard: %+v %v calls=%d", r, err, d.calls)
	}
	be.PutUint64(param[8:], 7)
	if r, err = c.command(cdb, DataWrite, len(param), &buffer{p: param}); err != nil || r.key != 5 || r.asc != 0x21 || d.calls != 1 {
		t.Fatalf("out of bounds: %+v %v", r, err)
	}
	be.PutUint64(param[8:], 2)
	param[20] = 1
	if r, err = c.command(cdb, DataWrite, len(param), &buffer{p: param}); err != nil || r.key != 5 || r.asc != 0x26 || d.calls != 1 {
		t.Fatalf("reserved field: %+v %v", r, err)
	}
	param[20] = 0
	d.fail = true
	if r, err = c.command(cdb, DataWrite, len(param), &buffer{p: param}); err != nil || r.key != 3 || d.calls != 2 {
		t.Fatalf("backend failure: %+v %v", r, err)
	}
	d.supported = false
	unsupported, unsupportedErr := c.command([]byte{0x12, 1, 0xb2, 0, 8, 0}, DataRead, 8, nil)
	if unsupportedErr != nil || unsupported.key != 5 || unsupported.asc != 0x24 {
		t.Fatalf("unsupported VPD: %+v %v", unsupported, unsupportedErr)
	}
	if r, err = c.command(cdb, DataWrite, len(param), &buffer{p: param}); err != nil || r.key != 5 || r.asc != 0x20 {
		t.Fatalf("unsupported backend: %+v %v", r, err)
	}
}

func TestSCSI4KGeometryAndDiscardLimits(t *testing.T) {
	d := &discardTestDisk{memoryDisk: &memoryDisk{p: bytes.Repeat([]byte{0x5a}, 4*4096)}, supported: true}
	if _, err := NewWithBlockSize(d, "disk", 1024); err == nil {
		t.Fatal("accepted unsupported logical block size")
	}
	if _, err := NewWithBlockSize(&memoryDisk{p: make([]byte, 4097)}, "disk", 4096); err == nil {
		t.Fatal("accepted unaligned capacity")
	}
	c, err := NewWithBlockSize(d, "disk", 4096)
	if err != nil {
		t.Fatal(err)
	}
	cap16, err := c.command([]byte{0x9e, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0}, DataRead, 32, nil)
	if err != nil || cap16.key != 0 || be.Uint64(cap16.data[:8]) != 3 || be.Uint32(cap16.data[8:12]) != 4096 {
		t.Fatalf("4 KiB capacity: %+v %v", cap16, err)
	}
	badRead, err := c.command([]byte{0x28, 0, 0, 0, 0, 4, 0, 0, 1, 0}, DataRead, 4096, &buffer{p: make([]byte, 4096)})
	if err != nil || badRead.key != 5 || badRead.asc != 0x21 {
		t.Fatalf("4 KiB out-of-range read: %+v %v", badRead, err)
	}
	limits, err := c.command([]byte{0x12, 1, 0xb0, 0, 64, 0}, DataRead, 64, nil)
	if err != nil || limits.key != 0 || be.Uint32(limits.data[20:24]) != 16384 {
		t.Fatalf("4 KiB discard limits: %+v %v", limits, err)
	}
	param := make([]byte, 24)
	be.PutUint16(param, 22)
	be.PutUint16(param[2:], 16)
	be.PutUint64(param[8:], 1)
	be.PutUint32(param[16:], 2)
	cdb := []byte{0x42, 0, 0, 0, 0, 0, 0, 0, 24, 0}
	result, err := c.command(cdb, DataWrite, len(param), &buffer{p: param})
	if err != nil || result.key != 0 || d.calls != 1 || !bytes.Equal(d.p[4096:12288], make([]byte, 8192)) || d.p[4095] != 0x5a || d.p[12288] != 0x5a {
		t.Fatalf("4 KiB discard: %+v %v calls=%d", result, err, d.calls)
	}
	be.PutUint32(param[16:], 16385)
	result, err = c.command(cdb, DataWrite, len(param), &buffer{p: param})
	if err != nil || result.key != 5 || result.asc != 0x26 || d.calls != 1 {
		t.Fatalf("oversized 4 KiB discard: %+v %v", result, err)
	}
}
