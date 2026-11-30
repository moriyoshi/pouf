// SPDX-License-Identifier: MIT OR Apache-2.0

package network

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sync"
	"testing"
	"time"
)

type pcapRec struct {
	sec, usec, incl, orig uint32
	data                  []byte
}

// parsePcap decodes a classic little-endian pcap file independently of the writer.
func parsePcap(t *testing.T, b []byte) []pcapRec {
	t.Helper()
	if len(b) < 24 {
		t.Fatalf("pcap shorter than its global header: %d", len(b))
	}
	if m := binary.LittleEndian.Uint32(b); m != 0xa1b2c3d4 {
		t.Fatalf("magic %#x", m)
	}
	if maj, min := binary.LittleEndian.Uint16(b[4:]), binary.LittleEndian.Uint16(b[6:]); maj != 2 || min != 4 {
		t.Fatalf("version %d.%d", maj, min)
	}
	if z, s := binary.LittleEndian.Uint32(b[8:]), binary.LittleEndian.Uint32(b[12:]); z != 0 || s != 0 {
		t.Fatalf("thiszone %d sigfigs %d", z, s)
	}
	if sl, lt := binary.LittleEndian.Uint32(b[16:]), binary.LittleEndian.Uint32(b[20:]); sl != 65535 || lt != 1 {
		t.Fatalf("snaplen %d linktype %d", sl, lt)
	}
	var recs []pcapRec
	b = b[24:]
	for len(b) > 0 {
		if len(b) < 16 {
			t.Fatalf("truncated record header: %d bytes", len(b))
		}
		r := pcapRec{
			sec: binary.LittleEndian.Uint32(b), usec: binary.LittleEndian.Uint32(b[4:]),
			incl: binary.LittleEndian.Uint32(b[8:]), orig: binary.LittleEndian.Uint32(b[12:]),
		}
		b = b[16:]
		if uint32(len(b)) < r.incl {
			t.Fatalf("truncated record body: want %d have %d", r.incl, len(b))
		}
		r.data, b = b[:r.incl], b[r.incl:]
		recs = append(recs, r)
	}
	return recs
}

func testFrame(n int, fill byte) []byte { return bytes.Repeat([]byte{fill}, n) }

func TestPcapHeaderAndRecordsByteExact(t *testing.T) {
	var buf bytes.Buffer
	p := NewPcapWriter(&buf, 0)
	p.now = func() time.Time { return time.Unix(1700000000, 123456789) }
	f1, f2 := testFrame(60, 0xaa), testFrame(1514, 0xbb)
	p.WriteFrame(f1)
	p.WriteFrame(f2)

	want := []byte{
		0xd4, 0xc3, 0xb2, 0xa1, // magic, little-endian
		2, 0, 4, 0, // version 2.4
		0, 0, 0, 0, 0, 0, 0, 0, // thiszone, sigfigs
		0xff, 0xff, 0, 0, // snaplen 65535
		1, 0, 0, 0, // LINKTYPE_ETHERNET
	}
	rec := func(frame []byte) []byte {
		h := make([]byte, 16)
		binary.LittleEndian.PutUint32(h, 1700000000)
		binary.LittleEndian.PutUint32(h[4:], 123456) // microseconds
		binary.LittleEndian.PutUint32(h[8:], uint32(len(frame)))
		binary.LittleEndian.PutUint32(h[12:], uint32(len(frame)))
		return append(h, frame...)
	}
	want = append(append(want, rec(f1)...), rec(f2)...)
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("pcap bytes differ (got %d, want %d)", buf.Len(), len(want))
	}
	recs := parsePcap(t, buf.Bytes())
	if len(recs) != 2 || !bytes.Equal(recs[0].data, f1) || !bytes.Equal(recs[1].data, f2) {
		t.Fatalf("records: %d", len(recs))
	}
	s := p.Stats()
	if s.Frames != 2 || s.Bytes != uint64(len(want)) || s.Dropped != 0 || s.Error != "" {
		t.Fatalf("stats: %+v", s)
	}
}

func TestPcapSnapLenTruncatesButKeepsOriginalLength(t *testing.T) {
	var buf bytes.Buffer
	p := NewPcapWriter(&buf, 1<<20)
	p.WriteFrame(testFrame(PcapSnapLen+100, 1))
	recs := parsePcap(t, buf.Bytes())
	if len(recs) != 1 || recs[0].incl != PcapSnapLen || recs[0].orig != PcapSnapLen+100 {
		t.Fatalf("record: %+v", recs)
	}
}

func TestPcapCapAndDropAccounting(t *testing.T) {
	var buf bytes.Buffer
	// Room for the 24-byte header and exactly two 36-byte records.
	p := NewPcapWriter(&buf, 24+2*36)
	p.WriteFrame(testFrame(20, 1))
	p.WriteFrame(testFrame(20, 2))
	p.WriteFrame(testFrame(20, 3))
	// The cap is sticky: a smaller frame that would fit is still dropped.
	p.WriteFrame(testFrame(1, 4))
	s := p.Stats()
	if s.Frames != 2 || s.Dropped != 2 || s.Bytes != 96 || s.Error != "" {
		t.Fatalf("stats: %+v", s)
	}
	if recs := parsePcap(t, buf.Bytes()); len(recs) != 2 || int64(buf.Len()) != 96 {
		t.Fatalf("file has %d records, %d bytes", len(recs), buf.Len())
	}
}

type failingWriter struct {
	okWrites int
	n        int
}

func (w *failingWriter) Write(b []byte) (int, error) {
	w.n++
	if w.n > w.okWrites {
		return 0, errors.New("disk full")
	}
	return len(b), nil
}

func TestPcapWriteErrorDisablesCaptureWithoutPanic(t *testing.T) {
	p := NewPcapWriter(&failingWriter{okWrites: 2}, 0) // header + one record
	for i := 0; i < 5; i++ {
		p.WriteFrame(testFrame(30, 1))
	}
	s := p.Stats()
	if s.Frames != 1 || s.Error != "disk full" || s.Dropped != 0 {
		t.Fatalf("stats: %+v", s)
	}
	// A header write failure is recorded too.
	if s := NewPcapWriter(&failingWriter{}, 0).Stats(); s.Error == "" {
		t.Fatal("header failure not recorded")
	}
}

func TestPcapNilWriterIsNoop(t *testing.T) {
	var p *PcapWriter
	p.WriteFrame(testFrame(20, 1))
	if s := p.Stats(); s != (PcapStats{}) {
		t.Fatalf("stats: %+v", s)
	}
}

func TestPcapConcurrentWriters(t *testing.T) {
	var buf bytes.Buffer
	p := NewPcapWriter(&buf, 0)
	const writers, per = 8, 200
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < per; i++ {
				p.WriteFrame(testFrame(20+w, byte(w)))
				_ = p.Stats()
			}
		}(w)
	}
	wg.Wait()
	recs := parsePcap(t, buf.Bytes())
	if len(recs) != writers*per || p.Stats().Frames != writers*per {
		t.Fatalf("records %d, stats %+v", len(recs), p.Stats())
	}
	for _, r := range recs {
		// Each record is intact: uniform fill matching its length.
		w := byte(len(r.data) - 20)
		if !bytes.Equal(r.data, testFrame(len(r.data), w)) {
			t.Fatal("interleaved or corrupt record")
		}
	}
}

func TestPcapStreamTapReassemblesFramesAndStopsOnBadLength(t *testing.T) {
	var buf bytes.Buffer
	p := NewPcapWriter(&buf, 0)
	tap := p.StreamTap()
	var stream []byte
	frames := [][]byte{testFrame(60, 1), testFrame(100, 2)}
	for _, f := range frames {
		stream = binary.BigEndian.AppendUint32(stream, uint32(len(f)))
		stream = append(stream, f...)
	}
	for i := 0; i < len(stream); i += 7 { // arbitrary chunking
		end := min(i+7, len(stream))
		if n, err := tap.Write(stream[i:end]); n != end-i || err != nil {
			t.Fatalf("tap write: %d %v", n, err)
		}
	}
	// An invalid length ends recording but never errors.
	if n, err := tap.Write([]byte{0, 0, 0, 3, 9, 9, 9}); n != 7 || err != nil {
		t.Fatalf("tap write: %d %v", n, err)
	}
	recs := parsePcap(t, buf.Bytes())
	if len(recs) != 2 || !bytes.Equal(recs[0].data, frames[0]) || !bytes.Equal(recs[1].data, frames[1]) {
		t.Fatalf("records: %d", len(recs))
	}
}
