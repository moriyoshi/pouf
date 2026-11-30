// SPDX-License-Identifier: MIT OR Apache-2.0

package network

import (
	"encoding/binary"
	"io"
	"sync"
	"time"
)

// Classic libpcap capture file format (little-endian, microsecond timestamps),
// as publicly documented by the IETF "PCAP Capture File Format" draft and the
// tcpdump.org link-layer header type registry.
const (
	pcapMagic        = 0xa1b2c3d4
	pcapVersionMajor = 2
	pcapVersionMinor = 4
	// PcapSnapLen is the snapshot length written to the file header; longer
	// frames are truncated, keeping their original length in the record.
	PcapSnapLen = 65535
	// LinkTypeEthernet is LINKTYPE_ETHERNET.
	LinkTypeEthernet = 1
	pcapFileHeader   = 24
	pcapRecordHeader = 16
	// DefaultPcapMaxBytes bounds a capture file when no cap is given.
	DefaultPcapMaxBytes int64 = 64 << 20
)

// PcapStats summarizes a PcapWriter.
type PcapStats struct {
	Frames  uint64 // frames written to the file
	Bytes   uint64 // bytes written to the file, including headers
	Dropped uint64 // frames not written because the cap was reached
	Error   string // first write error; capture is disabled after it
}

// PcapWriter appends Ethernet frames to a classic pcap stream. It is safe for
// concurrent use. It never fails the data path: when the byte cap is reached
// frames are counted as dropped, and a write error disables capture and is
// recorded in the stats. Each frame is written with a single Write call, so
// the file is usable after a crash without a flush. The caller owns the
// underlying writer and closes it after the capturing network is closed.
type PcapWriter struct {
	mu      sync.Mutex
	w       io.Writer
	max     int64
	size    int64
	frames  uint64
	dropped uint64
	full    bool
	err     error
	now     func() time.Time
	scratch []byte
}

// NewPcapWriter writes the global header to w immediately. maxBytes <= 0
// selects DefaultPcapMaxBytes; the cap counts the whole file, headers included.
func NewPcapWriter(w io.Writer, maxBytes int64) *PcapWriter {
	if maxBytes <= 0 {
		maxBytes = DefaultPcapMaxBytes
	}
	p := &PcapWriter{w: w, max: maxBytes, now: time.Now}
	var h [pcapFileHeader]byte
	binary.LittleEndian.PutUint32(h[0:], pcapMagic)
	binary.LittleEndian.PutUint16(h[4:], pcapVersionMajor)
	binary.LittleEndian.PutUint16(h[6:], pcapVersionMinor)
	// h[8:16]: thiszone and sigfigs are zero.
	binary.LittleEndian.PutUint32(h[16:], PcapSnapLen)
	binary.LittleEndian.PutUint32(h[20:], LinkTypeEthernet)
	if n, err := w.Write(h[:]); err != nil {
		p.err = err
	} else if n != len(h) {
		p.err = io.ErrShortWrite
	} else {
		p.size = pcapFileHeader
	}
	return p
}

// WriteFrame records one Ethernet frame with the current time. A nil receiver
// is a no-op so callers need not test for it.
func (p *PcapWriter) WriteFrame(frame []byte) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil {
		return
	}
	incl := len(frame)
	if incl > PcapSnapLen {
		incl = PcapSnapLen
	}
	rec := int64(pcapRecordHeader + incl)
	if p.full || p.size+rec > p.max {
		p.full = true
		p.dropped++
		return
	}
	need := pcapRecordHeader + incl
	if cap(p.scratch) < need {
		p.scratch = make([]byte, need)
	}
	buf := p.scratch[:need]
	t := p.now()
	binary.LittleEndian.PutUint32(buf[0:], uint32(t.Unix()))
	binary.LittleEndian.PutUint32(buf[4:], uint32(t.Nanosecond()/1000))
	binary.LittleEndian.PutUint32(buf[8:], uint32(incl))
	binary.LittleEndian.PutUint32(buf[12:], uint32(len(frame)))
	copy(buf[pcapRecordHeader:], frame[:incl])
	n, err := p.w.Write(buf)
	if err == nil && n != len(buf) {
		err = io.ErrShortWrite
	}
	if err != nil {
		p.err = err
		return
	}
	p.size += rec
	p.frames++
}

// Stats returns a consistent copy of the counters.
func (p *PcapWriter) Stats() PcapStats {
	if p == nil {
		return PcapStats{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	s := PcapStats{Frames: p.frames, Bytes: uint64(p.size), Dropped: p.dropped}
	if p.err != nil {
		s.Error = p.err.Error()
	}
	return s
}

// StreamTap returns a writer that parses QEMU's stream-netdev framing (a
// 32-bit big-endian length before each Ethernet frame) from the bytes written
// to it and records every complete frame. It lets a relay that only sees the
// byte stream capture at the same boundary as an attachment. Use one tap per
// direction. It never returns an error; on an invalid length it stops
// recording.
func (p *PcapWriter) StreamTap() io.Writer { return &streamTap{p: p} }

type streamTap struct {
	p    *PcapWriter
	buf  []byte
	dead bool
}

func (t *streamTap) Write(b []byte) (int, error) {
	n := len(b)
	if t.dead || t.p == nil {
		return n, nil
	}
	t.buf = append(t.buf, b...)
	for {
		if len(t.buf) < 4 {
			return n, nil
		}
		length := int(binary.BigEndian.Uint32(t.buf))
		if length < 14 || length > maxFrame {
			t.dead, t.buf = true, nil
			return n, nil
		}
		if len(t.buf) < 4+length {
			return n, nil
		}
		t.p.WriteFrame(t.buf[4 : 4+length])
		t.buf = t.buf[4+length:]
		if len(t.buf) == 0 {
			t.buf = nil
		}
	}
}
