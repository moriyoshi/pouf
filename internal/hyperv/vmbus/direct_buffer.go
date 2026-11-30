// SPDX-License-Identifier: MIT OR Apache-2.0

package vmbus

import "io"

// DirectBuffer is a bounded, request-scoped view of a copied GPA-direct
// descriptor. Reads use the snapshot taken before ring consumption; writes go
// to validated guest RAM. The owner must Close after completing the request.
// Channel close, rescind, reset, or reopen invalidates the view automatically.
// Memory failures can cause partial writes; the owner must fault the device
// rather than retry an operation whose effects may have committed.
type DirectBuffer struct {
	bus        *Bus
	channel    uint32
	generation uint64
	segments   []directSegment
	snapshot   []byte
	closed     bool
}

func (d *DirectBuffer) Len() int { return len(d.snapshot) }
func (d *DirectBuffer) valid() bool {
	c := d.bus.find(d.channel)
	return !d.closed && d.bus.connected && c != nil && c.open && !c.rescinded && !c.released && c.generation == d.generation
}
func (d *DirectBuffer) Close() error {
	d.bus.mu.Lock()
	defer d.bus.mu.Unlock()
	if d.closed {
		return ErrClosed
	}
	d.closed = true
	delete(d.bus.directBuffers, d)
	return nil
}
func (d *DirectBuffer) ReadAt(p []byte, offset int64) (int, error) {
	d.bus.mu.Lock()
	defer d.bus.mu.Unlock()
	if !d.valid() {
		return 0, ErrClosed
	}
	if offset < 0 || uint64(offset) > uint64(len(d.snapshot)) || uint64(len(p)) > uint64(len(d.snapshot))-uint64(offset) {
		return 0, io.EOF
	}
	return copy(p, d.snapshot[offset:]), nil
}
func (d *DirectBuffer) WriteAt(p []byte, offset int64) (int, error) {
	d.bus.mu.Lock()
	defer d.bus.mu.Unlock()
	if !d.valid() {
		return 0, ErrClosed
	}
	if offset < 0 || uint64(offset) > uint64(len(d.snapshot)) || uint64(len(p)) > uint64(len(d.snapshot))-uint64(offset) {
		return 0, io.ErrShortWrite
	}
	if len(p) == 0 {
		return 0, nil
	}
	start, remaining, skip := offset, len(p), int(offset)
	// Validate every target before committing any writes.
	for _, seg := range d.segments {
		if skip >= seg.size {
			skip -= seg.size
			continue
		}
		n := min(remaining, seg.size-skip)
		if err := d.bus.memory.Validate(seg.gpa+uint64(skip), uint64(n)); err != nil {
			return 0, err
		}
		remaining -= n
		skip = 0
		if remaining == 0 {
			break
		}
	}
	if remaining != 0 {
		return 0, io.ErrShortWrite
	}
	skip = int(offset)
	written := 0
	for _, seg := range d.segments {
		if skip >= seg.size {
			skip -= seg.size
			continue
		}
		n := min(len(p)-written, seg.size-skip)
		if err := d.bus.memory.Write(seg.gpa+uint64(skip), p[written:written+n]); err != nil {
			return written, err
		}
		copy(d.snapshot[int(start)+written:], p[written:written+n])
		written += n
		skip = 0
		if written == len(p) {
			break
		}
	}
	return written, nil
}
