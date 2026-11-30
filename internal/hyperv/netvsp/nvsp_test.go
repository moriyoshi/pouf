// SPDX-License-Identifier: MIT OR Apache-2.0

package netvsp

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"testing"
)

type testMapping struct {
	data       []byte
	closed     bool
	shortWrite bool
	shortRead  bool
	failClose  bool
}

func TestNVSPRegistersBuffersBeforeNDISVersion(t *testing.T) {
	rx := &testMapping{data: make([]byte, 2*receiveSlotSize)}
	tx := &testMapping{data: make([]byte, 2*sendSlotSize)}
	n, err := NewNVSP([6]byte{2, 0, 0, 0, 0, 1}, testMapper{map[uint32]*testMapping{11: rx, 12: tx}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.Process(reqNVSP(1, NVSPVersion1, NVSPVersion1), nil); err != nil {
		t.Fatal(err)
	}
	register(t, n, 104, 12, 0)
	register(t, n, 101, 11, ReceiveBufferID)
	if _, err := n.Process(reqNVSP(100, 6, 1), nil); err != nil {
		t.Fatal(err)
	}
	// The guest chooses the send-buffer ID and must revoke the same ID.
	if _, err := n.Process(reqNVSP(106, SendBufferID), nil); !errors.Is(err, ErrNVSP) {
		t.Fatalf("wrong ID: %v", err)
	}
	if _, err := n.Process(reqNVSP(106, 0), nil); err != nil {
		t.Fatal(err)
	}
	if err := n.Reset(); err != nil {
		t.Fatal(err)
	}
}

func (m *testMapping) Size() uint32 { return uint32(len(m.data)) }
func (m *testMapping) ReadAt(p []byte, off int64) (int, error) {
	if m.closed || off < 0 || off+int64(len(p)) > int64(len(m.data)) {
		return 0, io.EOF
	}
	if m.shortRead {
		return 0, nil
	}
	return copy(p, m.data[off:]), nil
}
func (m *testMapping) WriteAt(p []byte, off int64) (int, error) {
	if m.closed || off < 0 || off+int64(len(p)) > int64(len(m.data)) {
		return 0, io.ErrShortWrite
	}
	if m.shortWrite {
		return 0, nil
	}
	return copy(m.data[off:], p), nil
}
func (m *testMapping) Close() error {
	if m.failClose {
		return errors.New("pin still held")
	}
	if m.closed {
		return fmt.Errorf("double close")
	}
	m.closed = true
	return nil
}

func TestNVSPResetRetainsFailedMappingAndRejectsStaleCompletion(t *testing.T) {
	rx := &testMapping{data: make([]byte, 2*receiveSlotSize)}
	tx := &testMapping{data: make([]byte, 2*sendSlotSize)}
	mapper := testMapper{map[uint32]*testMapping{11: rx, 12: tx}}
	n, err := NewNVSP([6]byte{2, 0, 0, 0, 0, 1}, mapper)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = n.Process(reqNVSP(1, NVSPVersion1, NVSPVersion1), nil); err != nil {
		t.Fatal(err)
	}
	if _, err = n.Process(reqNVSP(100, 6, 1), nil); err != nil {
		t.Fatal(err)
	}
	register(t, n, 101, 11, ReceiveBufferID)
	id := initNVSP(t, n, rx)
	rx.failClose = true
	if err = n.Reset(); err == nil || rx.closed {
		t.Fatal("failed pin close was lost")
	}
	if _, err = n.Process(reqNVSP(1, NVSPVersion1, NVSPVersion1), nil); !errors.Is(err, ErrFault) {
		t.Fatalf("failed reset did not fault device: %v", err)
	}
	rx.failClose = false
	if err = n.Reset(); err != nil || !rx.closed {
		t.Fatalf("retry reset: %v", err)
	}
	newRX := &testMapping{data: make([]byte, 2*receiveSlotSize)}
	mapper.buffers[11] = newRX
	if _, err = n.Process(reqNVSP(1, NVSPVersion1, NVSPVersion1), nil); err != nil {
		t.Fatal(err)
	}
	if _, err = n.Process(reqNVSP(100, 6, 1), nil); err != nil {
		t.Fatal(err)
	}
	register(t, n, 101, 11, ReceiveBufferID)
	newID := initNVSP(t, n, newRX)
	if id == newID {
		t.Fatal("transaction ID reused across reset")
	}
	if err = n.CompleteIndication(id, nvspStatus(108, nvspOK)); !errors.Is(err, ErrNVSP) {
		t.Fatalf("stale completion accepted: %v", err)
	}
	if err = n.CompleteIndication(newID, nvspStatus(108, nvspOK)); err != nil {
		t.Fatal(err)
	}
	if err = n.Reset(); err != nil {
		t.Fatal(err)
	}
}

type testMapper struct{ buffers map[uint32]*testMapping }

func (m testMapper) Acquire(id uint32) (Mapping, error) {
	b, ok := m.buffers[id]
	if !ok || b.closed {
		return nil, ErrNVSP
	}
	return b, nil
}
func reqNVSP(kind uint32, fields ...uint32) []byte {
	p := nvspMessage(kind, 32)
	for i, v := range fields {
		le.PutUint32(p[4+i*4:], v)
	}
	return p
}
func register(t *testing.T, n *NVSP, kind uint32, handle uint32, id uint16) NVSPResult {
	t.Helper()
	p := reqNVSP(kind, handle)
	le.PutUint16(p[8:], id)
	r, err := n.Process(p, nil)
	if err != nil {
		t.Fatalf("register %d: %v", kind, err)
	}
	return r
}
func directRNDIS(t *testing.T, n *NVSP, p []byte, typ uint32) NVSPResult {
	t.Helper()
	r, err := n.Process(reqNVSP(107, typ, ^uint32(0), 0), p)
	if err != nil {
		t.Fatalf("RNDIS: %v", err)
	}
	return r
}
func newReadyNVSP(t *testing.T) (*NVSP, *testMapping, *testMapping) {
	t.Helper()
	rx := &testMapping{data: make([]byte, 2*receiveSlotSize)}
	tx := &testMapping{data: make([]byte, 2*sendSlotSize)}
	n, err := NewNVSP([6]byte{2, 0, 0, 0, 0, 1}, testMapper{map[uint32]*testMapping{11: rx, 12: tx}})
	if err != nil {
		t.Fatal(err)
	}
	out, err := n.Process(reqNVSP(1, 0x60000, 0x60000), nil)
	if err != nil || le.Uint32(out.Completion[12:]) != nvspFailed {
		t.Fatalf("fallback: %x %v", out.Completion, err)
	}
	out, err = n.Process(reqNVSP(1, NVSPVersion1, NVSPVersion1), nil)
	if err != nil || len(out.Completion) != legacyMessageSize || le.Uint32(out.Completion) != 2 || le.Uint32(out.Completion[8:]) != 34 || le.Uint32(out.Completion[12:]) != nvspOK {
		t.Fatalf("negotiate: %x %v", out.Completion, err)
	}
	if _, err = n.Process(reqNVSP(100, 6, 1), nil); err != nil {
		t.Fatal(err)
	}
	out = register(t, n, 101, 11, ReceiveBufferID)
	if len(out.Completion) != 28 || le.Uint32(out.Completion[4:]) != nvspOK || le.Uint32(out.Completion[8:]) != 1 || le.Uint32(out.Completion[16:]) != receiveSlotSize || le.Uint32(out.Completion[20:]) != 2 {
		t.Fatalf("RX registration %x", out.Completion)
	}
	out = register(t, n, 104, 12, SendBufferID)
	if len(out.Completion) != legacyMessageSize || le.Uint32(out.Completion[8:]) != sendSlotSize {
		t.Fatalf("TX registration %x", out.Completion)
	}
	return n, rx, tx
}
func initNVSP(t *testing.T, n *NVSP, rx *testMapping) uint64 {
	t.Helper()
	init := request(2, 42, 24)
	le.PutUint32(init[12:], 1)
	le.PutUint32(init[20:], 2048)
	out := directRNDIS(t, n, init, 1)
	if out.Indication == nil || le.Uint32(out.Completion) != 108 {
		t.Fatalf("init response %+v", out)
	}
	ind := out.Indication
	if ind.PageSetID != ReceiveBufferID || le.Uint32(rx.data[ind.Offset:]) != 0x80000002 || le.Uint32(rx.data[ind.Offset+8:]) != 42 {
		t.Fatal("wrong staged RNDIS response")
	}
	return ind.TransactionID
}
func TestNVSPNegotiationBuffersAndRNDIS(t *testing.T) {
	n, rx, tx := newReadyNVSP(t)
	id := initNVSP(t, n, rx)
	if err := n.CompleteIndication(id, nvspStatus(108, nvspOK)); err != nil {
		t.Fatal(err)
	}
	// Keep two responses outstanding: their slots must not be reused early.
	one := directRNDIS(t, n, oidReq(4, 0x01010102, nil), 1)
	two := directRNDIS(t, n, oidReq(4, 0x00010106, nil), 1)
	if one.Indication.Offset == two.Indication.Offset {
		t.Fatal("overlapping live RX slots")
	}
	before := append([]byte(nil), rx.data...)
	if _, err := n.Process(reqNVSP(107, 1, ^uint32(0), 0), oidReq(4, 0x00010106, nil)); !errors.Is(err, ErrBusy) {
		t.Fatalf("expected full buffer: %v", err)
	}
	if !bytes.Equal(before, rx.data) {
		t.Fatal("full request modified receive buffer")
	}
	if err := n.CompleteIndication(one.Indication.TransactionID, nvspStatus(108, nvspOK)); err != nil {
		t.Fatal(err)
	}
	if err := n.CompleteIndication(one.Indication.TransactionID, nvspStatus(108, nvspOK)); !errors.Is(err, ErrNVSP) {
		t.Fatal("duplicate completion accepted")
	}
	if err := n.CompleteIndication(two.Indication.TransactionID, nvspStatus(108, nvspOK)); err != nil {
		t.Fatal(err)
	}
	// Configure packet filter using the guest's registered send buffer.
	set := oidReq(5, 0x0001010e, word(filterDirected|filterBroadcast))
	copy(tx.data[sendSlotSize:], set)
	out, err := n.Process(reqNVSP(107, 1, 1, uint32(len(set))), nil)
	if err != nil {
		t.Fatal(err)
	}
	if le.Uint32(rx.data[out.Indication.Offset:]) != 0x80000005 {
		t.Fatal("SET did not complete")
	}
	if err := n.CompleteIndication(out.Indication.TransactionID, nvspStatus(108, nvspOK)); err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 60)
	copy(frame, []byte{2, 0, 0, 0, 0, 1})
	frame[12] = 8
	ind, err := n.ReceiveFrame(frame)
	if err != nil || ind == nil || le.Uint32(ind.Message) != 107 || le.Uint32(ind.Message[4:]) != 0 {
		t.Fatalf("receive %+v %v", ind, err)
	}
	packet := append([]byte(nil), rx.data[ind.Offset:ind.Offset+ind.Length]...)
	out = directRNDIS(t, n, packet, 0)
	if !bytes.Equal(out.Frame, frame) || out.Indication != nil {
		t.Fatal("guest TX frame")
	}
	if err := n.CompleteIndication(ind.TransactionID, nvspStatus(108, nvspOK)); err != nil {
		t.Fatal(err)
	}
	if err := n.Reset(); err != nil || !rx.closed || !tx.closed {
		t.Fatalf("reset: %v", err)
	}
	if err := n.CompleteIndication(ind.TransactionID, nvspStatus(108, nvspOK)); !errors.Is(err, ErrNVSP) {
		t.Fatalf("stale completion: %v", err)
	}
}

func TestNVSPTransmitWithReceiveFilterDisabled(t *testing.T) {
	n, rx, _ := newReadyNVSP(t)
	id := initNVSP(t, n, rx)
	if err := n.CompleteIndication(id, nvspStatus(108, nvspOK)); err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 60)
	copy(frame, []byte{2, 0, 0, 0, 0, 1})
	frame[12] = 8
	packet := packetWithInfo(frame)
	for _, filter := range []uint32{0, filterDirected, 0} {
		response := directRNDIS(t, n, oidReq(5, 0x0001010e, word(filter)), 1)
		if response.Indication == nil || le.Uint32(rx.data[response.Indication.Offset+12:]) != statusSuccess {
			t.Fatalf("set filter %#x: %+v", filter, response)
		}
		if err := n.CompleteIndication(response.Indication.TransactionID, nvspStatus(108, nvspOK)); err != nil {
			t.Fatal(err)
		}
		result := directRNDIS(t, n, packet, 0)
		if !bytes.Equal(result.Frame, frame) || le.Uint32(result.Completion) != 108 {
			t.Fatalf("transmit filter %#x: %+v", filter, result)
		}
		ind, err := n.ReceiveFrame(frame)
		if err != nil || (ind != nil) != (filter != 0) {
			t.Fatalf("receive filter %#x: %+v %v", filter, ind, err)
		}
		if ind != nil {
			if err := n.CompleteIndication(ind.TransactionID, nvspStatus(108, nvspOK)); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestNVSPRejectsMalformedHaltWithFullReceiveBuffer(t *testing.T) {
	n, rx, _ := newReadyNVSP(t)
	id := initNVSP(t, n, rx)
	if err := n.CompleteIndication(id, nvspStatus(108, nvspOK)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		directRNDIS(t, n, oidReq(4, 0x01010102, nil), 1)
	}
	before := append([]byte(nil), rx.data...)
	bad := request(3, 0, 12)
	le.PutUint32(bad[4:], 8)
	if _, err := n.Process(reqNVSP(107, 1, ^uint32(0), 0), bad); !errors.Is(err, ErrMessage) {
		t.Fatalf("malformed HALT with full buffer: %v", err)
	}
	if !bytes.Equal(before, rx.data) || !n.rndis.initialized {
		t.Fatal("malformed HALT changed receive data or RNDIS state")
	}
	if _, err := n.Process(reqNVSP(107, 1, ^uint32(0), 0), oidReq(4, 0x01010102, nil)); !errors.Is(err, ErrBusy) {
		t.Fatalf("live indications did not retain their slots: %v", err)
	}
	if err := n.Reset(); err != nil {
		t.Fatal(err)
	}
}
func TestNVSPBoundsAndFaults(t *testing.T) {
	n, rx, tx := newReadyNVSP(t)
	id := initNVSP(t, n, rx)
	if err := n.CompleteIndication(id, nvspStatus(108, nvspOK)); err != nil {
		t.Fatal(err)
	}
	if _, err := n.Process(reqNVSP(107, 1, ^uint32(0), 1), []byte{1}); !errors.Is(err, ErrNVSP) {
		t.Fatalf("direct size: %v", err)
	}
	if _, err := n.Process(reqNVSP(107, 1, ^uint32(0)-1, 10), nil); !errors.Is(err, ErrNVSP) {
		t.Fatalf("index overflow: %v", err)
	}
	if _, err := n.Process(reqNVSP(107, 1, 0, sendSlotSize+1), nil); !errors.Is(err, ErrNVSP) {
		t.Fatalf("section overflow: %v", err)
	}
	tx.shortRead = true
	if _, err := n.Process(reqNVSP(107, 1, 0, 16), nil); !errors.Is(err, ErrFault) {
		t.Fatalf("short read: %v", err)
	}
	if _, err := n.Process(reqNVSP(107, 1, ^uint32(0), 0), oidReq(4, 0x01010102, nil)); !errors.Is(err, ErrFault) {
		t.Fatalf("fault not sticky: %v", err)
	}
	if err := n.Reset(); err != nil {
		t.Fatal(err)
	}
}
func TestNVSPReceiveWriteFaultAndDisconnect(t *testing.T) {
	n, rx, _ := newReadyNVSP(t)
	id := initNVSP(t, n, rx)
	if err := n.CompleteIndication(id, nvspStatus(108, nvspOK)); err != nil {
		t.Fatal(err)
	}
	rx.shortWrite = true
	if _, err := n.Process(reqNVSP(107, 1, ^uint32(0), 0), oidReq(4, 0x01010102, nil)); !errors.Is(err, ErrFault) {
		t.Fatalf("short write: %v", err)
	}
	if err := n.CompleteIndication(id, nvspStatus(108, nvspOK)); !errors.Is(err, ErrFault) {
		t.Fatalf("fault not sticky: %v", err)
	}
	if err := n.Reset(); err != nil {
		t.Fatal(err)
	}
}

func TestNVSPInvalidCompletionDoesNotReleaseSlot(t *testing.T) {
	n, rx, _ := newReadyNVSP(t)
	id := initNVSP(t, n, rx)
	if err := n.CompleteIndication(id, nvspStatus(108, nvspFailed)); !errors.Is(err, ErrFault) {
		t.Fatalf("invalid completion: %v", err)
	}
	if _, ok := n.pending[id]; !ok {
		t.Fatal("invalid completion released the buffer")
	}
	if err := n.Reset(); err != nil {
		t.Fatal(err)
	}
}

func FuzzNVSPControl(f *testing.F) {
	f.Add(reqNVSP(1, NVSPVersion1, NVSPVersion1), []byte(nil))
	f.Add(reqNVSP(107, 1, ^uint32(0), 0), []byte{1, 2, 3})
	f.Fuzz(func(t *testing.T, p, direct []byte) {
		if len(p) > 1024 || len(direct) > 131072 {
			return
		}
		rx := &testMapping{data: make([]byte, 2*receiveSlotSize)}
		mapper := testMapper{map[uint32]*testMapping{11: rx}}
		n, err := NewNVSP([6]byte{2, 0, 0, 0, 0, 1}, mapper)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = n.Process(reqNVSP(1, NVSPVersion1, NVSPVersion1), nil)
		_, _ = n.Process(reqNVSP(100, 6, 1), nil)
		reg := reqNVSP(101, 11)
		le.PutUint16(reg[8:], ReceiveBufferID)
		_, _ = n.Process(reg, nil)
		_, _ = n.Process(p, direct)
		_ = n.Reset()
	})
}

// NetBSD hvn(4) uses a receive-buffer ID distinct from ReceiveBufferID.
// See the BSD-licensed protocol declarations at
// https://github.com/NetBSD/src/blob/netbsd-10/sys/dev/hyperv/if_hvnreg.h.
func TestNVSPGuestReceiveBufferID(t *testing.T) {
	for _, id := range []uint16{0x2409, 0, ReceiveBufferID} {
		t.Run(fmt.Sprintf("%04x", id), func(t *testing.T) {
			rx := &testMapping{data: make([]byte, 2*receiveSlotSize)}
			n, err := NewNVSP([6]byte{2, 0, 0, 0, 0, 1}, testMapper{map[uint32]*testMapping{11: rx}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = n.Process(reqNVSP(1, NVSPVersion1, NVSPVersion1), nil); err != nil {
				t.Fatal(err)
			}
			if _, err = n.Process(reqNVSP(100, 6, 1), nil); err != nil {
				t.Fatal(err)
			}
			register(t, n, 101, 11, id)
			init := request(2, 42, 24)
			le.PutUint32(init[12:], 1)
			le.PutUint32(init[20:], 2048)
			r := directRNDIS(t, n, init, 1)
			if r.Indication == nil || r.Indication.PageSetID != id {
				t.Fatalf("indication: %+v", r.Indication)
			}
			wrong := reqNVSP(103)
			le.PutUint16(wrong[4:], id^1)
			if _, err = n.Process(wrong, nil); !errors.Is(err, ErrNVSP) {
				t.Fatalf("mismatched disconnect: %v", err)
			}
			correct := reqNVSP(103)
			le.PutUint16(correct[4:], id)
			if _, err = n.Process(correct, nil); err != nil || !rx.closed {
				t.Fatalf("matching disconnect with live indication: %v closed=%v", err, rx.closed)
			}
			if err = n.CompleteIndication(r.Indication.TransactionID, nvspStatus(108, nvspOK)); err != nil {
				t.Fatal(err)
			}
			if _, err = n.Process(correct, nil); !errors.Is(err, ErrNVSP) {
				t.Fatalf("second disconnect: %v", err)
			}
			if err = n.Reset(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A guest may HALT RNDIS and revoke its receive buffer while an indication is
// still unacknowledged. The revoke is accepted and releases the pin; the
// abandoned indication's late completion is validated and ignored, and it
// cannot release a slot of a subsequently registered receive buffer.
func TestNVSPRevokeAbandonsOutstandingIndications(t *testing.T) {
	n, rx, _ := newReadyNVSP(t)
	id := initNVSP(t, n, rx) // Indication left unacknowledged.
	if _, err := n.Process(reqNVSP(107, 1, ^uint32(0), 0), request(3, 0, 12)); err != nil {
		t.Fatalf("HALT: %v", err)
	}
	p := reqNVSP(103)
	le.PutUint16(p[4:], ReceiveBufferID)
	if _, err := n.Process(p, nil); err != nil || !rx.closed || n.rx != nil {
		t.Fatalf("revoke with outstanding indication: %v closed=%v", err, rx.closed)
	}
	next := &testMapping{data: make([]byte, 2*receiveSlotSize)}
	n.mapper.(testMapper).buffers[13] = next
	register(t, n, 101, 13, ReceiveBufferID)
	slot, err := n.reserve()
	if err != nil {
		t.Fatal(err)
	}
	if err := n.CompleteIndication(id, nvspStatus(108, nvspOK)); err != nil {
		t.Fatalf("late completion of abandoned indication: %v", err)
	}
	if !n.slots[slot] || len(n.abandoned) != 0 {
		t.Fatalf("abandoned completion released a new slot: slots=%v abandoned=%d", n.slots, len(n.abandoned))
	}
	if err := n.CompleteIndication(id, nvspStatus(108, nvspOK)); !errors.Is(err, ErrNVSP) {
		t.Fatalf("duplicate completion: %v", err)
	}
	if err := n.Reset(); err != nil || !next.closed {
		t.Fatalf("reset: %v closed=%v", err, next.closed)
	}
}

// An abandoned indication still requires a valid success completion.
func TestNVSPAbandonedIndicationRejectsInvalidCompletion(t *testing.T) {
	n, rx, _ := newReadyNVSP(t)
	id := initNVSP(t, n, rx)
	p := reqNVSP(103)
	le.PutUint16(p[4:], ReceiveBufferID)
	if _, err := n.Process(p, nil); err != nil {
		t.Fatal(err)
	}
	if err := n.CompleteIndication(id, nvspStatus(108, nvspFailed)); !errors.Is(err, ErrFault) {
		t.Fatalf("invalid abandoned completion: %v", err)
	}
	_ = n.Reset()
}
