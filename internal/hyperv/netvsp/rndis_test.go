// SPDX-License-Identifier: MIT OR Apache-2.0

package netvsp

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
)

func request(kind, id uint32, size int) []byte {
	p := msg(kind, size)
	if size >= 12 {
		le.PutUint32(p[8:], id)
	}
	return p
}
func initDevice(t *testing.T) *RNDIS {
	t.Helper()
	r, err := NewRNDIS([6]byte{2, 0, 0, 0, 0, 1})
	if err != nil {
		t.Fatal(err)
	}
	p := request(2, 42, 24)
	le.PutUint32(p[12:], 1)
	le.PutUint32(p[20:], 2048)
	out, err := r.Control(p)
	if err != nil || len(out) != 52 || le.Uint32(out) != 0x80000002 || le.Uint32(out[8:]) != 42 || le.Uint32(out[12:]) != 0 || le.Uint32(out[36:]) != packetHeader+maxWireFrame+maxPacketInfo {
		t.Fatalf("initialize: %x %v", out, err)
	}
	return r
}
func oidReq(kind, oid uint32, data []byte) []byte {
	p := request(kind, 0x10203040, 28+len(data))
	le.PutUint32(p[12:], oid)
	if len(data) > 0 {
		le.PutUint32(p[16:], uint32(len(data)))
		le.PutUint32(p[20:], 20)
		copy(p[28:], data)
	}
	return p
}
func TestRNDISLifecycleAndOID(t *testing.T) {
	r, err := NewRNDIS([6]byte{2, 0, 0, 0, 0, 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.Control(oidReq(4, 0x01010102, nil)); !errors.Is(err, ErrState) {
		t.Fatalf("query before init: %v", err)
	}
	r = initDevice(t)
	out, err := r.Control(oidReq(4, 0x01010102, nil))
	if err != nil || len(out) != 30 || le.Uint32(out) != 0x80000004 || le.Uint32(out[8:]) != 0x10203040 || le.Uint32(out[12:]) != 0 || le.Uint32(out[16:]) != 6 || le.Uint32(out[20:]) != 16 || !bytes.Equal(out[24:], []byte{2, 0, 0, 0, 0, 1}) {
		t.Fatalf("MAC query %x: %v", out, err)
	}
	out, err = r.Control(oidReq(4, 0xfedcba98, nil))
	if err != nil || le.Uint32(out[12:]) != statusNotSupported || len(out) != 24 {
		t.Fatalf("unsupported query %x: %v", out, err)
	}
	out, err = r.Control(oidReq(5, 0x0001010e, word(filterDirected|filterBroadcast)))
	if err != nil || le.Uint32(out) != 0x80000005 || le.Uint32(out[12:]) != 0 {
		t.Fatalf("filter set %x: %v", out, err)
	}
	out, err = r.Control(oidReq(5, 0x0001010e, word(0x80000000)))
	if err != nil || le.Uint32(out[12:]) != statusInvalidData {
		t.Fatalf("invalid filter %x: %v", out, err)
	}
	out, err = r.Control(oidReq(4, 0x0001010e, nil))
	if err != nil || le.Uint32(out[24:]) != filterDirected|filterBroadcast {
		t.Fatalf("invalid set changed filter: %x %v", out, err)
	}
	out, err = r.Control(request(6, 0, 12))
	if err != nil || len(out) != 16 || le.Uint32(out) != 0x80000006 || le.Uint32(out[12:]) != 0 {
		t.Fatalf("reset %x %v", out, err)
	}
	out, err = r.Control(oidReq(4, 0x0001010e, nil))
	if err != nil || le.Uint32(out[24:]) != filterDirected|filterBroadcast {
		t.Fatalf("reset lost addressing state: %x %v", out, err)
	}
	out, err = r.Control(request(8, 7, 12))
	if err != nil || le.Uint32(out[8:]) != 7 || le.Uint32(out[12:]) != 0 {
		t.Fatalf("keepalive %x %v", out, err)
	}
	out, err = r.Control(request(3, 9, 12))
	if err != nil || out != nil {
		t.Fatalf("halt %x %v", out, err)
	}
	if _, err = r.Control(request(8, 7, 12)); !errors.Is(err, ErrState) {
		t.Fatalf("keepalive after halt: %v", err)
	}
}

func TestRNDISZeroLengthQueryIgnoresOffset(t *testing.T) {
	r := initDevice(t)
	p := oidReq(4, 0x01010102, nil)
	le.PutUint32(p[20:], 20)
	out, err := r.Control(p)
	if err != nil || le.Uint32(out[12:]) != statusSuccess || !bytes.Equal(out[24:], []byte{2, 0, 0, 0, 0, 1}) {
		t.Fatalf("zero-length query: %x %v", out, err)
	}
}

func TestRNDISInitializeNegotiatesAndAllowsRetry(t *testing.T) {
	for _, tc := range []struct {
		major, minor, transfer, status uint32
	}{
		{0, 99, 2048, statusNotSupported},
		{1, 0, packetHeader + maxFrame - 1, statusInvalidData},
		{1, 7, 2048, statusSuccess},
		{2, 0, 2048, statusSuccess},
	} {
		t.Run(fmt.Sprintf("%d.%d-%d", tc.major, tc.minor, tc.transfer), func(t *testing.T) {
			r, err := NewRNDIS([6]byte{2, 0, 0, 0, 0, 1})
			if err != nil {
				t.Fatal(err)
			}
			p := request(2, 42, 24)
			le.PutUint32(p[12:], tc.major)
			le.PutUint32(p[16:], tc.minor)
			le.PutUint32(p[20:], tc.transfer)
			out, err := r.Control(p)
			if err != nil || len(out) != 52 || le.Uint32(out[8:]) != 42 || le.Uint32(out[12:]) != tc.status {
				t.Fatalf("initialization response %x: %v", out, err)
			}
			if tc.status == statusSuccess {
				if le.Uint32(out[16:]) != 1 || le.Uint32(out[20:]) != 0 {
					t.Fatalf("wrong negotiated version: %x", out)
				}
				return
			}
			if _, err := r.Control(oidReq(4, 0x01010102, nil)); !errors.Is(err, ErrState) {
				t.Fatalf("failed initialization changed state: %v", err)
			}
			le.PutUint32(p[12:], 1)
			le.PutUint32(p[16:], 0)
			le.PutUint32(p[20:], 2048)
			out, err = r.Control(p)
			if err != nil || le.Uint32(out[12:]) != statusSuccess {
				t.Fatalf("retry failed: %x %v", out, err)
			}
		})
	}
}

func TestRNDISOffloadCapabilitiesAndDisable(t *testing.T) {
	r := initDevice(t)
	input := make([]byte, 112)
	input[0], input[1] = 0xa7, 1
	le.PutUint16(input[2:], 112)
	out, err := r.Control(oidReq(4, 0xfc01020d, input))
	if err != nil || le.Uint32(out[12:]) != statusSuccess || len(out) != 24+112 || !bytes.Equal(out[24:], input) {
		t.Fatalf("offload capabilities: %x %v", out, err)
	}
	params := make([]byte, 22)
	params[0], params[1], params[4] = 0x80, 3, 1
	le.PutUint16(params[2:], uint16(len(params)))
	out, err = r.Control(oidReq(5, 0xfc01020c, params))
	if err != nil || le.Uint32(out[12:]) != statusSuccess {
		t.Fatalf("disable offload: %x %v", out, err)
	}
	params[5] = 2
	out, err = r.Control(oidReq(5, 0xfc01020c, params))
	if err != nil || le.Uint32(out[12:]) != statusNotSupported {
		t.Fatalf("unsupported offload: %x %v", out, err)
	}
}
func TestRNDISFramesAndMulticast(t *testing.T) {
	r := initDevice(t)
	frame := make([]byte, 60)
	copy(frame, []byte{2, 0, 0, 0, 0, 1})
	copy(frame[6:], []byte{2, 0, 0, 0, 0, 2})
	frame[12], frame[13] = 8, 0
	if p, err := r.WrapFrame(frame); err != nil || p != nil {
		t.Fatalf("filter zero: %x %v", p, err)
	}
	if _, err := r.UnwrapFrame(make([]byte, 44)); !errors.Is(err, ErrMessage) {
		t.Fatalf("malformed send before filter: %v", err)
	}
	if out, err := r.Control(oidReq(5, 0x0001010e, word(filterDirected|filterMulticast))); err != nil || le.Uint32(out[12:]) != 0 {
		t.Fatal("filter", err)
	}
	pkt, err := r.WrapFrame(frame)
	if err != nil || len(pkt) != 104 || le.Uint32(pkt[8:]) != 36 {
		t.Fatalf("wrap %x %v", pkt, err)
	}
	got, err := r.UnwrapFrame(pkt)
	if err != nil || !bytes.Equal(got, frame) {
		t.Fatalf("unwrap %x %v", got, err)
	}
	pkt[44] ^= 1
	if got[0] != 2 {
		t.Fatal("frame not copied")
	}
	pkt[44] ^= 1
	bad := append([]byte(nil), pkt...)
	le.PutUint32(bad[8:], 0xffffffff)
	if _, err = r.UnwrapFrame(bad); !errors.Is(err, ErrMessage) {
		t.Fatalf("overflow: %v", err)
	}
	bad = append([]byte(nil), pkt...)
	le.PutUint32(bad[32:], 4)
	if _, err = r.UnwrapFrame(bad); !errors.Is(err, ErrMessage) {
		t.Fatalf("unsupported packet info: %v", err)
	}
	group := []byte{1, 0, 94, 0, 0, 1}
	copy(frame, group)
	if p, err := r.WrapFrame(frame); err != nil || p != nil {
		t.Fatalf("unsubscribed multicast %x %v", p, err)
	}
	if out, err := r.Control(oidReq(5, 0x01010103, group)); err != nil || le.Uint32(out[12:]) != 0 {
		t.Fatal("multicast list", err)
	}
	if p, err := r.WrapFrame(frame); err != nil || len(p) == 0 {
		t.Fatalf("subscribed multicast %x %v", p, err)
	}
	if out, err := r.Control(oidReq(5, 0x01010103, []byte{2, 0, 0, 0, 0, 1})); err != nil || le.Uint32(out[12:]) != statusInvalidData {
		t.Fatal("invalid multicast list", err)
	}
	if p, err := r.WrapFrame(frame); err != nil || len(p) == 0 {
		t.Fatal("invalid set changed multicast state", err)
	}
	r.ResetChannel()
	if _, err = r.WrapFrame(frame); !errors.Is(err, ErrState) {
		t.Fatalf("channel reset: %v", err)
	}
}

func TestRNDISReceiveFilterDoesNotBlockTransmit(t *testing.T) {
	r := initDevice(t)
	frame := make([]byte, 60)
	copy(frame, []byte{2, 0, 0, 0, 0, 1})
	frame[12] = 8
	packet := packetWithInfo(frame)
	for _, filter := range []uint32{0, filterDirected, 0} {
		out, err := r.Control(oidReq(5, 0x0001010e, word(filter)))
		if err != nil || le.Uint32(out[12:]) != statusSuccess {
			t.Fatalf("set filter %#x: %x %v", filter, out, err)
		}
		incoming, err := r.WrapFrame(frame)
		if err != nil || (incoming != nil) != (filter != 0) {
			t.Fatalf("receive filter %#x: %x %v", filter, incoming, err)
		}
		got, err := r.UnwrapFrame(packet)
		if err != nil || !bytes.Equal(got, frame) {
			t.Fatalf("transmit filter %#x: %x %v", filter, got, err)
		}
	}
	r.ResetChannel()
	if _, err := r.UnwrapFrame(packet); !errors.Is(err, ErrState) {
		t.Fatalf("transmit after channel reset: %v", err)
	}
}
func TestRNDISMalformedControlDoesNotChangeState(t *testing.T) {
	r := initDevice(t)
	p := oidReq(5, 0x0001010e, word(filterDirected))
	le.PutUint32(p[20:], 0xffffffff)
	if _, err := r.Control(p); !errors.Is(err, ErrMessage) {
		t.Fatalf("overflow: %v", err)
	}
	out, err := r.Control(oidReq(4, 0x0001010e, nil))
	if err != nil || le.Uint32(out[24:]) != 0 {
		t.Fatal("malformed set changed state")
	}
	p = oidReq(5, 0x0001010e, word(filterDirected))
	le.PutUint32(p[4:], 0xffffffff)
	if _, err := r.Control(p); !errors.Is(err, ErrMessage) {
		t.Fatalf("length: %v", err)
	}
}

func TestAdvertisedOIDsAreQueryable(t *testing.T) {
	r := initDevice(t)
	for _, oid := range supportedOIDs {
		out, err := r.Control(oidReq(4, oid, nil))
		if err != nil || le.Uint32(out[12:]) != statusSuccess {
			t.Fatalf("advertised OID %#x: %x %v", oid, out, err)
		}
	}
}

func FuzzRNDISMessages(f *testing.F) {
	f.Add(oidReq(5, 0x0001010e, word(filterDirected)))
	f.Add([]byte{1, 0, 0, 0, 44, 0, 0, 0})
	f.Add(packetWithInfo(make([]byte, 60), [2]uint32{8, 1}, [2]uint32{6, 42 << 4}))
	f.Fuzz(func(t *testing.T, p []byte) {
		r := initDevice(t)
		_, _ = r.Control(oidReq(5, 0x0001010e, word(filterDirected)))
		_, _ = r.Control(p)
		_, _ = r.UnwrapFrame(p)
		_, _ = r.WrapFrame(p)
	})
}

// NetBSD hvn(4) requests revision 2 after negotiating NDIS 6.1. Its query
// accepts a revision-1 capabilities response with no offloads enabled.
// https://github.com/NetBSD/src/blob/netbsd-10/sys/dev/hyperv/if_hvn.c
// https://github.com/NetBSD/src/blob/netbsd-10/sys/dev/ic/ndisreg.h
func TestRNDISOffloadCapabilitiesRevisions(t *testing.T) {
	for _, tc := range []struct {
		rev  byte
		size int
	}{{1, 112}, {2, 156}, {3, 168}} {
		t.Run(fmt.Sprintf("revision-%d", tc.rev), func(t *testing.T) {
			r := initDevice(t)
			query := make([]byte, tc.size)
			query[0], query[1] = 0xa7, tc.rev
			le.PutUint16(query[2:], uint16(tc.size))
			out, err := r.Control(oidReq(4, 0xfc01020d, query))
			if err != nil || le.Uint32(out[12:]) != statusSuccess || len(out) != 24+112 || out[24] != 0xa7 || out[25] != 1 || le.Uint16(out[26:]) != 112 || !bytes.Equal(out[28:], make([]byte, 108)) {
				t.Fatalf("revision %d response %x: %v", tc.rev, out, err)
			}
			query = query[:len(query)-1]
			out, err = r.Control(oidReq(4, 0xfc01020d, query))
			if err != nil || le.Uint32(out[12:]) != statusInvalidData {
				t.Fatalf("truncated request: %x %v", out, err)
			}
		})
	}
}

func TestRNDISFrameCountersAdvertisedAndReset(t *testing.T) {
	r := initDevice(t)
	list, err := r.Control(oidReq(4, 0x00010101, nil))
	if err != nil || le.Uint32(list[12:]) != statusSuccess {
		t.Fatalf("supported list: %x %v", list, err)
	}
	for _, oid := range []uint32{0x00020101, 0x00020102} {
		found := false
		for off := 24; off+4 <= len(list); off += 4 {
			if le.Uint32(list[off:]) == oid {
				found = true
			}
		}
		if !found {
			t.Fatalf("counter %#x not advertised", oid)
		}
	}
	r.txFrames = ^uint64(0)
	r.recordFrame(true)
	r.recordFrame(false)
	if r.txFrames != ^uint64(0) || r.rxFrames != 1 {
		t.Fatalf("counter overflow: tx=%d rx=%d", r.txFrames, r.rxFrames)
	}
	r.ResetChannel()
	if r.txFrames != 0 || r.rxFrames != 0 {
		t.Fatal("channel reset retained frame counters")
	}
}
