// SPDX-License-Identifier: MIT OR Apache-2.0

package ena

import (
	"encoding/binary"
	"errors"
	"fmt"
	"testing"
)

func TestParseCreateCQ(t *testing.T) {
	req := make([]byte, 64)
	req[2], req[4], req[5] = 3, 0x20, 4
	binary.LittleEndian.PutUint16(req[6:8], 128)
	binary.LittleEndian.PutUint32(req[8:12], 3)
	binary.LittleEndian.PutUint32(req[12:16], 0x10000)
	q, err := ParseCreateCQ(req)
	if err != nil || q.Base != 0x10000 || q.Depth != 128 || q.EntrySize != 16 || !q.Interrupt || q.Vector != 3 {
		t.Fatalf("%+v: %v", q, err)
	}
	for _, mutate := range []func([]byte){
		func(r []byte) { r[5] = 5 },
		func(r []byte) { r[6] = 3; r[7] = 0 },
		func(r []byte) { r[12] = 1 },
		func(r []byte) { r[18] = 1 },
		func(r []byte) { r[4] = 0x80 },
	} {
		copyReq := append([]byte(nil), req...)
		mutate(copyReq)
		if _, err := ParseCreateCQ(copyReq); !errors.Is(err, ErrQueueConfig) {
			t.Fatalf("accepted %x: %v", copyReq, err)
		}
	}
}

func TestParseCreateSQAndAddressBoundary(t *testing.T) {
	req := make([]byte, 64)
	req[2], req[4], req[6], req[7] = 1, 0x40, 1, 1
	binary.LittleEndian.PutUint16(req[8:10], 7)
	binary.LittleEndian.PutUint16(req[10:12], 256)
	binary.LittleEndian.PutUint32(req[12:16], 0xfffff000)
	binary.LittleEndian.PutUint16(req[16:18], 0xffff)
	q, err := ParseCreateSQ(req)
	if err != nil || q.Direction != 2 || q.CompletionID != 7 || q.Base != (uint64(1)<<48)-4096 {
		t.Fatalf("%+v: %v", q, err)
	}
	binary.LittleEndian.PutUint16(req[10:12], 512)
	if _, err := ParseCreateSQ(req); !errors.Is(err, ErrQueueConfig) {
		t.Fatalf("overflow accepted: %v", err)
	}
	binary.LittleEndian.PutUint16(req[10:12], 256)
	req[6] = 3
	if _, err := ParseCreateSQ(req); !errors.Is(err, ErrQueueConfig) {
		t.Fatalf("device placement accepted: %v", err)
	}
	if _, err := ParseCreateSQ(req[:20]); !errors.Is(err, ErrQueueConfig) {
		t.Fatalf("short accepted: %v", err)
	}
}

func TestQueueCreationRemainsUnsupported(t *testing.T) {
	d, err := NewAdminDevice([6]byte{2, 0, 0, 0, 0, 1})
	if err != nil {
		t.Fatal(err)
	}
	req := make([]byte, 64)
	req[2], req[3], req[5] = 3, 1, 4
	binary.LittleEndian.PutUint16(req[6:8], 128)
	binary.LittleEndian.PutUint32(req[12:16], 0x10000)
	got, err := d.Complete(req, true, 1, true)
	if err != nil || got[2] != AdminStatusUnsupported {
		t.Fatalf("%x %v", got, err)
	}
	req[5] = 5
	got, err = d.Complete(req, true, 1, true)
	if err != nil || got[2] != AdminStatusMalformed {
		t.Fatalf("%x %v", got, err)
	}
}

func TestParseTransmitCQSize(t *testing.T) {
	req := make([]byte, 64)
	req[2], req[5] = 3, 2
	binary.LittleEndian.PutUint16(req[6:8], 128)
	binary.LittleEndian.PutUint32(req[12:16], 0x10000)
	q, err := ParseCreateCQ(req)
	if err != nil || q.EntrySize != 8 {
		t.Fatalf("%+v %v", q, err)
	}
}

func TestCompletionQueueDescriptorAlignmentAndRange(t *testing.T) {
	for _, size := range []uint16{8, 16, 32} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			req := make([]byte, 64)
			req[2], req[5] = 3, byte(size/4)
			binary.LittleEndian.PutUint16(req[6:8], 2)
			base := uint64(0x5000) - uint64(size)
			binary.LittleEndian.PutUint32(req[12:16], uint32(base))
			q, err := ParseCreateCQ(req)
			if err != nil || q.Base != base {
				t.Fatalf("cross-page completion queue: %+v %v", q, err)
			}
			binary.LittleEndian.PutUint32(req[12:16], uint32(base+1))
			if _, err = ParseCreateCQ(req); !errors.Is(err, ErrQueueConfig) {
				t.Fatal("unaligned completion accepted", err)
			}
			binary.LittleEndian.PutUint32(req[12:16], uint32(0xffffffff)-uint32(size)+1)
			binary.LittleEndian.PutUint16(req[16:18], 0xffff)
			if _, err = ParseCreateCQ(req); !errors.Is(err, ErrQueueConfig) {
				t.Fatal("out-of-range completion accepted", err)
			}
		})
	}
	req := make([]byte, 64)
	req[2], req[4], req[6], req[7] = 1, 0x20, 1, 1
	binary.LittleEndian.PutUint16(req[10:12], 2)
	binary.LittleEndian.PutUint32(req[12:16], 0x1010)
	if _, err := ParseCreateSQ(req); !errors.Is(err, ErrQueueConfig) {
		t.Fatal("non-page-aligned submission accepted", err)
	}
}
