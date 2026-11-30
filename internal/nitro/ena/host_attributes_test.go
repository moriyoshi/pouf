// SPDX-License-Identifier: MIT OR Apache-2.0

package ena

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestHostAttributesTransaction(t *testing.T) {
	m := &queueMemory{testAdminMemory: testAdminMemory{data: make([]byte, 0xa000)}}
	d, _ := NewAdminDevice([6]byte{2, 0, 0, 0, 0, 1})
	a, err := NewAdminQueue(m, d, 8, 0x1000, 0x2000)
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := a.EnableQueues()
	if err != nil {
		t.Fatal(err)
	}
	copy(m.data[0x4000:], "host info")
	copy(m.data[0x6000:], "debug info")
	req := m.data[0x1000:0x1040]
	req[2], req[3], req[17] = 9, 1, 28
	binary.LittleEndian.PutUint32(req[20:24], 0x4000)
	binary.LittleEndian.PutUint32(req[28:32], 0x6000)
	binary.LittleEndian.PutUint32(req[36:40], 10)
	if err := a.Doorbell(1); err != nil {
		t.Fatal(err)
	}
	m.failAt = 0x2003
	if n, err := a.Process(1); n != 0 || !errors.Is(err, errDMA) {
		t.Fatalf("phase failure: %d %v", n, err)
	}
	if _, _, ok := mgr.HostAttributes(); ok {
		t.Fatal("failed completion committed attributes")
	}
	m.failAt = 0
	if n, err := a.Process(1); n != 1 || err != nil {
		t.Fatalf("retry: %d %v", n, err)
	}
	info, debug, ok := mgr.HostAttributes()
	if !ok || string(info[:9]) != "host info" || string(debug) != "debug info" {
		t.Fatalf("bad snapshots: %q %q %t", info[:9], debug, ok)
	}
	m.data[0x4000] = 'X'
	info[0] = 'Y'
	info, _, _ = mgr.HostAttributes()
	if info[0] != 'h' {
		t.Fatal("snapshot changed through guest memory or accessor")
	}
	req2 := m.data[0x1040:0x1080]
	copy(req2, req)
	binary.LittleEndian.PutUint32(req2[20:24], 0xb000)
	if err := a.Doorbell(2); err != nil {
		t.Fatal(err)
	}
	if n, err := a.Process(1); n != 0 || err == nil {
		t.Fatalf("unmapped DMA: %d %v", n, err)
	}
	info, _, ok = mgr.HostAttributes()
	if !ok || info[0] != 'h' {
		t.Fatal("DMA failure changed attributes")
	}
	req2[26] = 1
	if n, err := a.Process(1); n != 1 || err != nil {
		t.Fatalf("invalid retry: %d %v", n, err)
	}
	if m.data[0x2042] != AdminStatusIllegal {
		t.Fatalf("invalid status: %d", m.data[0x2042])
	}
	a.Reset()
	if _, _, ok = mgr.HostAttributes(); ok {
		t.Fatal("reset retained attributes")
	}
}

func TestHostAttributeRangeValidation(t *testing.T) {
	m := &testAdminMemory{data: make([]byte, 0x20000)}
	mgr, _ := NewQueueManager(m)
	mgr.adminSQ, mgr.adminCQ, mgr.adminSize = 0x1000, 0x2000, 512
	cases := []struct {
		name        string
		info, debug uint32
		size        uint32
	}{
		{"unaligned info", 0x4001, 0, 0},
		{"queue overlap", 0x1000, 0, 0},
		{"overlapping buffers", 0x4000, 0x4fff, 2},
		{"size without address", 0x4000, 0, 1},
		{"address without size", 0x4000, 0x6000, 0},
		{"debug too large", 0x4000, 0x6000, maxHostDebugSize + 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := make([]byte, 64)
			binary.LittleEndian.PutUint32(req[20:24], tc.info)
			binary.LittleEndian.PutUint32(req[28:32], tc.debug)
			binary.LittleEndian.PutUint32(req[36:40], tc.size)
			var resp [64]byte
			commit, _, err := mgr.prepareHostAttributes(req, &resp)
			if err != nil || resp[2] != AdminStatusIllegal || commit != nil {
				t.Fatalf("status=%d commit=%v err=%v", resp[2], commit != nil, err)
			}
		})
	}
	req := make([]byte, 64)
	binary.LittleEndian.PutUint32(req[28:32], 0x6001)
	binary.LittleEndian.PutUint32(req[36:40], 1)
	var resp [64]byte
	commit, _, err := mgr.prepareHostAttributes(req, &resp)
	if err != nil || resp[2] != 0 || commit == nil {
		t.Fatalf("unaligned debug: status=%d err=%v", resp[2], err)
	}
	commit()
	req = make([]byte, 64)
	commit, rollback, err := mgr.prepareHostAttributes(req, &resp)
	if err != nil || commit == nil || rollback == nil {
		t.Fatal("disable failed", err)
	}
	commit()
	if _, _, ok := mgr.HostAttributes(); ok {
		t.Fatal("disable retained attributes")
	}
	rollback()
	if _, _, ok := mgr.HostAttributes(); !ok {
		t.Fatal("rollback failed")
	}
}
