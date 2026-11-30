// SPDX-License-Identifier: MIT OR Apache-2.0

package nvme

import (
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

func testIdentity() Identity {
	return Identity{VolumeID: "vol-0123456789abcdef0", DeviceName: "sda1", CapacityBytes: 1 << 30, BlockSize: 512}
}
func adminIdentify(id uint16, cns byte, nsid uint32, dst uint64) []byte {
	b := make([]byte, 64)
	b[0] = 6
	binary.LittleEndian.PutUint16(b[2:], id)
	binary.LittleEndian.PutUint32(b[4:], nsid)
	binary.LittleEndian.PutUint64(b[24:], dst)
	b[40] = cns
	return b
}
func TestEBSIdentifyData(t *testing.T) {
	i := testIdentity()
	ctrl, err := i.IdentifyController()
	if err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint16(ctrl[:]) != 0x1d0f || binary.LittleEndian.Uint16(ctrl[2:]) != 0x1d0f || strings.TrimSpace(string(ctrl[4:24])) != "vol0123456789abcdef0" || strings.TrimSpace(string(ctrl[24:64])) != "Amazon Elastic Block Store" || strings.TrimSpace(string(ctrl[3072:3104])) != "sda1" {
		t.Fatalf("wrong controller identity: %x %q %q", ctrl[:4], ctrl[4:24], ctrl[24:64])
	}
	if !strings.HasPrefix(string(ctrl[768:1024]), "nqn.2014-08.org.nvmexpress:aws:vol-") {
		t.Fatal("missing subsystem NQN")
	}
	if ctrl[512] != 0x66 || ctrl[513] != 0x44 || binary.LittleEndian.Uint32(ctrl[516:]) != 1 {
		t.Fatalf("incorrect queue capabilities")
	}
	ns, err := i.IdentifyNamespace()
	if err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint64(ns[:]) != 1<<21 || binary.LittleEndian.Uint64(ns[8:]) != 1<<21 || binary.LittleEndian.Uint64(ns[16:]) != 1<<21 || ns[130] != 9 {
		t.Fatalf("wrong namespace identity")
	}
	for _, bad := range []Identity{
		{VolumeID: "vol-abc", DeviceName: "sda1", CapacityBytes: 512, BlockSize: 512},
		{VolumeID: "vol-01234567", DeviceName: "sda1", CapacityBytes: 513, BlockSize: 512},
		{VolumeID: "vol-01234567", DeviceName: "bad\nname", CapacityBytes: 512, BlockSize: 512},
	} {
		if err := bad.Validate(); !errors.Is(err, ErrIdentity) {
			t.Fatalf("invalid identity accepted: %+v %v", bad, err)
		}
	}
}

func TestFirmwareSlotLog(t *testing.T) {
	m := make(ram, 0x10000)
	q, err := NewAdminQueue(m, testIdentity(), 4096, 0x1000, 0x2000, 4, 4, nil)
	if err != nil {
		t.Fatal(err)
	}
	command := make([]byte, 64)
	command[0] = 2
	binary.LittleEndian.PutUint64(command[24:], 0x3000)
	binary.LittleEndian.PutUint32(command[40:], 3|127<<16)
	if status, err := q.execute(command); status != 0 || err != nil {
		t.Fatalf("firmware log: status=%x err=%v", status, err)
	}
	ctrl, _ := testIdentity().IdentifyController()
	if ctrl[260] != 3 || m[0x3000] != 1 || string(m[0x3008:0x3010]) != string(ctrl[64:72]) {
		t.Fatalf("inconsistent firmware log: FRMW=%x AFI=%x revision=%q", ctrl[260], m[0x3000], m[0x3008:0x3010])
	}
	for _, change := range []func([]byte){
		func(c []byte) { c[40] = 2 }, // No invented SMART log.
		func(c []byte) { c[4] = 1 },  // Controller-scoped log.
		func(c []byte) { c[44] = 1 }, // Unsupported extended NUMD.
		func(c []byte) { c[48] = 4 }, // Unsupported log offset.
		func(c []byte) { c[24] = 1 }, // Unaligned PRP.
	} {
		bad := append([]byte(nil), command...)
		change(bad)
		if status, err := q.execute(bad); status != statusInvalidField || err != nil {
			t.Fatalf("invalid log request accepted: status=%x err=%v command=%x", status, err, bad)
		}
	}
	binary.LittleEndian.PutUint32(command[40:], 3) // Short, four-byte transfer.
	if status, err := q.execute(command); status != 0 || err != nil {
		t.Fatalf("short firmware log: status=%x err=%v", status, err)
	}
}
func TestAdminQueueIdentifyWrapAndBackpressure(t *testing.T) {
	m := make(ram, 0x10000)
	interrupts := 0
	q, err := NewAdminQueue(m, testIdentity(), 4096, 0x1000, 0x2000, 4, 4, func() error { interrupts++; return nil })
	if err != nil {
		t.Fatal(err)
	}
	copy(m[0x1000:], adminIdentify(5, 1, 0, 0x3000))
	copy(m[0x1040:], adminIdentify(6, 0, 1, 0x4000))
	bad := adminIdentify(7, 1, 0, 0x5000)
	bad[0] = 0xff
	copy(m[0x1080:], bad)
	if n, err := q.Submit(3, 4); n != 3 || err != nil {
		t.Fatalf("submit: %d %v", n, err)
	}
	if interrupts != 1 {
		t.Fatalf("interrupts=%d", interrupts)
	}
	check := func(slot int, id, head uint16, status, phase byte) {
		t.Helper()
		b := m[0x2000+slot*16:]
		if binary.LittleEndian.Uint16(b[8:]) != head || binary.LittleEndian.Uint16(b[12:]) != id || binary.LittleEndian.Uint16(b[14:]) != uint16(status)<<1|uint16(phase) {
			t.Fatalf("completion %d: %x", slot, b[:16])
		}
	}
	check(0, 5, 1, 0, 1)
	check(1, 6, 2, 0, 1)
	check(2, 7, 3, statusInvalidOpcode, 1)
	if string(m[0x3004:0x3018]) != "vol0123456789abcdef0" || binary.LittleEndian.Uint64(m[0x4000:]) != 1<<21 {
		t.Fatal("identify payload missing")
	}
	copy(m[0x10c0:], adminIdentify(8, 2, 0, 0x6000))
	if n, err := q.Submit(0, 4); n != 0 || err != nil {
		t.Fatalf("full CQ: %d %v", n, err)
	}
	if err := q.CompletionHead(2); err != nil {
		t.Fatal(err)
	}
	if n, err := q.Submit(0, 4); n != 1 || err != nil {
		t.Fatalf("resume: %d %v", n, err)
	}
	check(3, 8, 0, 0, 1)
	if binary.LittleEndian.Uint32(m[0x6000:]) != 1 {
		t.Fatal("namespace list")
	}
	copy(m[0x1000:], adminIdentify(9, 0, 0, 0x7000))
	if n, err := q.Submit(1, 4); n != 1 || err != nil {
		t.Fatalf("wrapped: %d %v", n, err)
	}
	check(0, 9, 1, statusInvalidNamespace, 0)
	if err := q.CompletionHead(3); err != nil {
		t.Fatal(err)
	}
	if err := q.CompletionHead(2); !errors.Is(err, ErrAdminQueue) {
		t.Fatalf("accepted invalid completion head: %v", err)
	}
}

type failingMemory struct {
	ram
	failWrite uint64
}

func (m failingMemory) WriteGuest(address uint64, data []byte) error {
	if address == m.failWrite {
		return errMissing
	}
	return m.ram.WriteGuest(address, data)
}
func TestAdminQueueDMAFaultIsTerminal(t *testing.T) {
	m := failingMemory{ram: make(ram, 0x8000), failWrite: 0x200e}
	q, err := NewAdminQueue(m, testIdentity(), 4096, 0x1000, 0x2000, 2, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	copy(m.ram[0x1000:], adminIdentify(3, 1, 0, 0x3000))
	if n, err := q.Submit(1, 2); n != 0 || !errors.Is(err, errMissing) {
		t.Fatalf("fault: %d %v", n, err)
	}
	if n, err := q.Submit(1, 2); n != 0 || !errors.Is(err, errMissing) {
		t.Fatalf("fault not latched: %d %v", n, err)
	}
	if m.ram[0x200e] != 0 {
		t.Fatal("failed completion was published")
	}
}

func TestIdentifyNamespaceRejectsInvalidNSID(t *testing.T) {
	m := make(ram, 0x8000)
	q, err := NewAdminQueue(m, testIdentity(), 4096, 0x1000, 0x2000, 8, 8, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0x3000; i < 0x4000; i++ {
		m[i] = 0xa5
	}
	nsids := []uint32{0, 2, 0xfffffffe, 0xffffffff}
	for i, nsid := range nsids {
		copy(m[0x1000+i*64:], adminIdentify(uint16(10+i), 0, nsid, 0x3000))
	}
	if n, err := q.Submit(uint16(len(nsids)), 8); n != len(nsids) || err != nil {
		t.Fatalf("submit: %d %v", n, err)
	}
	for i, nsid := range nsids {
		b := m[0x2000+i*16:]
		if binary.LittleEndian.Uint16(b[12:]) != uint16(10+i) || binary.LittleEndian.Uint16(b[14:])>>1 != statusInvalidNamespace {
			t.Fatalf("NSID %#x completion %x", nsid, b[:16])
		}
	}
	for _, b := range m[0x3000:0x4000] {
		if b != 0xa5 {
			t.Fatal("invalid NSID wrote Identify data")
		}
	}
}

func TestIdentifyNamespaceDescriptors(t *testing.T) {
	m := make(ram, 0x8000)
	q, err := NewAdminQueue(m, testIdentity(), 4096, 0x1000, 0x2000, 2, 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0x3000; i < 0x4000; i++ {
		m[i] = 0xff
	}
	copy(m[0x1000:], adminIdentify(9, 3, 1, 0x3000))
	if _, err := q.Submit(1, 2); err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint16(m[0x200e:]) != 1 {
		t.Fatalf("completion %x", m[0x2000:0x2010])
	}
	for _, b := range m[0x3000:0x4000] {
		if b != 0 {
			t.Fatal("descriptor list is not empty")
		}
	}
}
