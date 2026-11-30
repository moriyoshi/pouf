// SPDX-License-Identifier: MIT OR Apache-2.0

package ena

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestAdminCompletionWireFormat(t *testing.T) {
	req := make([]byte, 64)
	binary.LittleEndian.PutUint16(req, 0x345)
	req[2], req[3] = 8, 1
	got, err := AdminCompletion(req, true, 0x1234, true)
	if err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint16(got[:2]) != 0x345 || got[2] != AdminStatusUnsupported || got[3] != 1 || binary.LittleEndian.Uint16(got[6:8]) != 0x1234 {
		t.Fatalf("bad completion: %x", got[:8])
	}
	for _, b := range got[4:6] {
		if b != 0 {
			t.Fatal("extended status must be clear")
		}
	}
	for _, b := range got[8:] {
		if b != 0 {
			t.Fatal("unsupported response leaked data")
		}
	}
	req[3] = 0
	got, err = AdminCompletion(req, false, 0, false)
	if err != nil || got[3] != 0 {
		t.Fatalf("phase zero: %x %v", got[:8], err)
	}
}

func TestAdminRejectsUnownedAndMalformed(t *testing.T) {
	req := make([]byte, 64)
	if _, err := AdminCompletion(req[:63], false, 0, false); !errors.Is(err, ErrAdminSize) {
		t.Fatal(err)
	}
	if _, err := AdminCompletion(req, true, 0, true); !errors.Is(err, ErrAdminPhase) {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id    uint16
		flags byte
	}{
		{0xf123, 0}, {0x123, 0x08},
	} {
		binary.LittleEndian.PutUint16(req, tc.id)
		req[3] = tc.flags
		got, err := AdminCompletion(req, false, 7, false)
		if err != nil || got[2] != AdminStatusMalformed || binary.LittleEndian.Uint16(got[:2]) != tc.id&0xfff {
			t.Fatalf("id=%x flags=%x: %x %v", tc.id, tc.flags, got[:8], err)
		}
	}
}

func TestAdminIndirectControlBufferIsNotMalformed(t *testing.T) {
	req := make([]byte, AdminDescriptorSize)
	req[3] = 4
	got, err := AdminCompletion(req, false, 1, true)
	if err != nil || got[2] != AdminStatusUnsupported {
		t.Fatalf("status=%d err=%v", got[2], err)
	}
}

func TestDeviceAttributes(t *testing.T) {
	for _, mac := range [][6]byte{{}, {1, 2, 3, 4, 5, 6}} {
		if _, err := NewAdminDevice(mac); err == nil {
			t.Fatalf("accepted invalid MAC %x", mac)
		}
	}
	mac := [6]byte{2, 0, 0, 0, 0, 7}
	d, err := NewAdminDevice(mac)
	if err != nil {
		t.Fatal(err)
	}
	req := make([]byte, AdminDescriptorSize)
	req[2], req[3], req[17] = 8, 1, 1
	got, err := d.Complete(req, true, 1, true)
	if err != nil || got[2] != 0 || binary.LittleEndian.Uint32(got[16:20]) != 2 ||
		binary.LittleEndian.Uint32(got[24:28]) != 48 || binary.LittleEndian.Uint32(got[28:32]) != 48 ||
		string(got[32:38]) != string(mac[:]) || binary.LittleEndian.Uint32(got[40:44]) != MaxMTU {
		t.Fatalf("attributes: %x %v", got, err)
	}
	req[17] = 2
	got, err = d.Complete(req, true, 2, false)
	if err != nil || got[2] != AdminStatusUnsupported {
		t.Fatalf("unknown feature: %x %v", got, err)
	}
	req[17], req[16] = 1, 0x80
	got, err = d.Complete(req, true, 3, true)
	if err != nil || got[2] != AdminStatusMalformed {
		t.Fatalf("reserved: %x %v", got, err)
	}
	req[16], req[3] = 0, 5
	got, err = d.Complete(req, true, 4, true)
	if err != nil || got[2] != AdminStatusUnsupported {
		t.Fatalf("indirect: %x %v", got, err)
	}
}
