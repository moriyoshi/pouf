// SPDX-License-Identifier: MIT OR Apache-2.0

package gvnic

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestRegistersAdminQueueLifecycle(t *testing.T) {
	for _, modern := range []bool{false, true} {
		t.Run(map[bool]string{false: "pfn", true: "address"}[modern], func(t *testing.T) {
			m := &adminMemory{memory: memory{bytes: make([]byte, 0x7000)}}
			mac := [6]byte{2, 0, 0, 0, 0, 7}
			r, err := NewRegisters(m, 8, mac)
			if err != nil {
				t.Fatal(err)
			}
			if status, _ := r.Read32(RegDeviceStatus); status != DeviceStatusLink|DeviceStatusReset {
				t.Fatalf("status %x", status)
			}
			if err := r.Write32(RegAdminDoorbell, 1); !errors.Is(err, ErrRegister) {
				t.Fatal("doorbell without queue")
			}
			if modern {
				if err := r.Write32(RegDriverStatus, DriverStatusRun); !errors.Is(err, ErrRegister) {
					t.Fatal("run with no queue")
				}
				if err := r.Write32(RegAdminBaseLow, 0x1000); err != nil {
					t.Fatal(err)
				}
				if err := r.Write16(RegAdminLength, PageSize); err != nil {
					t.Fatal(err)
				}
				if err := r.Write32(RegDriverStatus, DriverStatusRun); err != nil {
					t.Fatal(err)
				}
			} else if err := r.Write32(RegAdminPFN, 1); err != nil {
				t.Fatal(err)
			}
			if err := r.Write32(RegAdminBaseLow, 0x2000); !errors.Is(err, ErrRegister) {
				t.Fatal("active queue reprogrammed")
			}
			if err := r.Write8(RegDriverVersion, 1); err != nil {
				t.Fatal(err)
			}
			if version, _ := r.Read8(RegDriverVersion); version != 1 {
				t.Fatal("driver version")
			}
			cmd := m.bytes[0x1000:0x1040]
			binary.BigEndian.PutUint32(cmd, 1)
			binary.BigEndian.PutUint64(cmd[8:], 0x3000)
			binary.BigEndian.PutUint32(cmd[16:], 1)
			binary.BigEndian.PutUint32(cmd[20:], 40)
			m.failAddr = 0x1004
			if err := r.Write32(RegAdminDoorbell, 1); !errors.Is(err, fault) {
				t.Fatalf("status fault: %v", err)
			}
			if counter, _ := r.Read32(RegAdminEventCounter); counter != 0 {
				t.Fatal("counter advanced on failure")
			}
			m.failAddr = 0
			if err := r.Write32(RegAdminDoorbell, 1); err != nil {
				t.Fatal(err)
			}
			if counter, _ := r.Read32(RegAdminEventCounter); counter != 1 || binary.BigEndian.Uint32(cmd[4:]) != StatusPassed {
				t.Fatal("admin command incomplete")
			}
			if got := m.bytes[0x3018:0x301e]; string(got) != string(mac[:]) {
				t.Fatalf("MAC %x", got)
			}
			if err := r.Write32(RegAdminDoorbell, 65); !errors.Is(err, ErrAdmin) {
				t.Fatal("overfull ring accepted")
			}
			r.SetLink(false)
			if modern {
				err = r.Write32(RegDriverStatus, DriverStatusReset)
			} else {
				err = r.Write32(RegAdminPFN, 0)
			}
			if err != nil {
				t.Fatal(err)
			}
			if status, _ := r.Read32(RegDeviceStatus); status != DeviceStatusReset {
				t.Fatalf("reset status %x", status)
			}
			if counter, _ := r.Read32(RegAdminEventCounter); counter != 0 {
				t.Fatal("reset retained counter")
			}
			if r.admin != nil {
				t.Fatal("reset retained queue")
			}
		})
	}
}

func TestRegistersRejectInvalidAccess(t *testing.T) {
	m := &adminMemory{memory: memory{bytes: make([]byte, 0x7000)}}
	if _, err := NewRegisters(m, 8, [6]byte{1}); !errors.Is(err, ErrRegister) {
		t.Fatal("multicast MAC accepted")
	}
	r, _ := NewRegisters(m, 8, [6]byte{2})
	if err := r.Write16(RegAdminLength, 64); err != nil {
		t.Fatal(err)
	}
	if err := r.Write32(RegAdminBaseLow, 0x1001); err != nil {
		t.Fatal(err)
	}
	if err := r.Write32(RegDriverStatus, DriverStatusRun); !errors.Is(err, ErrRegister) {
		t.Fatal("invalid length accepted")
	}
	if err := r.Write16(RegAdminLength, PageSize); err != nil {
		t.Fatal(err)
	}
	if err := r.Write32(RegDriverStatus, DriverStatusRun); !errors.Is(err, ErrAdmin) {
		t.Fatal("unaligned address accepted")
	}
	if _, err := r.Read32(RegDriverVersion); !errors.Is(err, ErrRegister) {
		t.Fatal("invalid access width accepted")
	}
	if err := r.Write32(RegDeviceStatus, 0); !errors.Is(err, ErrRegister) {
		t.Fatal("read-only register written")
	}
}

func TestRegistersGQIOptInPersistsAcrossReset(t *testing.T) {
	m := &adminMemory{memory: memory{bytes: make([]byte, 0x7000)}}
	r, _ := NewRegisters(m, 8, [6]byte{2})
	if err := r.EnableGQI(3); err != nil {
		t.Fatal(err)
	}
	if err := r.Write32(RegAdminPFN, 1); err != nil {
		t.Fatal(err)
	}
	old := r.GQI()
	if old == nil {
		t.Fatal("GQI missing")
	}
	cmd := m.bytes[0x1000:0x1040]
	binary.BigEndian.PutUint32(cmd, 2)
	binary.BigEndian.PutUint64(cmd[8:], 0x2000)
	binary.BigEndian.PutUint64(cmd[16:], 0x3000)
	binary.BigEndian.PutUint32(cmd[24:], 2)
	binary.BigEndian.PutUint32(cmd[28:], 2)
	binary.BigEndian.PutUint32(cmd[32:], 64)
	binary.BigEndian.PutUint32(cmd[36:], 1)
	cmd[40] = 2
	if err := r.Write32(RegAdminDoorbell, 1); err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint32(cmd[4:]) != StatusPassed || old.resources == nil {
		t.Fatal("register doorbell did not configure GQI")
	}
	if err := r.Write32(RegAdminPFN, 0); err != nil {
		t.Fatal(err)
	}
	if r.GQI() != nil {
		t.Fatal("reset retained manager")
	}
	if err := r.Write32(RegAdminPFN, 1); err != nil {
		t.Fatal(err)
	}
	if r.GQI() == nil || r.GQI() == old {
		t.Fatal("GQI not recreated on reactivation")
	}
}

func TestQPLOnlyDiscoveryAndReset(t *testing.T) {
	memory := &adminMemory{memory: memory{bytes: make([]byte, 0x7000)}}
	r, err := NewRegisters(memory, 4096, [6]byte{2})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.SetQPLOnly(); err != nil {
		t.Fatal(err)
	}
	if err := r.EnableGQI(3); err != nil {
		t.Fatal(err)
	}
	for generation := 0; generation < 2; generation++ {
		if err := r.Write32(RegAdminPFN, 1); err != nil {
			t.Fatal(err)
		}
		if err := r.SetQPLOnly(); !errors.Is(err, ErrRegister) {
			t.Fatal("accepted change after activation")
		}
		desc := r.admin.deviceDescription()
		if binary.BigEndian.Uint16(desc[30:32]) != 2 || binary.BigEndian.Uint16(desc[32:34]) != 68 || binary.BigEndian.Uint16(desc[40:42]) != 3 || binary.BigEndian.Uint16(desc[52:54]) != 8 || binary.BigEndian.Uint16(desc[68:70]) != 0 {
			t.Fatalf("unexpected QPL-only descriptor: %x", desc)
		}
		cmd := make([]byte, 64)
		binary.BigEndian.PutUint32(cmd, 2)
		binary.BigEndian.PutUint64(cmd[8:], 0x2000)
		binary.BigEndian.PutUint64(cmd[16:], 0x3000)
		binary.BigEndian.PutUint32(cmd[24:], 2)
		binary.BigEndian.PutUint32(cmd[28:], 2)
		binary.BigEndian.PutUint32(cmd[32:], 64)
		binary.BigEndian.PutUint32(cmd[36:], 1)
		cmd[40] = 1
		if status, _, _, err := r.GQI().prepare(cmd); err != nil || status != StatusInvalid {
			t.Fatalf("raw format accepted: %x %v", status, err)
		}
		cmd[40] = 2
		if status, _, _, err := r.GQI().prepare(cmd); err != nil || status != StatusPassed {
			t.Fatalf("QPL format rejected: %x %v", status, err)
		}
		if err := r.Write32(RegAdminPFN, 0); err != nil {
			t.Fatal(err)
		}
	}
}

func TestQPLOnlyDiscoveryWithLimitedPages(t *testing.T) {
	memory := &adminMemory{memory: memory{bytes: make([]byte, 0x7000)}}
	r, err := NewRegisters(memory, 8, [6]byte{2})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.SetQPLOnly(); err != nil {
		t.Fatal(err)
	}
	if err := r.EnableGQI(3); err != nil {
		t.Fatal(err)
	}
	if err := r.Write32(RegAdminPFN, 1); err != nil {
		t.Fatal(err)
	}
	desc := r.admin.deviceDescription()
	if binary.BigEndian.Uint16(desc[30:32]) != 1 || binary.BigEndian.Uint16(desc[32:34]) != 52 || binary.BigEndian.Uint16(desc[40:42]) != 3 {
		t.Fatalf("limited QPL-only descriptor advertised wrong format: %x", desc)
	}
}
