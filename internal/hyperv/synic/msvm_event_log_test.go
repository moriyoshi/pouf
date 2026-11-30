// SPDX-License-Identifier: MIT OR Apache-2.0

package synic

import (
	"encoding/binary"
	"testing"
)

func TestMSVMFirmwareEventChannel(t *testing.T) {
	m := &testRAM{data: make([]byte, 2048)}
	p := m.data[64:]
	p[0] = 1
	binary.LittleEndian.PutUint32(p[16:], 1)
	binary.LittleEndian.PutUint32(p[24:], 88)
	d := p[28:]
	binary.LittleEndian.PutUint32(d[48:], 1)
	binary.LittleEndian.PutUint32(d[56:], 64)
	binary.LittleEndian.PutUint32(d[60:], 24)
	binary.LittleEndian.PutUint32(d[64:], 0x10006)
	binary.LittleEndian.PutUint64(d[72:], 99)
	result, err := ReadMSVMFirmwareEventChannel(m, 64)
	if err != nil || len(result.Events) != 1 || result.EventsWritten != 1 {
		t.Fatalf("read: %+v %v", result, err)
	}
	status, extended, ok := result.Events[0].BootDeviceStatus()
	if !ok || status != 0x10006 || extended != 99 {
		t.Fatalf("boot event %#x %d %v", status, extended, ok)
	}
	binary.LittleEndian.PutUint32(d[60:], ^uint32(0))
	if _, err := ReadMSVMFirmwareEventChannel(m, 64); err == nil {
		t.Fatal("oversized payload accepted")
	}
	binary.LittleEndian.PutUint32(d[60:], 24)
	binary.LittleEndian.PutUint32(d[56:], 0)
	if _, err := ReadMSVMFirmwareEventChannel(m, 64); err == nil {
		t.Fatal("short header accepted")
	}
	binary.LittleEndian.PutUint32(p[24:], 0)
	if _, err := ReadMSVMFirmwareEventChannel(m, 64); err == nil {
		t.Fatal("empty channel accepted")
	}
}
