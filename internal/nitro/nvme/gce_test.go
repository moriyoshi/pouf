// SPDX-License-Identifier: MIT OR Apache-2.0

package nvme

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
)

func TestGCENVMeIdentity(t *testing.T) {
	name := "a" + strings.Repeat("b", 61) + "c"
	i := Identity{Provider: GCE, DeviceName: name, CapacityBytes: 4 << 30, BlockSize: 512}
	ctrl, err := i.IdentifyController()
	if err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint16(ctrl[:2]) != 0x1ae0 || strings.TrimSpace(string(ctrl[4:24])) != "nvme_card-pd" || strings.TrimSpace(string(ctrl[24:64])) != "nvme_card-pd" || strings.TrimSpace(string(ctrl[64:72])) != "2" {
		t.Fatal("incorrect Google controller identity")
	}
	ns, err := i.IdentifyNamespace()
	if err != nil || binary.LittleEndian.Uint64(ns[:8]) != (4<<30)/512 {
		t.Fatalf("namespace capacity: %v", err)
	}
	end := bytes.IndexByte(ns[384:], 0)
	if end < 0 {
		t.Fatal("namespace metadata is not NUL-terminated")
	}
	var metadata struct {
		DeviceName string `json:"device_name"`
	}
	if err := json.Unmarshal(ns[384:384+end], &metadata); err != nil || metadata.DeviceName != name {
		t.Fatalf("namespace metadata: %+v: %v", metadata, err)
	}
	for _, invalid := range []string{"", "-disk", "disk-", "Disk", "a_b", strings.Repeat("a", 64)} {
		i.DeviceName = invalid
		if i.Validate() == nil {
			t.Fatalf("accepted invalid device name %q", invalid)
		}
	}
}

func TestGCENVMeDoesNotExposeEBSStats(t *testing.T) {
	i := Identity{Provider: GCE, DeviceName: "boot-disk", CapacityBytes: 1 << 20, BlockSize: 512}
	r, err := NewRegistersWithBackend(make(ram, 0x10000), i, newTestDisk(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	cmd := make([]byte, 64)
	cmd[0], cmd[40] = 2, ebsStatsLogID
	if _, _, handled, err := r.adminCommand(cmd); handled || err != nil {
		t.Fatalf("GCE controller exposed EBS statistics: handled=%t err=%v", handled, err)
	}
}
