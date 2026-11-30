// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"pouf/internal/image"
	"pouf/internal/provider/gce"
	"pouf/internal/report"
)

// This opt-in test changes GRUB only on Pouf's disposable overlay, reboots,
// and requires the guest to mount root using the complete GCE by-id path.
func TestGCELongDiskNameBoot(t *testing.T) {
	path, binary := os.Getenv("POUF_CLOUD_INIT_IMAGE"), os.Getenv("POUF_GVE_QEMU")
	if os.Getenv("POUF_TEST_GCE_BYID_BOOT") != "1" || path == "" || binary == "" {
		t.Skip("set POUF_TEST_GCE_BYID_BOOT, POUF_CLOUD_INIT_IMAGE and POUF_GVE_QEMU")
	}
	data, err := os.ReadFile("testdata/gce_long_disk_boot.yaml")
	if err != nil {
		t.Fatal(err)
	}
	name := "boot-abcdefghijklmnopqrstuvwxyz01234"
	if os.Getenv("POUF_TEST_GCE_PD_63") == "1" {
		longName := "boot-abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuv"
		data = []byte(strings.ReplaceAll(string(data), name, longName))
		name = longName
	}
	info, err := image.Inspect(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	result, err := Run(ctx, RunOptions{
		Image: info, OutputRoot: t.TempDir(),
		Config:      Config{Profile: "gce", RootDevice: "gce-pd", GCEDiskDeviceName: name, NetworkDevice: "gvnic", Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 1024, CPUs: 2, QEMUBinary: binary, AllowGuestReboot: true},
		GCEMetadata: gce.Config{UserData: data}, ExpectSerial: regexp.MustCompile(`POUF_GCE_BYID_BOOT_OK`),
	})
	if result == nil {
		t.Fatalf("missing report: %v", err)
	}
	serial, readErr := os.ReadFile(filepath.Join(result.Directory, "serial.log"))
	if readErr != nil {
		t.Fatal(readErr)
	}
	if err != nil || result.Status != report.Passed {
		t.Fatalf("GCE persistent-root boot: %v, status %s\n%s", err, result.Status, serial[max(0, len(serial)-6000):])
	}
	root := "root=/dev/disk/by-id/scsi-0Google_PersistentDisk_" + name + "-part1"
	if bytes.Count(serial, []byte("Command line:")) < 2 || !bytes.Contains(serial, []byte(root)) {
		t.Fatal("missing initial and persistent-root kernel boot evidence")
	}
	qmp, err := os.ReadFile(filepath.Join(result.Directory, "qmp.jsonl"))
	if err != nil || !bytes.Contains(qmp, []byte(`"event":"RESET"`)) {
		t.Fatalf("missing QMP reset evidence: %v", err)
	}
	sourceUnchanged := false
	for _, check := range result.Checks {
		if check.Name == "source-unchanged" && check.Required && check.Status == report.Passed {
			sourceUnchanged = true
		}
	}
	if !sourceUnchanged {
		t.Fatal("source preservation was not verified")
	}
}
