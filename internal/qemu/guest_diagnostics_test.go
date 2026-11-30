// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pouf/internal/report"
)

func TestUnconfiguredGVNICGuestDiagnostic(t *testing.T) {
	for _, tc := range []struct {
		name, profile, network, device, serial string
		want                                   bool
	}{
		{"netbsd", "gce", "isolated", "gvnic", "pci0: vendor 1ae0 product 0042 (ethernet network, revision 0x01) at 3 not configured\r\n", true},
		{"independent", "gce", "isolated", "gvnic-vfio", "vendor 0x1AE0 product 0x0042: not configured\n", true},
		{"different-product", "gce", "isolated", "gvnic", "vendor 1ae0 product 0043 not configured\n", false},
		{"configured", "gce", "isolated", "gvnic", "vendor 1ae0 product 0042 configured\n", false},
		{"kernel-timestamp", "gce", "isolated", "gvnic", "[   1.0264710] vendor 1ae0 product 0042 (ethernet network) at pci0 dev 3 function 0 not configured\n", true},
		{"echoed-command", "gce", "isolated", "gvnic", "root# dmesg | grep -E 'vendor 1ae0 product 0042 .*not configured'\n", false},
		{"other-line", "gce", "isolated", "gvnic", "vendor 1ae0 product 0042\nother device not configured\n", false},
		{"virtio", "gce", "isolated", "virtio", "vendor 1ae0 product 0042 not configured\n", false},
		{"offline", "gce", "none", "gvnic", "vendor 1ae0 product 0042 not configured\n", false},
		{"other-profile", "ec2", "isolated", "gvnic", "vendor 1ae0 product 0042 not configured\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "serial.log"), []byte(tc.serial), 0600); err != nil {
				t.Fatal(err)
			}
			r := &report.Report{Directory: dir}
			recordGuestDeviceDiagnostics(Config{Profile: tc.profile, Network: tc.network, NetworkDevice: tc.device}, r)
			if (len(r.Checks) == 1) != tc.want {
				t.Fatalf("checks: %+v", r.Checks)
			}
			if tc.want && (r.Checks[0].Name != "gce-gvnic-binding" || r.Checks[0].Status != report.Unsupported || r.Checks[0].Required || !strings.Contains(r.Checks[0].Detail, "--network-device virtio")) {
				t.Fatalf("diagnostic: %+v", r.Checks[0])
			}
			r.Complete()
			if r.Status != report.Passed {
				t.Fatalf("advisory affected run status: %s", r.Status)
			}
		})
	}
}
