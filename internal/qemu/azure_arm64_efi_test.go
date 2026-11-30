// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"strings"
	"testing"
)

func TestAzureEFIRootPartition(t *testing.T) {
	parts := []azureEFIPartition{
		{Node: "/tmp/root.raw2", Type: "B921B045-1DF0-41C3-AF44-4C6F280D3FAE"},
		{Node: "/tmp/root.raw15", Type: "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"},
	}
	root, err := azureEFIRootPartition("/tmp/root.raw", parts, 0)
	if err != nil || root != &parts[0] {
		t.Fatalf("automatic selection: root=%v err=%v", root, err)
	}
	parts[0].Type = "0FC63DAF-8483-4772-8E79-3D69D8477DE4"
	if root, err := azureEFIRootPartition("/tmp/root.raw", parts, 0); err != nil || root != &parts[0] {
		t.Fatalf("generic Linux selection: root=%v err=%v", root, err)
	}
	parts[0].Type = "00000000-0000-0000-0000-000000000000"
	if _, err := azureEFIRootPartition("/tmp/root.raw", parts, 0); err == nil {
		t.Fatal("accepted a layout without a Linux candidate")
	}
	if root, err := azureEFIRootPartition("/tmp/root.raw", parts, 2); err != nil || root != &parts[0] {
		t.Fatalf("explicit nonstandard type: root=%v err=%v", root, err)
	}
	parts[0].Type = "B921B045-1DF0-41C3-AF44-4C6F280D3FAE"
	parts = append(parts, azureEFIPartition{Node: "/tmp/root.raw3", Type: "0fc63daf-8483-4772-8e79-3d69d8477de4"})
	if _, err := azureEFIRootPartition("/tmp/root.raw", parts, 0); err == nil {
		t.Fatal("accepted ambiguous root candidates")
	}
	root, err = azureEFIRootPartition("/tmp/root.raw", parts, 3)
	if err != nil || root != &parts[2] {
		t.Fatalf("explicit selection: root=%v err=%v", root, err)
	}
	if _, err := azureEFIRootPartition("/tmp/root.raw", parts, 4); err == nil {
		t.Fatal("accepted missing explicit partition")
	}
	parts[0].Node = "/tmp/root.raw02"
	if _, err := azureEFIRootPartition("/tmp/root.raw", parts, 3); err == nil {
		t.Fatal("accepted invalid partition node")
	}
}

func TestAzureEFIKernelArgs(t *testing.T) {
	got, err := azureEFIKernelArgs("  quiet  systemd.log_level=info console=ttyAMA0,115200  ")
	if err != nil || got != "quiet systemd.log_level=info console=ttyAMA0,115200" {
		t.Fatalf("args=%q error=%v", got, err)
	}
	for _, value := range []string{"quiet; reboot", "quiet\nreboot", "foo=$(bar)", "foo='bar'", strings.Repeat("x", 4097)} {
		if _, err := azureEFIKernelArgs(value); err == nil {
			t.Errorf("accepted invalid kernel arguments %q", value)
		}
	}
}

func TestAzureEFIDebugfsFiles(t *testing.T) {
	valid := "/2/040755/0/0/.//\n/3/040755/0/0/..//\n/4/100644/0/0/linux.mod/123/\n/5/120777/0/0/link/12/\n"
	files, err := azureEFIDebugfsFiles([]byte(valid), 10, 1000, 1000)
	if err != nil || len(files) != 1 || !files["linux.mod"] {
		t.Fatalf("files=%v error=%v", files, err)
	}
	for name, input := range map[string]string{
		"malformed":       "/4/100644/0/0/linux.mod/123\n",
		"unsafe name":     "/4/100644/0/0/evil name/12/\n",
		"duplicate":       "/4/100644/0/0/linux.mod/12/\n/5/100644/0/0/linux.mod/12/\n",
		"oversized file":  "/4/100644/0/0/linux.mod/1001/\n",
		"oversized total": "/4/100644/0/0/a.mod/600/\n/5/100644/0/0/b.mod/600/\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := azureEFIDebugfsFiles([]byte(input), 10, 1000, 1000); err == nil {
				t.Fatal("accepted invalid directory")
			}
		})
	}
}
