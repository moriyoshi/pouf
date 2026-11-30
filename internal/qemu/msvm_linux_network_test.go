// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// provisionMSVMLinuxNetwork edits only the test's private disk copy. The Debian
// cloud image has no persistent networkd configuration, and this firmware
// diagnostic does not expose a PCI optical drive for NoCloud media.
func provisionMSVMLinuxNetwork(t *testing.T, diskPath, dir string) int64 {
	t.Helper()
	out, err := exec.Command("sfdisk", "--json", diskPath).Output()
	if err != nil {
		t.Fatalf("inspect private Linux disk: %v", err)
	}
	var table struct {
		PartitionTable struct {
			Label      string `json:"label"`
			SectorSize int64  `json:"sectorsize"`
			Partitions []struct {
				Start int64 `json:"start"`
				Size  int64 `json:"size"`
			} `json:"partitions"`
		} `json:"partitiontable"`
	}
	if err := json.Unmarshal(out, &table); err != nil {
		t.Fatal(err)
	}
	p := table.PartitionTable
	if p.Label != "gpt" || p.SectorSize != 512 || len(p.Partitions) == 0 || p.Partitions[0].Start <= 0 || p.Partitions[0].Size <= 0 {
		t.Fatal("expected a GPT Linux image with a first partition and 512-byte sectors")
	}
	disk, err := os.OpenFile(diskPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	info, err := disk.Stat()
	if err != nil {
		t.Fatal(err)
	}
	start, count := p.Partitions[0].Start, p.Partitions[0].Size
	if start > info.Size()/512 || count > info.Size()/512-start {
		t.Fatal("first partition exceeds the private disk")
	}
	offset, size := start*512, count*512
	partitionPath := filepath.Join(dir, "linux-root.ext4")
	part, err := os.OpenFile(partitionPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer part.Close()
	if _, err := io.CopyN(part, io.NewSectionReader(disk, offset, size), size); err != nil {
		t.Fatal(err)
	}
	// Provision a DHCP configuration and a bounded metadata probe into the
	// disposable root. The service prints a marker only after validating the
	// response; the host independently observes the metadata request.
	files := []struct{ name, guest, content string }{
		{"pouf-dhcp.network", "/etc/systemd/network/10-pouf-test.network", "[Match]\nMACAddress=52:54:00:12:34:56\n\n[Network]\nDHCP=ipv4\n"},
		{"pouf-metadata.service", "/etc/systemd/system/pouf-metadata.service", "[Unit]\nDescription=Pouf metadata integration probe\nAfter=network-online.target\nWants=network-online.target\n[Service]\nType=oneshot\nExecStart=/usr/bin/python3 /usr/local/lib/pouf-metadata-probe.py\nStandardOutput=journal+console\nStandardError=journal+console\n[Install]\nWantedBy=multi-user.target\n"},
		{"pouf-metadata-probe.py", "/usr/local/lib/pouf-metadata-probe.py", `import http.client
import ctypes
import mmap
import os
import resource
import signal
import time

resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
for code in (bytes.fromhex("b9b00000400f32c3"), bytes.fromhex("b9b000004031c031d20f30c3")):
    memory = mmap.mmap(-1, len(code), prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
    memory.write(code)
    address = ctypes.addressof(ctypes.c_char.from_buffer(memory))
    child = os.fork()
    if child == 0:
        ctypes.CFUNCTYPE(None)(address)()
        os._exit(0)
    _, status = os.waitpid(child, 0)
    if not os.WIFSIGNALED(status) or os.WTERMSIG(status) != signal.SIGSEGV:
        raise RuntimeError("user-mode synthetic timer MSR did not fault: %d" % status)
    memory.close()
print("POUF_LINUX_TIMER_PRIVILEGE_OK", flush=True)

path = "/pouf-linux-storvsp-check"
expected = b"pouf-storvsp-durable-check\n"
with open(path, "wb") as out:
    out.write(expected)
    out.flush()
    os.fsync(out.fileno())
dirfd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
try:
    os.fsync(dirfd)
finally:
    os.close(dirfd)
os.sync()
with open(path, "rb") as source:
    if source.read() != expected:
        raise RuntimeError("StorVSP root readback mismatch")
print("POUF_LINUX_STORAGE_OK", flush=True)

for attempt in range(45):
    try:
        conn = http.client.HTTPConnection("169.254.169.254", timeout=2)
        conn.request("GET", "/metadata/instance/compute/vmId?api-version=2021-08-01&format=text", headers={"Metadata": "true"})
        response = conn.getresponse()
        data = response.read()
        conn.close()
        if response.status == 200 and data == b"01234567-89ab-cdef-0123-456789abcdef":
            print("POUF_LINUX_METADATA_OK", flush=True)
            break
    except (OSError, http.client.HTTPException):
        pass
    time.sleep(1)
else:
    print("POUF_LINUX_METADATA_FAIL", flush=True)
    raise SystemExit(1)
`},
	}
	if os.Getenv("POUF_TEST_MSVM_X64_RAM2048") == "1" {
		const highMemory = `import ctypes
import mmap
import struct
page = os.sysconf("SC_PAGE_SIZE")
pagemap = os.open("/proc/self/pagemap", os.O_RDONLY)
blocks = []
found = False
try:
    for i in range(10):
        block = mmap.mmap(-1, 128 * 1024 * 1024)
        blocks.append(block)
        for pos in range(0, len(block), page):
            block[pos] = (pos // page + i) % 251
        address = ctypes.addressof(ctypes.c_char.from_buffer(block))
        for pos in range(0, len(block), 256 * page):
            entry = struct.unpack("Q", os.pread(pagemap, 8, ((address + pos) // page) * 8))[0]
            physical = (entry & ((1 << 55) - 1)) * page
            if entry >> 63 and physical >= (1 << 30):
                assert block[pos] == (pos // page + i) % 251
                found = True
                break
        if found:
            break
    if not found:
        raise RuntimeError("no writable guest page found above 1 GiB")
finally:
    os.close(pagemap)
    for block in blocks:
        block.close()
print("POUF_LINUX_HIGHMEM_OK", flush=True)

`
		for i := range files {
			if files[i].name == "pouf-metadata-probe.py" {
				files[i].content = strings.Replace(files[i].content, "path = \"/pouf-linux-storvsp-check\"", highMemory+"path = \"/pouf-linux-storvsp-check\"", 1)
			}
		}
	}
	for _, file := range files {
		path := filepath.Join(dir, file.name)
		if err := os.WriteFile(path, []byte(file.content), 0644); err != nil {
			t.Fatal(err)
		}
		command := fmt.Sprintf("write %s %s", path, file.guest)
		out, err = exec.Command("debugfs", "-w", "-R", command, partitionPath).CombinedOutput()
		if err != nil {
			t.Fatalf("configure private Linux root: %v\n%s", err, out)
		}
		out, err = exec.Command("debugfs", "-R", "cat "+file.guest, partitionPath).Output()
		if err != nil || !bytes.Equal(out, []byte(file.content)) {
			t.Fatalf("verify private Linux file %s: %v\n%s", file.guest, err, out)
		}
	}
	link := "/etc/systemd/system/multi-user.target.wants/pouf-metadata.service"
	out, err = exec.Command("debugfs", "-w", "-R", "symlink "+link+" /etc/systemd/system/pouf-metadata.service", partitionPath).CombinedOutput()
	if err != nil {
		t.Fatalf("enable metadata probe: %v\n%s", err, out)
	}
	out, err = exec.Command("debugfs", "-R", "stat "+link, partitionPath).Output()
	if err != nil || !bytes.Contains(out, []byte(`Fast link dest: "/etc/systemd/system/pouf-metadata.service"`)) {
		t.Fatalf("verify enabled metadata probe: %v\n%s", err, out)
	}
	if _, err := part.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	if _, err := disk.Seek(offset, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	if _, err := io.CopyN(disk, part, size); err != nil {
		t.Fatal(err)
	}
	return offset
}

// Verify the synchronized file from the backing disk after QEMU exits, rather
// than treating a cached in-guest read as evidence of a persisted write.
func verifyMSVMLinuxRootWrite(t *testing.T, diskPath, dir string, offset int64) {
	t.Helper()
	partitionPath := filepath.Join(dir, "linux-root.ext4")
	part, err := os.OpenFile(partitionPath, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	info, err := part.Stat()
	if err != nil {
		part.Close()
		t.Fatal(err)
	}
	disk, err := os.Open(diskPath)
	if err != nil {
		part.Close()
		t.Fatal(err)
	}
	_, copyErr := io.CopyN(part, io.NewSectionReader(disk, offset, info.Size()), info.Size())
	err = errors.Join(copyErr, disk.Close(), part.Close())
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("debugfs", "-R", "cat /pouf-linux-storvsp-check", partitionPath).Output()
	if err != nil || string(out) != "pouf-storvsp-durable-check\n" {
		t.Fatalf("verify StorVSP backing disk write: %v\n%s", err, out)
	}
}
