// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"pouf/internal/image"
	"pouf/internal/provider/gce"
	"pouf/internal/report"
)

// This exercises gVNIC and GCE storage across a guest reboot, checking the
// private disk, authenticated host key and provider identity. The opt-in
// coherent NVMe variant uses the mediated GCE NVMe endpoint instead of SCSI.
func TestGCERebootIntegration(t *testing.T) {
	testGCERebootIntegration(t, false, "amd64")
}

func TestGCEVFIORebootIntegration(t *testing.T) {
	testGCERebootIntegration(t, true, "amd64")
}

func TestGCEVFIOARM64RebootIntegration(t *testing.T) {
	testGCERebootIntegration(t, true, "arm64")
}

func testGCERebootIntegration(t *testing.T, vfio bool, arch string) {
	t.Helper()
	path, binary, user := os.Getenv("POUF_CLOUD_INIT_IMAGE"), os.Getenv("POUF_GVE_QEMU"), os.Getenv("POUF_CLOUD_INIT_USER")
	if vfio {
		binary = os.Getenv("POUF_PLUGIN_QEMU")
	}
	if arch == "arm64" {
		path, binary = os.Getenv("POUF_GVNIC_VFIO_ARM64_IMAGE"), os.Getenv("POUF_PLUGIN_QEMU_ARM64")
	}
	if os.Getenv("POUF_TEST_GCE_REBOOT") != "1" || path == "" || binary == "" || user == "" || (vfio && os.Getenv("POUF_TEST_GCE_VFIO_REBOOT") != "1") {
		t.Skip("set GCE reboot, image, user, and the matching QEMU variables")
	}
	nic := "gvnic"
	if vfio {
		nic = "gvnic-vfio"
	}
	info, err := image.Inspect(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	const name = "boot-abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuv"
	const userData = "#cloud-config\npackage_update: false\npackage_upgrade: false\nwrite_files:\n  - path: /var/tmp/pouf-gce-reboot-persistent\n    permissions: '0644'\n    content: persisted\nruncmd:\n  - [sh, -c, 'echo once >> /var/tmp/pouf-gce-instance-runs']\n"
	coherentNVMe := os.Getenv("POUF_TEST_GCE_COHERENT_NVME") == "1"
	diskAssertion := `test "$(readlink -f /dev/disk/by-id/scsi-0Google_PersistentDisk_` + name + `-part1)" = "$(readlink -f "$root")"`
	if coherentNVMe {
		diskAssertion = `test "$(lsblk -no PKNAME "$root")" = nvme0n1
 test "$(cat /sys/class/nvme/nvme0/model | xargs)" = nvme_card-pd
 test "$(cat /sys/class/nvme/nvme0/serial | xargs)" = nvme_card-pd
 test "$(cat /sys/class/nvme/nvme0/device/vendor)" = 0x1ae0
 test "$(cat /sys/class/nvme/nvme0/device/device)" = 0x001f`
	}
	workload := `set -eu
 test "$(cat /var/tmp/pouf-gce-reboot-persistent)" = persisted
 test "$(wc -l < /var/tmp/pouf-gce-instance-runs)" = 1
 root=$(findmnt -n -o SOURCE /)
 ` + diskAssertion + `
 python3 - <<'PY'
import urllib.request
req = urllib.request.Request('http://metadata.google.internal/computeMetadata/v1/instance/disks/0/device-name', headers={'Metadata-Flavor':'Google'})
with urllib.request.urlopen(req, timeout=5) as r:
    assert r.read() == b'` + name + `'
PY`
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	cfg := Config{Profile: "gce", RootDevice: "gce-pd", GCEDiskDeviceName: name, NetworkDevice: nic, Arch: arch, Boot: "bios", Accel: "tcg", MemoryMiB: 1024, CPUs: 2, QEMUBinary: binary, VerifyReboot: true, SSHUser: user}
	if os.Getenv("POUF_TEST_GCE_COHERENT_GVNIC") == "1" {
		cfg.GCEGVNICCoherentDMA = true
		// Send additional inbound SSH data on both boots. TCP segmentation
		// depends on the negotiated network settings.
		workload += "\n# " + strings.Repeat("0123456789abcdef", 1024)
	}
	jumbo := os.Getenv("POUF_TEST_GCE_MEDIATED_JUMBO") == "1"
	stressIO := os.Getenv("POUF_TEST_GCE_MEDIATED_STRESS_IO") == "1"
	if stressIO && (!jumbo || !cfg.GCEGVNICCoherentDMA || !coherentNVMe) {
		t.Fatal("concurrent I/O diagnostic requires mediated gVNIC, mediated NVMe and jumbo traffic")
	}
	jumboPackets := 4
	if jumbo {
		if raw := os.Getenv("POUF_TEST_GCE_MEDIATED_JUMBO_PACKETS"); raw != "" {
			jumboPackets, err = strconv.Atoi(raw)
			if err != nil || jumboPackets < 1 || jumboPackets > 128 {
				t.Fatal("jumbo packet count must be 1 through 128")
			}
		}
		if !cfg.GCEGVNICCoherentDMA {
			t.Fatal("jumbo diagnostic requires the mediated gVNIC test path")
		}
		cfg.NetworkMTU = 9000
		workload += `
 test "$(cat /sys/class/net/enp0s3/mtu)" = 9000
 sudo -n python3 - <<'PYJUMBO'
import os, socket, struct, threading
stop_disk = threading.Event()
disk_started = threading.Event()
disk_errors = []
disk_cycles = [0]
def exercise_disk():
    try:
        fd = os.open('/var/tmp/pouf-combined-io', os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            while not stop_disk.is_set():
                data = bytes([disk_cycles[0] % 251]) * 65536
                assert os.pwrite(fd, data, 0) == len(data)
                os.fdatasync(fd)
                os.posix_fadvise(fd, 0, len(data), os.POSIX_FADV_DONTNEED)
                assert os.pread(fd, len(data), 0) == data
                disk_cycles[0] += 1
                disk_started.set()
        finally:
            os.close(fd)
    except BaseException as error:
        disk_errors.append(error)
        disk_started.set()
if POUF_STRESS_IO:
    disk_thread = threading.Thread(target=exercise_disk, daemon=True)
    disk_thread.start()
    assert disk_started.wait(30), 'disk workload did not start'
    assert not disk_errors, disk_errors
payload = bytes(i % 251 for i in range(8972))
ident = os.getpid() & 0xffff
capture = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
capture.bind(('enp0s3', 0))
capture.settimeout(15)
sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
sock.setsockopt(socket.IPPROTO_IP, 10, 2)
disk_cycles_before_network = disk_cycles[0]
for sequence in range(1, POUF_PACKET_LIMIT):
    packet = struct.pack('!BBHHH', 8, 0, 0, ident, sequence) + payload
    words = packet + b'\x00' if len(packet) % 2 else packet
    checksum = sum(struct.unpack('!%dH' % (len(words) // 2), words))
    while checksum >> 16:
        checksum = (checksum & 0xffff) + (checksum >> 16)
    packet = struct.pack('!BBHHH', 8, 0, (~checksum) & 0xffff, ident, sequence) + payload
    sock.sendto(packet, ('10.0.2.2', 0))
    while True:
        frame, _ = capture.recvfrom(16384)
        if len(frame) < 42 or frame[12:14] != b'\x08\x00' or frame[23] != 1:
            continue
        off = 14 + (frame[14] & 15) * 4
        msg = frame[off:]
        if len(msg) >= 8 and msg[0] == 0 and struct.unpack_from('!HH', msg, 4) == (ident, sequence):
            assert struct.unpack_from('!H', frame, 16)[0] == 9000
            assert struct.unpack_from('!H', frame, 20)[0] & 0x3fff == 0
            assert msg[8:] == payload
            break
if POUF_STRESS_IO:
    stop_disk.set()
    disk_thread.join(30)
    assert not disk_thread.is_alive(), 'disk workload did not finish'
    assert not disk_errors, disk_errors
    assert disk_cycles[0] > disk_cycles_before_network, 'disk did not progress during network workload'
PYJUMBO`
		workload = strings.ReplaceAll(workload, "POUF_PACKET_LIMIT", strconv.Itoa(jumboPackets+1))
		workload = strings.ReplaceAll(workload, "POUF_STRESS_IO", map[bool]string{true: "True", false: "False"}[stressIO])
	}
	if coherentNVMe {
		cfg.RootDevice, cfg.GCENVMeCoherentDMA = "gce-nvme-vfio", true
		if arch == "amd64" {
			cfg.Boot, cfg.FirmwareCode, cfg.FirmwareVars = "uefi", os.Getenv("POUF_GCE_NVME_UEFI_CODE"), os.Getenv("POUF_GCE_NVME_UEFI_VARS")
			if cfg.FirmwareCode == "" || cfg.FirmwareVars == "" {
				t.Skip("set POUF_GCE_NVME_UEFI_CODE and POUF_GCE_NVME_UEFI_VARS")
			}
		}
	}
	if arch == "arm64" {
		cfg.Boot, cfg.FirmwareCode, cfg.FirmwareVars = "uefi", os.Getenv("POUF_GVNIC_VFIO_ARM64_UEFI_CODE"), os.Getenv("POUF_GVNIC_VFIO_ARM64_UEFI_VARS")
		if cfg.FirmwareCode == "" || cfg.FirmwareVars == "" {
			t.Skip("set ARM64 UEFI code and vars paths")
		}
	}
	r, err := Run(ctx, RunOptions{
		Image: info, OutputRoot: t.TempDir(),
		Config:      cfg,
		GCEMetadata: gce.Config{UserData: []byte(userData)}, AssertCommands: []string{workload},
	})
	if r == nil {
		t.Fatalf("missing report: %v", err)
	}
	if err != nil || r.Status != report.Passed {
		serial, _ := os.ReadFile(filepath.Join(r.Directory, "serial.log"))
		t.Fatalf("GCE reboot: %v, status %s, checks %+v\n%s", err, r.Status, r.Checks, serial[max(0, len(serial)-6000):])
	}
	if r.Scope != "gce-reboot" || len(r.Boots) != 2 || r.Boots[0].BootID == r.Boots[1].BootID || r.Boots[0].SSHHostKeyFingerprint == "" || r.Boots[0].SSHHostKeyFingerprint != r.Boots[1].SSHHostKeyFingerprint {
		t.Fatalf("incorrect reboot evidence: scope=%s boots=%+v", r.Scope, r.Boots)
	}
	required := map[string]bool{"reboot-boot-id": false, "reboot-cloud-init": false, "reboot-instance-identity": false, "workload-1": false, "reboot-workload-1": false, "source-unchanged": false}
	for _, c := range r.Checks {
		if _, ok := required[c.Name]; ok && c.Required && c.Status == report.Passed {
			required[c.Name] = true
		}
	}
	for name, ok := range required {
		if !ok {
			t.Errorf("missing passing %s check", name)
		}
	}
	if jumbo {
		minimum := uint64(2 * jumboPackets)
		if r.Network.MTU != 9000 || r.Network.JumboFramesReceived < minimum || r.Network.JumboFramesSent < minimum {
			t.Fatalf("missing bidirectional jumbo-frame evidence across boots: %+v", r.Network)
		}
		t.Logf("jumbo frames across boots: sent=%d received=%d", r.Network.JumboFramesSent, r.Network.JumboFramesReceived)
	}
	qmp, err := os.ReadFile(filepath.Join(r.Directory, "qmp.jsonl"))
	if err != nil || !strings.Contains(string(qmp), `"event":"RESET"`) {
		t.Fatalf("missing QMP reset: %v", err)
	}
	trace, err := os.ReadFile(filepath.Join(r.Directory, "metadata.jsonl"))
	if err != nil || strings.Count(string(trace), "/computeMetadata/v1/instance/disks/0/device-name") < 2 {
		t.Fatalf("missing metadata requests across boots: %v", err)
	}
}
