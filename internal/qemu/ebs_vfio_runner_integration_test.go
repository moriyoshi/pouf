// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package qemu

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"pouf/internal/hyperv/storvsp"
	"pouf/internal/image"
	"pouf/internal/network"
	"pouf/internal/provider/ec2"
	"pouf/internal/report"
)

// Verify that the independent EBS and ENA endpoints survive a guest reboot.
func TestEC2VFIOReboot(t *testing.T) {
	testEC2VFIOReboot(t, "amd64")
}

// Exercise the EBS vendor statistics page through an unmodified guest NVMe
// driver. The operation counts must reflect real guest reads and writes.
func TestEC2VFIOEBSStatistics(t *testing.T) {
	path, binary, code, vars, user := os.Getenv("POUF_EBS_ROOT_IMAGE"), os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_EBS_UEFI_CODE"), os.Getenv("POUF_EBS_UEFI_VARS"), os.Getenv("POUF_CLOUD_INIT_USER")
	if path == "" || binary == "" || code == "" || vars == "" || user == "" || os.Getenv("POUF_EBS_STATS") != "1" {
		t.Skip("set EBS guest variables and POUF_EBS_STATS=1")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	info, err := image.Inspect(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Profile: "ec2", ProviderHardware: true, RootDevice: "nitro-ebs-vfio", NetworkDevice: "ena-vfio", Network: "isolated", Metadata: "ec2", Arch: "amd64", Boot: "uefi", Accel: "tcg", CPUs: 2, MemoryMiB: 1024, QEMUBinary: binary, FirmwareCode: code, FirmwareVars: vars, VerifyProvisioning: true, SSHUser: user}
	const check = `sudo -n python3 - <<'PYSTATS'
import ctypes, fcntl, mmap, os, struct
fd = os.open('/dev/nvme0', os.O_RDONLY)
def stats():
    buf = ctypes.create_string_buffer(4096)
    cmd = bytearray(72)
    cmd[0] = 2
    struct.pack_into('<I', cmd, 4, 1)
    struct.pack_into('<Q', cmd, 24, ctypes.addressof(buf))
    struct.pack_into('<I', cmd, 36, len(buf))
    struct.pack_into('<I', cmd, 40, 0xd0 | (1024 << 16))
    assert fcntl.ioctl(fd, 0xc0484e41, cmd, True) == 0
    data = buf.raw
    assert struct.unpack_from('<I', data)[0] == 0x3c23b510
    values = struct.unpack_from('<6Q', data, 8)
    for offset, count in ((512, values[0]), (2056, values[1])):
        bins = struct.unpack_from('<Q', data, offset)[0]
        assert bins == 16
        assert sum(struct.unpack_from('<I', data, offset+8+i*24+16)[0] for i in range(bins)) == count
    return values
buf = mmap.mmap(-1, 4096)
try:
    before = stats()
    disk = os.open('/dev/nvme0n1', os.O_RDONLY | os.O_DIRECT)
    try:
        assert os.preadv(disk, [buf], 0) == 4096
    finally:
        os.close(disk)
    name = '/var/tmp/pouf-ebs-stats-check'
    try:
        out = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_DIRECT, 0o600)
        try:
            assert os.writev(out, [buf]) == 4096
            os.fsync(out)
        finally:
            os.close(out)
    finally:
        try: os.unlink(name)
        except FileNotFoundError: pass
    after = stats()
    assert after[0] >= before[0] + 1 and after[1] >= before[1] + 1, (before, after)
    assert after[2] >= before[2] + 4096 and after[3] >= before[3] + 4096, (before, after)
finally:
    buf.close()
    os.close(fd)
PYSTATS`
	result, err := Run(ctx, RunOptions{Image: info, Config: cfg, OutputRoot: t.TempDir(), AssertCommands: []string{check}})
	if err != nil || result == nil || result.Status != report.Passed {
		if result != nil {
			log, _ := os.ReadFile(filepath.Join(result.Directory, "provisioning.log"))
			t.Logf("guest provisioning log:\n%s", log)
		}
		t.Fatalf("EBS statistics guest: %v report=%+v", err, result)
	}
	if digest, err := image.Digest(ctx, info.Path); err != nil || digest != info.SHA256 {
		t.Fatalf("source image changed: %v", err)
	}
}

func TestEC2VFIOARM64Reboot(t *testing.T) {
	testEC2VFIOReboot(t, "arm64")
}

func testEC2VFIOReboot(t *testing.T, arch string) {
	t.Helper()
	path, binary, code, vars, user := os.Getenv("POUF_EBS_ROOT_IMAGE"), os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_EBS_UEFI_CODE"), os.Getenv("POUF_EBS_UEFI_VARS"), os.Getenv("POUF_CLOUD_INIT_USER")
	if arch == "arm64" {
		path, binary, code, vars = os.Getenv("POUF_EBS_ARM64_IMAGE"), os.Getenv("POUF_PLUGIN_QEMU_ARM64"), os.Getenv("POUF_EBS_ARM64_UEFI_CODE"), os.Getenv("POUF_EBS_ARM64_UEFI_VARS")
	}
	if path == "" || binary == "" || code == "" || vars == "" || user == "" || os.Getenv("POUF_EBS_REBOOT") != "1" {
		t.Skip("set EBS guest variables and POUF_EBS_REBOOT=1")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	info, err := image.Inspect(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Profile: "ec2", ProviderHardware: true, RootDevice: "nitro-ebs-vfio", NetworkDevice: "ena-vfio", Network: "isolated", Metadata: "ec2", Arch: arch, Boot: "uefi", Accel: "tcg", CPUs: 2, MemoryMiB: 1024, QEMUBinary: binary, FirmwareCode: code, FirmwareVars: vars, VerifyReboot: true, SSHUser: user}
	if os.Getenv("POUF_EC2_MEDIATED_EBS") == "1" {
		cfg.EC2EBSCoherentDMA = true
	}
	if os.Getenv("POUF_EC2_MEDIATED_ENA") == "1" {
		cfg.EC2ENACoherentDMA = true
	}
	const userData = "#cloud-config\npackage_update: false\npackage_upgrade: false\nwrite_files:\n  - path: /var/tmp/pouf-ebs-reboot-value\n    content: persisted\nruncmd:\n  - [sh, -c, 'echo once >> /var/tmp/pouf-ebs-reboot-runs']\n"
	firmwareLog := `sudo -n python3 - <<'PYFW'
import ctypes, fcntl, os, struct
data = ctypes.create_string_buffer(512)
cmd = bytearray(72)
cmd[0] = 2
struct.pack_into('<I', cmd, 4, 0xffffffff)
struct.pack_into('<Q', cmd, 24, ctypes.addressof(data))
struct.pack_into('<I', cmd, 36, len(data))
struct.pack_into('<I', cmd, 40, 3 | (127 << 16))
fd = os.open('/dev/nvme0', os.O_RDONLY)
try:
    assert fcntl.ioctl(fd, 0xc0484e41, cmd, True) == 0
finally:
    os.close(fd)
assert data.raw[0] == 1 and data.raw[8:16] == b'1.0     ', data.raw[:16]
PYFW`
	assertions := []string{`test "$(cat /var/tmp/pouf-ebs-reboot-value)" = persisted`, `test "$(wc -l < /var/tmp/pouf-ebs-reboot-runs)" -eq 1`, `test "$(findmnt -n -o MAJ:MIN /)" = "$(lsblk -dn -o MAJ:MIN /dev/nvme0n1p1)"`, firmwareLog}
	if cfg.EC2EBSCoherentDMA {
		assertions = append(assertions, `set -eu
 test "$(cat /sys/class/nvme/nvme0/model | xargs)" = "Amazon Elastic Block Store"
 test "$(cat /sys/class/nvme/nvme0/device/vendor)" = 0x1d0f
 test "$(cat /sys/class/nvme/nvme0/device/device)" = 0x8061`)
	}
	if cfg.EC2ENACoherentDMA {
		assertions = append(assertions, `set -eu
 test "$(cat /sys/class/net/enp0s3/device/vendor)" = 0x1d0f
 test "$(cat /sys/class/net/enp0s3/device/device)" = 0xec20
 python3 - <<'PYIMDS'
import urllib.request
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
req = urllib.request.Request('http://169.254.169.254/latest/api/token', method='PUT', headers={'X-aws-ec2-metadata-token-ttl-seconds':'60'})
with opener.open(req, timeout=5) as response:
    token = response.read().decode()
req = urllib.request.Request('http://169.254.169.254/latest/meta-data/instance-id', headers={'X-aws-ec2-metadata-token':token})
with opener.open(req, timeout=5) as response:
    assert response.read().startswith(b'i-')
PYIMDS`+"\n# "+strings.Repeat("0123456789abcdef", 1024))
	}
	jumbo := os.Getenv("POUF_EC2_MEDIATED_JUMBO") == "1"
	stress := os.Getenv("POUF_EC2_MEDIATED_STRESS") == "1"
	if stress && (!jumbo || !cfg.EC2EBSCoherentDMA || !cfg.EC2ENACoherentDMA) {
		t.Fatal("concurrent I/O test requires both mediated devices and jumbo traffic")
	}
	jumboPackets := 8
	if stress {
		jumboPackets = 32
	}
	if jumbo {
		if !cfg.EC2ENACoherentDMA {
			t.Fatal("jumbo diagnostic requires mediated ENA")
		}
		cfg.NetworkMTU = 9000
		assertions = append(assertions, `set -eu
 test "$(cat /sys/class/net/enp0s3/mtu)" = 9000
 sudo -n python3 - <<'PYJUMBO'
import os, socket, struct, threading
stop_disk = threading.Event()
disk_started = threading.Event()
disk_errors = []
disk_cycles = [0]
def exercise_disk():
    try:
        fd = os.open('/var/tmp/pouf-ec2-overlap-io', os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o600)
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
if POUF_EC2_STRESS:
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
    sock.sendto(struct.pack('!BBHHH', 8, 0, (~checksum) & 0xffff, ident, sequence) + payload, ('10.0.2.2', 0))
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
if POUF_EC2_STRESS:
    stop_disk.set()
    disk_thread.join(30)
    assert not disk_thread.is_alive(), 'disk workload did not finish'
    assert not disk_errors, disk_errors
    assert disk_cycles[0] > disk_cycles_before_network, 'disk did not progress during network workload'
PYJUMBO`)
		last := len(assertions) - 1
		assertions[last] = strings.ReplaceAll(assertions[last], "POUF_EC2_STRESS", map[bool]string{true: "True", false: "False"}[stress])
		assertions[last] = strings.ReplaceAll(assertions[last], "POUF_PACKET_LIMIT", strconv.Itoa(jumboPackets+1))
	}
	if os.Getenv("POUF_EBS_CACHE_CHECK") == "1" {
		assertions = append(assertions, `sudo -n python3 - <<'PYCACHE'
import fcntl, os, struct
fd = os.open('/dev/nvme0', os.O_RDWR)
def feature(op, value=0):
    cmd = bytearray(72)
    cmd[0] = op
    struct.pack_into('<I', cmd, 40, 6)
    struct.pack_into('<I', cmd, 44, value)
    status = fcntl.ioctl(fd, 0xc0484e41, cmd, True)
    assert status == 0, (op, status)
    return struct.unpack_from('<I', cmd, 68)[0]
try:
    assert feature(10) == 1
    try:
        assert feature(9, 0) == 0
        assert feature(10) == 0
    finally:
        assert feature(9, 1) == 0
    assert feature(10) == 1
finally:
    os.close(fd)
PYCACHE`)
	}
	r, err := Run(ctx, RunOptions{Image: info, Config: cfg, OutputRoot: t.TempDir(), Metadata: ec2.Config{UserData: []byte(userData), RequireToken: true}, AssertCommands: assertions})
	if err != nil || r == nil || r.Status != report.Passed {
		if r != nil {
			log, _ := os.ReadFile(filepath.Join(r.Directory, "provisioning.log"))
			t.Logf("guest provisioning log:\n%s", log)
		}
		t.Fatalf("EBS reboot: %v report=%+v", err, r)
	}
	if r.Scope != "ec2-reboot" || len(r.Boots) != 2 || r.Boots[0].BootID == "" || r.Boots[1].BootID == "" || r.Boots[0].BootID == r.Boots[1].BootID || r.Boots[0].SSHHostKeyFingerprint == "" || r.Boots[0].SSHHostKeyFingerprint != r.Boots[1].SSHHostKeyFingerprint {
		t.Fatalf("invalid reboot evidence: %+v", r.Boots)
	}
	if jumbo {
		if r.Network.MTU != 9000 || r.Network.JumboFramesReceived < uint64(2*jumboPackets) || r.Network.JumboFramesSent < uint64(2*jumboPackets) {
			t.Fatalf("missing jumbo traffic across boots: %+v", r.Network)
		}
		t.Logf("jumbo frames across boots: sent=%d received=%d", r.Network.JumboFramesSent, r.Network.JumboFramesReceived)
	}
	digest, err := image.Digest(ctx, info.Path)
	if err != nil || digest != info.SHA256 {
		t.Fatalf("source image changed: %v", err)
	}
	t.Logf("EBS reboot passed: %s -> %s", r.Boots[0].BootID, r.Boots[1].BootID)
}

// Verify that provisioning state written through EBS survives capture and is
// reprocessed under a new EC2 identity on a second independent boot.
func TestEC2VFIOReprovisioning(t *testing.T) {
	path, binary, code, vars, user := os.Getenv("POUF_EBS_ROOT_IMAGE"), os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_EBS_UEFI_CODE"), os.Getenv("POUF_EBS_UEFI_VARS"), os.Getenv("POUF_CLOUD_INIT_USER")
	if path == "" || binary == "" || code == "" || vars == "" || user == "" {
		t.Skip("set EBS image, plugin QEMU, UEFI firmware paths, and cloud-init user")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	info, err := image.Inspect(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Profile: "ec2", ProviderHardware: true, RootDevice: "nitro-ebs-vfio", NetworkDevice: "ena-vfio", Network: "isolated", Metadata: "ec2", Arch: "amd64", Boot: "uefi", Accel: "tcg", CPUs: 2, MemoryMiB: 1024, QEMUBinary: binary, FirmwareCode: code, FirmwareVars: vars, VerifyReprovisioning: true, SSHUser: user}
	first := "#cloud-config\npackage_update: false\npackage_upgrade: false\nwrite_files:\n  - path: /var/tmp/pouf-ebs-value\n    content: initial\nruncmd:\n  - [sh, -c, 'echo once >> /var/tmp/pouf-ebs-runs']\n"
	second := strings.ReplaceAll(first, "content: initial", "content: replacement")
	r, err := Run(ctx, RunOptions{Image: info, Config: cfg, OutputRoot: t.TempDir(), Metadata: ec2.Config{UserData: []byte(first), RequireToken: true}, ReprovisionUserData: []byte(second), AssertCommands: []string{"test -s /var/tmp/pouf-ebs-value"}, ReprovisionCommands: []string{`test "$(cat /var/tmp/pouf-ebs-value)" = replacement`, `test "$(wc -l < /var/tmp/pouf-ebs-runs)" -eq 2`}})
	if err != nil || r == nil || r.Status != report.Passed {
		t.Fatalf("EBS reprovisioning: %v report=%+v", err, r)
	}
	if len(r.Instances) != 2 || r.CachedImage == nil {
		t.Fatalf("missing two-boot evidence: %+v", r)
	}
	digest, err := image.Digest(ctx, info.Path)
	if err != nil || digest != info.SHA256 {
		t.Fatalf("source image changed: %v", err)
	}
	t.Logf("EBS reprovisioning passed: %s -> %s", r.Instances[0].InstanceID, r.Instances[1].InstanceID)
}

// Exercise Linux block discard through the independent EBS root controller.
func TestEC2VFIOAMD64Discard(t *testing.T) {
	path, binary, code, vars, user := os.Getenv("POUF_EBS_ROOT_IMAGE"), os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_EBS_UEFI_CODE"), os.Getenv("POUF_EBS_UEFI_VARS"), os.Getenv("POUF_CLOUD_INIT_USER")
	if path == "" || binary == "" || code == "" || vars == "" || user == "" || os.Getenv("POUF_EBS_DISCARD") != "1" {
		t.Skip("set EBS guest variables and POUF_EBS_DISCARD=1")
	}
	outputRoot := t.TempDir()
	if supported, err := storvsp.ProbeDiscard(outputRoot); err != nil {
		t.Fatal(err)
	} else if !supported {
		t.Skip("test filesystem does not support discard")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	info, err := image.Inspect(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Profile: "ec2", ProviderHardware: true, RootDevice: "nitro-ebs-vfio", NetworkDevice: "ena-vfio", Network: "isolated", Metadata: "ec2", Arch: "amd64", Boot: "uefi", Accel: "tcg", CPUs: 2, MemoryMiB: 1024, QEMUBinary: binary, FirmwareCode: code, FirmwareVars: vars, VerifyProvisioning: true, SSHUser: user}
	if os.Getenv("POUF_EBS_DISCARD_FOUR") == "1" {
		cfg.CPUs = 4
	}
	if os.Getenv("POUF_EBS_DISCARD_EIGHT") == "1" {
		if cfg.CPUs != 2 {
			t.Fatal("FOUR and EIGHT cannot both be selected")
		}
		cfg.CPUs = 8
	}
	var seen, seenZeroes atomic.Bool
	observe := func(op byte, nsid uint32, lba uint64) {
		if op == 9 && nsid == 1 {
			seen.Store(true)
		}
		if op == 8 && nsid == 1 && lba == 104 {
			seenZeroes.Store(true)
		}
	}
	command := `sudo -n sh -exc 'test "$(blockdev --getss /dev/nvme0n1)" -eq 512; test "$(cat /sys/block/nvme0n1/queue/discard_max_bytes)" -gt 0; for p in /sys/class/block/nvme0n1/nvme0n1p*/start; do test "$(cat "$p")" -gt 104; done; printf POUF | dd of=/dev/nvme0n1 bs=512 seek=96 conv=notrunc status=none; sync; python3 -c "import os,fcntl,struct; f=os.open(\"/dev/nvme0n1\",os.O_RDWR); fcntl.ioctl(f,0x1277,struct.pack(\"QQ\",49152,4096)); os.close(f)"; test -z "$(dd if=/dev/nvme0n1 iflag=direct bs=512 skip=96 count=8 status=none | od -An -v -tx1 | tr -d " 0\n")"'`
	zeroes := `sudo -n sh -exc 'for p in /sys/class/block/nvme0n1/nvme0n1p*/start; do test "$(cat "$p")" -gt 112; done; printf POUF | dd of=/dev/nvme0n1 bs=512 seek=104 conv=notrunc status=none; sync; python3 -c "import sys,fcntl,struct; f=open(sys.argv[1],sys.argv[2],buffering=0); c=bytearray(72); c[0]=8; struct.pack_into(sys.argv[3],c,4,1); struct.pack_into(sys.argv[3],c,40,104); struct.pack_into(sys.argv[3],c,48,7|(1<<25)|(1<<30)); assert fcntl.ioctl(f.fileno(),0xc0484e43,c,True)==0" /dev/nvme0n1 rb+ "<I"; test -z "$(dd if=/dev/nvme0n1 iflag=direct bs=512 skip=104 count=8 status=none | od -An -v -tx1 | tr -d " 0\n")"'`
	assertions := []string{command, zeroes, fmt.Sprintf(`test "$(getconf _NPROCESSORS_ONLN)" -eq %d`, cfg.CPUs)}
	if cfg.CPUs > 2 {
		assertions = append(assertions, fmt.Sprintf(`for i in $(seq 0 %d); do test -d "/sys/block/nvme0n1/mq/$i"; done`, cfg.CPUs-1))
	}
	var queueReads [8]atomic.Uint32
	var mixedReads, mixedWrites [8]atomic.Uint32
	var observeCompletion func(uint16, byte, uint32, uint64, uint16)
	mixed := os.Getenv("POUF_EBS_QUEUE_MIXED") == "1"
	if mixed && os.Getenv("POUF_EBS_QUEUE_TRAFFIC") != "1" {
		t.Fatal("mixed queue I/O requires POUF_EBS_QUEUE_TRAFFIC=1")
	}
	if os.Getenv("POUF_EBS_QUEUE_TRAFFIC") == "1" {
		if cfg.CPUs != 4 && cfg.CPUs != 8 {
			t.Fatal("queue traffic check requires four or eight vCPUs")
		}
		observeCompletion = func(qid uint16, op byte, nsid uint32, lba uint64, status uint16) {
			if op == 2 && nsid == 1 && status == 0 && qid >= 1 && int(qid) <= cfg.CPUs && lba >= 256 && lba < uint64(256+8*cfg.CPUs) && (lba-256)%8 == 0 {
				queueReads[qid-1].Or(1 << uint((lba-256)/8))
			}
			if mixed && (op == 1 || op == 2) && nsid == 1 && status == 0 && qid >= 1 && int(qid) <= cfg.CPUs && lba >= 512 && lba < uint64(512+8*cfg.CPUs) && (lba-512)%8 == 0 {
				mask := uint32(1) << uint((lba-512)/8)
				if op == 1 {
					mixedWrites[qid-1].Or(mask)
				} else {
					mixedReads[qid-1].Or(mask)
				}
			}
		}
		assertions = append(assertions, fmt.Sprintf(`set -eu
for p in /sys/class/block/nvme0n1/nvme0n1p*/start; do test "$(cat "$p")" -gt %d; done
sudo -n python3 - %d <<'PYQUEUE'
import mmap, os, sys
count = int(sys.argv[1])
buf = mmap.mmap(-1, 4096)
fd = os.open('/dev/nvme0n1', os.O_RDONLY | os.O_DIRECT)
try:
    for cpu in range(count):
        os.sched_setaffinity(0, {cpu})
        assert os.preadv(fd, [buf], (256 + cpu * 8) * 512) == 4096
finally:
    os.close(fd)
    buf.close()
PYQUEUE`, 256+8*cfg.CPUs, cfg.CPUs))
		if mixed {
			assertions = append(assertions, fmt.Sprintf(`set -eu
for p in /sys/class/block/nvme0n1/nvme0n1p*/start; do test "$(cat "$p")" -gt %d; done
sudo -n python3 - %d <<'PYMIXED'
import concurrent.futures, mmap, os, sys, threading
count = int(sys.argv[1])
start = threading.Barrier(count, timeout=30)
def worker(cpu):
    os.sched_setaffinity(0, {cpu})
    fd = os.open('/dev/nvme0n1', os.O_RDWR | os.O_DIRECT)
    output = mmap.mmap(-1, 4096)
    incoming = mmap.mmap(-1, 4096)
    offset = (512 + cpu * 8) * 512
    try:
        start.wait()
        for iteration in range(8):
            value = bytes([(cpu * 31 + iteration + 1) & 255]) * 4096
            output[:] = value
            assert os.pwritev(fd, [output], offset) == 4096
            assert os.preadv(fd, [incoming], offset) == 4096
            assert incoming[:] == value, (cpu, iteration)
    finally:
        os.close(fd)
        output.close()
        incoming.close()
with concurrent.futures.ThreadPoolExecutor(max_workers=count) as pool:
    for result in pool.map(worker, range(count)):
        pass
PYMIXED`, 512+8*cfg.CPUs, cfg.CPUs))
		}
	}
	r, err := Run(ctx, RunOptions{Image: info, Config: cfg, OutputRoot: outputRoot, AssertCommands: assertions, onEBSCommand: observe, onEBSIOComplete: observeCompletion})
	if err != nil || r == nil || r.Status != report.Passed {
		if r != nil {
			serial, _ := os.ReadFile(filepath.Join(r.Directory, "serial.log"))
			provision, _ := os.ReadFile(filepath.Join(r.Directory, "provisioning.log"))
			t.Fatalf("guest discard: %v report=%+v\nprovisioning: %s\nserial: %s", err, r, provision, serial)
		}
		t.Fatal(err)
	}
	if !seen.Load() {
		t.Fatal("guest did not issue an NVMe Dataset Management command")
	}
	if !seenZeroes.Load() {
		t.Fatal("guest did not issue the expected NVMe Write Zeroes command")
	}
	if observeCompletion != nil {
		var all uint32
		for queue := 0; queue < cfg.CPUs; queue++ {
			mask := queueReads[queue].Load()
			if mask == 0 {
				t.Fatalf("queue %d saw no completed pinned read", queue+1)
			}
			all |= mask
		}
		if all != uint32(1<<cfg.CPUs)-1 {
			t.Fatalf("missing pinned reads: CPU mask %#x", all)
		}
		t.Logf("completed pinned reads on %d NVMe queues", cfg.CPUs)
		if mixed {
			var allReads, allWrites uint32
			for queue := 0; queue < cfg.CPUs; queue++ {
				reads, writes := mixedReads[queue].Load(), mixedWrites[queue].Load()
				if reads == 0 || writes == 0 {
					t.Fatalf("queue %d missing mixed I/O: reads=%#x writes=%#x", queue+1, reads, writes)
				}
				allReads |= reads
				allWrites |= writes
			}
			want := uint32(1<<cfg.CPUs) - 1
			if allReads != want || allWrites != want {
				t.Fatalf("missing mixed I/O: reads=%#x writes=%#x", allReads, allWrites)
			}
			t.Logf("completed concurrent reads and writes on %d NVMe queues", cfg.CPUs)
		}
	}
	if serial, readErr := os.ReadFile(filepath.Join(r.Directory, "serial.log")); readErr == nil {
		for _, line := range strings.Split(string(serial), "\n") {
			if strings.Contains(line, "default/read/poll queues") {
				t.Logf("guest NVMe queues: %s", line)
			}
		}
	}
	disk, err := os.Open(filepath.Join(r.Directory, "root.raw"))
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	holesVerified := true
	for _, offset := range []int64{49152, 53248} {
		hole, seekErr := unix.Seek(int(disk.Fd()), offset, unix.SEEK_HOLE)
		if seekErr == unix.EINVAL || seekErr == unix.ENOTSUP {
			t.Logf("filesystem does not support SEEK_HOLE: %v", seekErr)
			holesVerified = false
			break
		}
		if seekErr != nil || hole != offset {
			t.Fatalf("deallocated offset %d was not a hole: got %d, %v", offset, hole, seekErr)
		}
	}
	if holesVerified {
		t.Log("both deallocated ranges are holes in the disposable backing file")
	}
	if digest, err := image.Digest(ctx, info.Path); err != nil || digest != info.SHA256 {
		t.Fatalf("source image changed: %v", err)
	}
}

// Opt-in full runner boot: EC2 EBS and ENA endpoints share one TCG process.
func TestEC2VFIORunnerBoot(t *testing.T) {
	path, binary, code, vars := os.Getenv("POUF_EBS_ROOT_IMAGE"), os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_EBS_UEFI_CODE"), os.Getenv("POUF_EBS_UEFI_VARS")
	if path == "" || binary == "" || code == "" || vars == "" {
		t.Skip("set EBS image, plugin QEMU, and UEFI firmware paths")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	info, err := image.Inspect(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Profile: "ec2", ProviderHardware: true, RootDevice: "nitro-ebs-vfio", NetworkDevice: "ena-vfio", Network: "isolated", Metadata: "ec2", Arch: "amd64", Boot: "uefi", Accel: "tcg", CPUs: 2, MemoryMiB: 1024, QEMUBinary: binary, FirmwareCode: code, FirmwareVars: vars}
	r, err := Run(ctx, RunOptions{Image: info, Config: cfg, OutputRoot: t.TempDir(), ExpectSerial: regexp.MustCompile(`login:`)})
	if err != nil {
		if r != nil {
			b, _ := os.ReadFile(filepath.Join(r.Directory, "qemu.log"))
			serial, _ := os.ReadFile(filepath.Join(r.Directory, "serial.log"))
			t.Fatalf("runner: %v\nqemu: %s\nserial: %s", err, b, serial)
		}
		t.Fatal(err)
	}
	serial, err := os.ReadFile(filepath.Join(r.Directory, "serial.log"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ToLower(string(serial))
	if !strings.Contains(text, "nvme nvme0:") || !strings.Contains(text, "ena ") {
		t.Fatalf("missing EBS or ENA guest driver:\n%s", serial)
	}
	if strings.Contains(text, "i/o cmd(") || strings.Contains(text, "operation not supported error, dev nvme") {
		t.Fatalf("NVMe I/O errors in guest log:\n%s", serial)
	}
	if r.Network.DHCPACKs == 0 {
		t.Fatalf("guest did not obtain DHCP over ENA: %+v", r.Network)
	}
	if _, err := os.Stat(filepath.Join(r.Directory, "root.raw")); err != nil {
		t.Fatal(err)
	}
	digest, err := image.Digest(ctx, info.Path)
	if err != nil || digest != info.SHA256 {
		t.Fatalf("source image changed: %v", err)
	}
	t.Logf("EC2 guest reached login with EBS and ENA; DHCP acknowledgements=%d", r.Network.DHCPACKs)
}

// Exercise the independent EBS and ENA endpoints together with an unmodified
// ARM64 cloud guest, including authenticated provisioning and networking.
func TestEC2VFIOARM64RunnerBoot(t *testing.T) {
	testEC2VFIOARM64RunnerBoot(t, 2)
}

// Compare the same guest, EC2 metadata and EBS storage with a generic NIC.
func TestEC2VFIOARM64VirtioRecoveryControl(t *testing.T) {
	if os.Getenv("POUF_EBS_ARM64_VIRTIO_CONTROL") != "1" {
		t.Skip("set POUF_EBS_ARM64_VIRTIO_CONTROL=1 for the comparison guest")
	}
	t.Setenv("POUF_EBS_ARM64_ENA_REOPEN", "1")
	testEC2VFIOARM64RunnerBoot(t, 2)
}

// The four-vCPU case checks that all CPUs actually come online, alongside
// provisioning and traffic through the independent Nitro devices.
func TestEC2VFIOARM64FourCPURunnerBoot(t *testing.T) {
	if os.Getenv("POUF_EBS_ARM64_SMP") != "1" {
		t.Skip("set POUF_EBS_ARM64_SMP=1 for the four-vCPU guest")
	}
	testEC2VFIOARM64RunnerBoot(t, 4)
}

func TestEC2VFIOARM64EightCPURunnerBoot(t *testing.T) {
	if os.Getenv("POUF_EBS_ARM64_EIGHT") != "1" {
		t.Skip("set POUF_EBS_ARM64_EIGHT=1 for the eight-vCPU guest")
	}
	testEC2VFIOARM64RunnerBoot(t, 8)
}

func testEC2VFIOARM64RunnerBoot(t *testing.T, cpus int) {
	t.Helper()
	path, binary, code, vars, user := os.Getenv("POUF_EBS_ARM64_IMAGE"), os.Getenv("POUF_PLUGIN_QEMU_ARM64"), os.Getenv("POUF_EBS_ARM64_UEFI_CODE"), os.Getenv("POUF_EBS_ARM64_UEFI_VARS"), os.Getenv("POUF_CLOUD_INIT_USER")
	if path == "" || binary == "" || code == "" || vars == "" || user == "" {
		t.Skip("set ARM64 EBS image, plugin QEMU, UEFI firmware and cloud-init user")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	info, err := image.Inspect(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Profile: "ec2", ProviderHardware: true, RootDevice: "nitro-ebs-vfio", NetworkDevice: "ena-vfio", Network: "isolated", Metadata: "ec2", Arch: "arm64", Boot: "uefi", Accel: "tcg", CPUs: cpus, MemoryMiB: 1024, QEMUBinary: binary, FirmwareCode: code, FirmwareVars: vars, VerifyProvisioning: true, VerifyGuestNetwork: true, SSHUser: user}
	cfg.EC2EBSCoherentDMA = os.Getenv("POUF_EC2_MEDIATED_EBS") == "1"
	cfg.EC2ENACoherentDMA = os.Getenv("POUF_EC2_MEDIATED_ENA") == "1"
	driver := "ena"
	if os.Getenv("POUF_EBS_ARM64_VIRTIO_CONTROL") == "1" {
		cfg.ProviderHardware, cfg.NetworkDevice = false, "virtio"
		driver = "virtio_net"
	}
	assertions := []string{
		fmt.Sprintf(`test "$(getconf _NPROCESSORS_ONLN)" -eq %d`, cpus),
		`test "$(findmnt -n -o MAJ:MIN /)" = "$(lsblk -dn -o MAJ:MIN /dev/nvme0n1p1)"`,
	}
	if cpus == 8 && driver == "ena" {
		assertions = append(assertions, `set -e
for d in /sys/class/net/*; do
    if [ "$(basename "$(readlink -f "$d/device/driver")")" = ena ]; then
        test -d "$d/queues/rx-7"
        test -d "$d/queues/tx-7"
        exit 0
    fi
done
exit 1`)
		if os.Getenv("POUF_EBS_ARM64_ENA_DISTRIBUTION") == "1" {
			assertions = append(assertions, `python3 - <<'PYQUEUES'
import socket
ids = set()
for _ in range(256):
    with socket.create_connection(('169.254.169.254', 80), timeout=8) as conn:
        conn.sendall(b'GET /latest/meta-data/instance-id HTTP/1.0\r\nHost: 169.254.169.254\r\n\r\n')
        response = bytearray()
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            response.extend(chunk)
        if not response.startswith((b'HTTP/1.0 200', b'HTTP/1.1 200')):
            raise RuntimeError('metadata response: %r' % response[:80])
        ids.add(conn.getsockopt(socket.SOL_SOCKET, 56))  # SO_INCOMING_NAPI_ID
if 0 in ids or len(ids) != 8:
    raise RuntimeError('expected eight receive NAPI IDs, got %s' % sorted(ids))
print('ENA receive NAPI IDs:', sorted(ids))
PYQUEUES`)
		}
	}
	if os.Getenv("POUF_EBS_ARM64_CONTROLLER_RESET") == "1" {
		assertions = append(assertions, `set -e
file=/tmp/pouf-ebs-reset-proof
printf 'pouf-ebs-reset-proof\n' > "$file"
sync
sudo -n dd if=/dev/nvme0n1 of=/tmp/pouf-ebs-before bs=4096 count=1 iflag=direct status=none
sudo -n python3 - <<'PYRESET'
import fcntl, os
fd = os.open('/dev/nvme0', os.O_RDONLY)
try:
    fcntl.ioctl(fd, 0x4e44)
finally:
    os.close(fd)
PYRESET
sudo -n dd if=/dev/nvme0n1 of=/tmp/pouf-ebs-after bs=4096 count=1 iflag=direct status=none
test "$(wc -c < /tmp/pouf-ebs-after)" -eq 4096
cmp /tmp/pouf-ebs-before /tmp/pouf-ebs-after
test "$(cat "$file")" = pouf-ebs-reset-proof
test "$(cat /sys/class/nvme/nvme0/state)" = live
test "$(findmnt -n -o MAJ:MIN /)" = "$(lsblk -dn -o MAJ:MIN /dev/nvme0n1p1)"`)
	}
	if os.Getenv("POUF_EBS_ARM64_ENA_REOPEN") == "1" {
		workload := `set -e
nic=''
for d in /sys/class/net/*; do
    if [ "$(basename "$(readlink -f "$d/device/driver")")" = POUF_DRIVER ]; then nic="${d##*/}"; break; fi
done
test -n "$nic"
POUF_EXPECT_MTU
echo 'Routes before restart:'
ip -4 route show
networkctl status "$nic" --no-pager || true
cat /run/systemd/network/*.network || true
for n in 1 2; do
    sudo -n ip link set "$nic" down
    sleep 2
    sudo -n ip link set "$nic" up
    POUF_RENEW
    python3 - <<'PYENA'
import subprocess, time, urllib.request
for attempt in range(90):
    try:
        with urllib.request.urlopen('http://169.254.169.254/latest/meta-data/block-device-mapping/root', timeout=2) as response:
            assert response.status == 200 and response.read().strip() == b'/dev/sda1'
        break
    except (OSError, urllib.error.URLError):
        if attempt == 89:
            subprocess.run(['ip', '-4', 'addr', 'show'], check=False)
            subprocess.run(['ip', '-4', 'route', 'show'], check=False)
            subprocess.run(['networkctl', 'status', '--no-pager'], check=False)
            subprocess.run(['sudo', '-n', 'journalctl', '-u', 'systemd-networkd', '-n', '100', '--no-pager'], check=False)
            raise
        time.sleep(0.5)
PYENA
done
echo 'Routes after restarts:'
ip -4 route show
sudo -n journalctl -u systemd-networkd -n 100 --no-pager || true`
		renew := ":"
		if os.Getenv("POUF_EBS_ARM64_ENA_RENEW") == "1" {
			renew = `sudo -n networkctl renew "$nic"`
		}
		workload = strings.ReplaceAll(workload, "POUF_DRIVER", driver)
		expectMTU := ":"
		if os.Getenv("POUF_EBS_ARM64_MTU_1500") == "1" {
			expectMTU = `test "$(cat /sys/class/net/"$nic"/mtu)" -eq 1500`
		} else if os.Getenv("POUF_EBS_ARM64_MTU_9000") == "1" {
			expectMTU = `test "$(cat /sys/class/net/"$nic"/mtu)" -eq 9000`
		}
		workload = strings.ReplaceAll(workload, "POUF_EXPECT_MTU", expectMTU)
		assertions = append(assertions, strings.ReplaceAll(workload, "POUF_RENEW", renew))
	}
	if os.Getenv("POUF_EBS_ARM64_MTU_1500") == "1" {
		cfg.NetworkMTU = 1500
	}
	if os.Getenv("POUF_EBS_ARM64_MTU_9000") == "1" {
		if cfg.NetworkMTU != 0 {
			t.Fatal("MTU controls are mutually exclusive")
		}
		cfg.NetworkMTU = 9000
	}
	if os.Getenv("POUF_EBS_ARM64_MTU_9001") == "1" {
		if cfg.NetworkMTU != 0 || driver != "ena" {
			t.Fatal("9001 MTU check requires ENA and no other MTU override")
		}
		cfg.NetworkMTU = 9001
		assertions = append(assertions, `set -eu
nic=''
for d in /sys/class/net/*; do
    if [ "$(basename "$(readlink -f "$d/device/driver")")" = ena ]; then nic="${d##*/}"; break; fi
done
test -n "$nic"
test "$(cat /sys/class/net/"$nic"/mtu)" = 9001
sudo -n python3 - "$nic" <<'PY9001'
import os, socket, struct, sys
payload = bytes(i % 251 for i in range(8973))
ident = os.getpid() & 0xffff
packet = struct.pack('!BBHHH', 8, 0, 0, ident, 1) + payload
padded = packet + b'\x00' if len(packet) % 2 else packet
checksum = sum(struct.unpack('!%dH' % (len(padded) // 2), padded))
while checksum >> 16:
    checksum = (checksum & 0xffff) + (checksum >> 16)
packet = struct.pack('!BBHHH', 8, 0, (~checksum) & 0xffff, ident, 1) + payload
capture = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
capture.bind((sys.argv[1], 0)); capture.settimeout(15)
sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
sock.setsockopt(socket.IPPROTO_IP, 10, 2)
sock.sendto(packet, ('10.0.2.2', 0))
while True:
    frame, _ = capture.recvfrom(16384)
    if len(frame) < 42 or frame[12:14] != b'\x08\x00' or frame[23] != 1:
        continue
    off = 14 + (frame[14] & 15) * 4
    msg = frame[off:]
    if len(msg) >= 8 and msg[0] == 0 and struct.unpack_from('!H', msg, 4)[0] == ident:
        assert struct.unpack_from('!H', frame, 16)[0] == 9001
        assert struct.unpack_from('!H', frame, 20)[0] & 0x3fff == 0
        assert msg[8:] == payload
        break
PY9001`)
	}
	r, err := Run(ctx, RunOptions{Image: info, Config: cfg, OutputRoot: t.TempDir(), ExpectSerial: regexp.MustCompile(`login:`), AssertCommands: assertions})
	if err != nil || r == nil || r.Status != report.Passed {
		if r != nil {
			serial, _ := os.ReadFile(filepath.Join(r.Directory, "serial.log"))
			qemuLog, _ := os.ReadFile(filepath.Join(r.Directory, "qemu.log"))
			provisioning, _ := os.ReadFile(filepath.Join(r.Directory, "provisioning.log"))
			t.Fatalf("ARM64 EC2 runner: %v report=%+v\nqemu: %s\nprovisioning: %s\nserial: %s", err, r, qemuLog, provisioning, serial)
		}
		t.Fatal(err)
	}
	serial, err := os.ReadFile(filepath.Join(r.Directory, "serial.log"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ToLower(string(serial))
	if !strings.Contains(text, "nvme nvme0:") || driver == "ena" && !strings.Contains(text, "ena ") {
		t.Fatalf("missing EBS or ENA guest driver:\n%s", serial)
	}
	if strings.Contains(text, "i/o cmd(") || strings.Contains(text, "operation not supported error, dev nvme") {
		t.Fatalf("NVMe I/O errors in guest log:\n%s", serial)
	}
	if r.Network.DHCPACKs == 0 || r.Network.MetadataRequests == 0 {
		t.Fatalf("missing ENA DHCP or EC2 metadata evidence: %+v", r.Network)
	}
	if cfg.NetworkMTU != 0 && int(r.Network.MTU) != cfg.NetworkMTU {
		t.Fatalf("network MTU mismatch: requested %d, report %+v", cfg.NetworkMTU, r.Network)
	}
	if cfg.NetworkMTU == 9001 && (r.Network.JumboFramesReceived == 0 || r.Network.JumboFramesSent == 0) {
		t.Fatalf("missing bidirectional jumbo traffic: %+v", r.Network)
	}
	if os.Getenv("POUF_EBS_ARM64_ROUTE_TRACE") == "1" {
		provisioning, err := os.ReadFile(filepath.Join(r.Directory, "provisioning.log"))
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("guest network diagnostics:\n%s", provisioning)
	}
	digest, err := image.Digest(ctx, info.Path)
	if err != nil || digest != info.SHA256 {
		t.Fatalf("source image changed: %v", err)
	}
	t.Logf("ARM64 EC2 guest booted and provisioned through EBS and %s: %+v", driver, r.Network)
}

// Check a Linux NVMe passthrough issues Write Zeroes to the independent EBS
// endpoint. Only a disposable raw copy is modified, in an unpartitioned gap.
func TestEC2VFIOARM64WriteZeroes(t *testing.T) {
	path, binary, code, vars, user := os.Getenv("POUF_EBS_ARM64_IMAGE"), os.Getenv("POUF_PLUGIN_QEMU_ARM64"), os.Getenv("POUF_EBS_ARM64_UEFI_CODE"), os.Getenv("POUF_EBS_ARM64_UEFI_VARS"), os.Getenv("POUF_CLOUD_INIT_USER")
	if path == "" || binary == "" || code == "" || vars == "" || user == "" || os.Getenv("POUF_EBS_ARM64_ZEROES") != "1" {
		t.Skip("set ARM64 EBS guest variables and POUF_EBS_ARM64_ZEROES=1")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	info, err := image.Inspect(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Profile: "ec2", ProviderHardware: true, RootDevice: "nitro-ebs-vfio", NetworkDevice: "ena-vfio", Network: "isolated", Metadata: "ec2", Arch: "arm64", Boot: "uefi", Accel: "tcg", CPUs: 2, MemoryMiB: 1024, QEMUBinary: binary, FirmwareCode: code, FirmwareVars: vars, VerifyProvisioning: true, SSHUser: user}
	var seen atomic.Bool
	// The test checks the namespace and LBA as well as the opcode, to avoid
	// confusing a similarly numbered admin command with the I/O operation.
	observe := func(op byte, nsid uint32, lba uint64) {
		if op == 8 && nsid == 1 && lba == 100 {
			seen.Store(true)
		}
	}
	command := `sudo -n sh -exc 'test "$(blockdev --getss /dev/nvme0n1)" -eq 512; for p in /sys/class/block/nvme0n1/nvme0n1p*/start; do test "$(cat "$p")" -gt 108; done; printf POUF | dd of=/dev/nvme0n1 bs=512 seek=100 conv=notrunc status=none; test "$(dd if=/dev/nvme0n1 bs=1 skip=51200 count=5 status=none)" = POUF; sync; python3 -c "import sys,fcntl,struct; f=open(sys.argv[1],sys.argv[2],buffering=0); c=bytearray(72); c[0]=8; struct.pack_into(sys.argv[3],c,4,1); struct.pack_into(sys.argv[3],c,40,100); struct.pack_into(sys.argv[3],c,48,7); assert fcntl.ioctl(f.fileno(),0xc0484e43,c,True)==0" /dev/nvme0n1 rb+ "<I"; test -z "$(dd if=/dev/nvme0n1 iflag=direct bs=512 skip=100 count=8 status=none | od -An -v -tx1 | tr -d " 0\n")"'`
	r, err := Run(ctx, RunOptions{Image: info, Config: cfg, OutputRoot: t.TempDir(), AssertCommands: []string{command}, onEBSCommand: observe})
	if err != nil || r == nil || r.Status != report.Passed {
		if r != nil {
			serial, _ := os.ReadFile(filepath.Join(r.Directory, "serial.log"))
			provision, _ := os.ReadFile(filepath.Join(r.Directory, "provisioning.log"))
			t.Fatalf("guest Write Zeroes: %v report=%+v\nprovisioning: %s\nserial: %s", err, r, provision, serial)
		}
		t.Fatal(err)
	}
	if !seen.Load() {
		t.Fatal("guest zeroing succeeded without the expected NVMe Write Zeroes command")
	}
	if digest, err := image.Digest(ctx, info.Path); err != nil || digest != info.SHA256 {
		t.Fatalf("source image changed: %v", err)
	}
}

// Boot NetBSD from EBS and check ENA ping, EC2 metadata, and reverse ICMP
// through the same runner. The wrapper adds a display for keyboard input at
// the live image's UEFI boot menu; guest output is then switched to serial.
func TestEC2VFIONetBSDRunnerBoot(t *testing.T) {
	cycles := 0
	if value := os.Getenv("POUF_EBS_NETBSD_ENA_CYCLES"); value != "" {
		var err error
		cycles, err = strconv.Atoi(value)
		if err != nil || cycles < 1 || cycles > 10 {
			t.Fatal("POUF_EBS_NETBSD_ENA_CYCLES must be between 1 and 10")
		}
	}
	path, binary, code, vars := os.Getenv("POUF_EBS_NETBSD_IMAGE"), os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_EBS_UEFI_CODE"), os.Getenv("POUF_EBS_UEFI_VARS")
	chain := os.Getenv("POUF_EBS_NETBSD_NITRO_CHAIN")
	traceAPIC := os.Getenv("POUF_EBS_NETBSD_APIC_TRACE") == "1"
	if traceAPIC && chain == "" {
		t.Fatal("APIC tracing requires a traced Nitro chainloader")
	}
	if path == "" || binary == "" || code == "" || vars == "" {
		t.Skip("set NetBSD image, plugin QEMU, and UEFI firmware paths")
	}
	abs, err := filepath.Abs(binary)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("POUF_TEST_REAL_QEMU", abs)
	dir := t.TempDir()
	wrapper := filepath.Join(dir, "qemu-with-vga")
	script := "#!/bin/sh\nif [ \"$1\" = '-device' ]; then exec \"$POUF_TEST_REAL_QEMU\" \"$@\"; fi\nexec \"$POUF_TEST_REAL_QEMU\" \"$@\" -device VGA\n"
	debug := filepath.Join(dir, "nitro-handoff.log")
	if chain != "" {
		t.Setenv("POUF_TEST_NITRO_DEBUG", debug)
		script = "#!/bin/sh\nif [ \"$1\" = '-device' ]; then exec \"$POUF_TEST_REAL_QEMU\" \"$@\"; fi\nexec \"$POUF_TEST_REAL_QEMU\" \"$@\" -device VGA -debugcon \"file:$POUF_TEST_NITRO_DEBUG\"\n"
	}
	if traceAPIC {
		plugin := filepath.Join(dir, "nitro-apic-trace.so")
		cc := os.Getenv("CC")
		if cc == "" {
			cc = "cc"
		}
		build := exec.Command(cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", "-pthread", "-o", plugin, "testdata/tcg_plugin_nitro_trace.c")
		if output, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build APIC trace: %v\n%s", err, output)
		}
		t.Setenv("POUF_TEST_NITRO_APIC_PLUGIN", plugin)
		script = "#!/bin/sh\ncase \"$1\" in --version|-device) exec \"$POUF_TEST_REAL_QEMU\" \"$@\";; esac\nexec \"$POUF_TEST_REAL_QEMU\" \"$@\" -device VGA -debugcon \"file:$POUF_TEST_NITRO_DEBUG\" -plugin \"$POUF_TEST_NITRO_APIC_PLUGIN,from=0xffffffff80000000,to=0xffffffffffffffff\" -d plugin\n"
	}
	if err := os.WriteFile(wrapper, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 420*time.Second)
	defer cancel()
	info, err := image.Inspect(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Profile: "ec2", ProviderHardware: true, RootDevice: "nitro-ebs-vfio", NetworkDevice: "ena-vfio", Network: "isolated", Metadata: "ec2", Arch: "amd64", Boot: "uefi", Accel: "tcg", CPUs: 2, MemoryMiB: 1024, QEMUBinary: wrapper, FirmwareCode: code, FirmwareVars: vars, VerifyGuestNetwork: true}
	if os.Getenv("POUF_EC2_NETBSD_MEDIATED") == "1" {
		cfg.EC2EBSCoherentDMA, cfg.EC2ENACoherentDMA = true, true
	}
	cfg.NitroUEFIChainloader = chain
	firmwareDigests := make(map[string]string)
	if chain != "" {
		for _, path := range []string{code, vars} {
			digest, err := image.Digest(ctx, path)
			if err != nil {
				t.Fatal(err)
			}
			firmwareDigests[path] = digest
		}
	}
	inputReady := make(chan io.Writer, 1)
	bootstrapDone := make(chan error, 1)
	var arpMu sync.Mutex
	var arpEvents []string
	observeARP := func(e network.ARPEvent) {
		arpMu.Lock()
		defer arpMu.Unlock()
		if len(arpEvents) < 512 {
			arpEvents = append(arpEvents, fmt.Sprintf("%s sent=%t op=%d %v -> %v", time.Now().Format(time.RFC3339Nano), e.Sent, e.Opcode, e.Sender, e.Target))
		}
	}
	arpSummary := func() string { arpMu.Lock(); defer arpMu.Unlock(); return strings.Join(arpEvents, "\n") }
	// Do not reassign the address: NetBSD may start duplicate-address
	// detection again and reject traffic until that process finishes.
	command := `ready=; for i in $(seq 1 40); do state=$(ifconfig ena0); if echo "$state" | grep -q 'inet 10.0.2.15/24' && ! echo "$state" | grep 'inet 10.0.2.15/24' | grep -qi tentative; then ready=yes; break; fi; sleep 1; done; route add -host 169.254.169.254 10.0.2.2 >/dev/null 2>&1 || true; if [ "$ready" = yes ] && ping -c 2 -w 8 10.0.2.2 >/dev/null && ftp -o - http://169.254.169.254/latest/meta-data/block-device-mapping/root 2>/dev/null | grep -q '^/dev/sda1$'; then printf 'POUF_EC2_NETBSD_%s\n' OK; else printf 'POUF_EC2_NETBSD_%s\n' FAIL; fi; ifconfig ena0; netstat -rn -f inet; arp -an; dmesg | tail -n 45; printf 'POUF_EC2_DIAG_%s\n' DONE` + "\r"
	if cycles > 0 {
		// The route is part of the guest fixture, not an assertion that the
		// guest's network manager automatically restores metadata routes.
		command = fmt.Sprintf(`check_ena() { ready=; for i in $(seq 1 40); do state=$(ifconfig ena0); if echo "$state" | grep -q 'inet 10.0.2.15/24' && ! echo "$state" | grep 'inet 10.0.2.15/24' | grep -qi tentative; then ready=yes; break; fi; sleep 1; done; route add -host 169.254.169.254 10.0.2.2 >/dev/null 2>&1 || true; [ "$ready" = yes ] && ping -c 2 -w 8 10.0.2.2 >/dev/null && ftp -o - http://169.254.169.254/latest/meta-data/block-device-mapping/root 2>/dev/null | grep -q '^/dev/sda1$'; }; ok=1; check_ena || ok=0; j=1; while [ "$ok" = 1 ] && [ "$j" -le %d ]; do printf 'POUF_EC2_ENA_%%s_BEGIN\n' "$j"; if ifconfig ena0 down && ifconfig ena0 up && check_ena; then printf 'POUF_EC2_ENA_%%s_OK\n' "$j"; else ok=0; fi; j=$((j+1)); done; if [ "$ok" = 1 ]; then printf 'POUF_EC2_NETBSD_%%s\n' OK; else printf 'POUF_EC2_NETBSD_%%s\n' FAIL; fi; ifconfig ena0; netstat -rn -f inet; arp -an; dmesg | tail -n 45; printf 'POUF_EC2_DIAG_%%s\n' DONE`, cycles) + "\r"
	}
	if os.Getenv("POUF_EBS_NETBSD_LINKLOCAL_DNS") == "1" {
		if cycles != 0 {
			t.Fatal("NetBSD link-local DNS check cannot be combined with ENA cycling")
		}
		dns := ` && host -W 5 -t A gateway.pouf.internal 169.254.169.253 | grep -q 'has address 10.0.2.2' && host -T -W 5 -t A gateway.pouf.internal 169.254.169.253 | grep -q 'has address 10.0.2.2'`
		const marker = `; then printf 'POUF_EC2_NETBSD_%s\n' OK`
		if !strings.Contains(command, marker) {
			t.Fatal("NetBSD guest success marker missing from command")
		}
		command = strings.Replace(command, marker, dns+marker, 1)
	}
	if traceAPIC {
		command = `printf 'POUF_EC2_ONLINE='; sysctl -n hw.ncpuonline; ` + command
	}
	opts := RunOptions{Image: info, Config: cfg, OutputRoot: filepath.Join(dir, "runs"), ExpectSerial: regexp.MustCompile(`POUF_EC2_NETBSD_OK`), SerialSteps: []SerialStep{{Trigger: "login:", Input: "root\r"}, {Trigger: "# ", Input: command}}, onSerialInputReady: func(w io.Writer) { inputReady <- w }, onARP: observeARP}
	opts.onMonitorReady = func(ctx context.Context, qmp *QMP, runDir string) {
		var result error
		defer func() {
			bootstrapDone <- result
			if result != nil {
				return
			}
			for {
				b, _ := os.ReadFile(filepath.Join(runDir, "serial.log"))
				serial := string(b)
				if strings.Contains(serial, "POUF_EC2_NETBSD_OK") {
					return
				}
				if strings.Contains(serial, "POUF_EC2_NETBSD_FAIL") && strings.Contains(serial, "POUF_EC2_DIAG_DONE") {
					cancel()
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(100 * time.Millisecond):
				}
			}
		}()
		for {
			b, _ := os.ReadFile(filepath.Join(runDir, "serial.log"))
			// Some images already boot with a serial console and do not
			// display the interactive boot menu there. In that case no
			// keyboard bootstrap is needed.
			if strings.Contains(string(b), "login:") {
				return
			}
			if strings.Contains(string(b), "Drop to boot prompt") {
				break
			}
			select {
			case <-ctx.Done():
				result = ctx.Err()
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
		key := func(k string) error {
			_, err := qmp.ExecuteArgs(ctx, "send-key", map[string]any{"keys": []any{map[string]string{"type": "qcode", "data": k}}, "hold-time": 40})
			if err == nil {
				time.Sleep(80 * time.Millisecond)
			}
			return err
		}
		if result = key("spc"); result != nil {
			return
		}
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			b, _ := os.ReadFile(filepath.Join(runDir, "serial.log"))
			if strings.Contains(string(b), "Option: [1]:") {
				break
			}
			select {
			case <-ctx.Done():
				result = ctx.Err()
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
		if result = key("3"); result != nil {
			return
		}
		if result = key("ret"); result != nil {
			return
		}
		time.Sleep(600 * time.Millisecond)
		for _, c := range "consdev com0\n" {
			k := string(c)
			if c == ' ' {
				k = "spc"
			} else if c == '\n' {
				k = "ret"
			}
			if result = key(k); result != nil {
				return
			}
		}
		time.Sleep(time.Second)
		select {
		case input := <-inputReady:
			_, result = io.WriteString(input, "boot\r")
		case <-ctx.Done():
			result = ctx.Err()
		}
	}
	r, err := Run(ctx, opts)
	if err != nil {
		if r != nil {
			serial, _ := os.ReadFile(filepath.Join(r.Directory, "serial.log"))
			log, _ := os.ReadFile(filepath.Join(r.Directory, "qemu.log"))
			t.Fatalf("EC2 NetBSD runner: %v\nnetwork: %+v\nARP: %s\nqemu: %s\nserial: %s", err, r.Network, arpSummary(), log, serial)
		}
		t.Fatal(err)
	}
	if cfg.EC2EBSCoherentDMA && cfg.EC2ENACoherentDMA {
		mediatedReported := false
		for _, check := range r.Checks {
			if check.Name == "tcg-shared-dma-coherency" {
				t.Fatal("both-mediated run reported a direct DMA device")
			}
			if check.Name == "tcg-mediated-dma" && check.Status == report.Unsupported {
				mediatedReported = true
			}
		}
		if !mediatedReported {
			t.Fatal("missing mediated DMA limitations in report")
		}
	}
	if err := <-bootstrapDone; err != nil {
		serial, _ := os.ReadFile(filepath.Join(r.Directory, "serial.log"))
		t.Fatalf("NetBSD console bootstrap: %v\nserial: %s", err, serial)
	}
	serial, err := os.ReadFile(filepath.Join(r.Directory, "serial.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"nvme0 at pci", "Amazon Elastic Block Store", "ena0 at pci", "ld0 at nvme0", "boot device: ld0", "root on dk1", "POUF_EC2_NETBSD_OK"} {
		if !strings.Contains(string(serial), want) {
			t.Fatalf("missing %q:\n%s", want, serial)
		}
	}
	if r.Network.DHCPACKs == 0 || r.Network.MetadataRequests < uint64(cycles+1) || r.Network.FramesReceived == 0 || r.Network.FramesSent == 0 {
		t.Fatalf("insufficient network evidence: %+v", r.Network)
	}
	if os.Getenv("POUF_EBS_NETBSD_LINKLOCAL_DNS") == "1" && r.Network.DNSQueries < 2 {
		t.Fatalf("missing NetBSD DNS queries: %+v", r.Network)
	}
	for i := 1; i <= cycles; i++ {
		marker := fmt.Sprintf("\nPOUF_EC2_ENA_%d_OK\r\n", i)
		if !strings.Contains(string(serial), marker) {
			t.Fatalf("missing ENA restart %d: %s", i, serial)
		}
	}
	digest, err := image.Digest(ctx, info.Path)
	if err != nil || digest != info.SHA256 {
		t.Fatalf("source image changed: %v", err)
	}
	if traceAPIC {
		if !strings.Contains(string(serial), "\nPOUF_EC2_ONLINE=2\r\n") {
			t.Fatalf("NetBSD did not report two online CPUs:\n%s", serial)
		}
		log, err := os.ReadFile(filepath.Join(r.Directory, "qemu.log"))
		if err != nil {
			t.Fatal(err)
		}
		evidence, err := nitroAPICStartupEvidence(log)
		if err != nil {
			t.Fatalf("missing observed NetBSD APIC startup sequence: %v", err)
		}
		t.Logf("observed NetBSD BSP APIC startup: %s", evidence)
		if bytes.Contains(log, []byte("pouf APIC trace site limit reached")) {
			t.Log("APIC trace reached its site limit after the reported startup evidence")
		}
	}
	if chain != "" {
		trace, err := os.ReadFile(debug)
		if err != nil || bytes.Count(trace, []byte("pouf_nitro_exit_ok\n")) != 1 {
			t.Fatalf("missing or duplicate Nitro handoff marker: %v %q", err, trace)
		}
		for path, before := range firmwareDigests {
			after, err := image.Digest(ctx, path)
			if err != nil || before != after {
				t.Fatalf("firmware template changed: %s: %v", path, err)
			}
		}
		t.Log("NetBSD booted through the traced Nitro UEFI handoff")
	}
	t.Logf("NetBSD reached login from EBS, completed %d ENA restarts, and read EC2 metadata: %+v", cycles, r.Network)
}

// Exercise the independent Nitro devices with the ARM64 NetBSD live image.
func TestEC2VFIONetBSDARM64RunnerBoot(t *testing.T) {
	testEC2VFIONetBSDARM64RunnerBoot(t, 2)
}

func TestEC2VFIONetBSDARM64FourCPURunnerBoot(t *testing.T) {
	if os.Getenv("POUF_EBS_ARM64_SMP") != "1" {
		t.Skip("set POUF_EBS_ARM64_SMP=1 for the four-vCPU guest")
	}
	testEC2VFIONetBSDARM64RunnerBoot(t, 4)
}

func testEC2VFIONetBSDARM64RunnerBoot(t *testing.T, cpus int) {
	t.Helper()
	path, binary, code, vars := os.Getenv("POUF_EBS_NETBSD_ARM64_IMAGE"), os.Getenv("POUF_PLUGIN_QEMU_ARM64"), os.Getenv("POUF_EBS_ARM64_UEFI_CODE"), os.Getenv("POUF_EBS_ARM64_UEFI_VARS")
	if path == "" || binary == "" || code == "" || vars == "" {
		t.Skip("set ARM64 NetBSD image, plugin QEMU, and UEFI firmware paths")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	info, err := image.Inspect(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Profile: "ec2", ProviderHardware: true, RootDevice: "nitro-ebs-vfio", NetworkDevice: "ena-vfio", Network: "isolated", Metadata: "ec2", Arch: "arm64", Boot: "uefi", Accel: "tcg", CPUs: cpus, MemoryMiB: 1024, QEMUBinary: binary, FirmwareCode: code, FirmwareVars: vars, VerifyGuestNetwork: true}
	if os.Getenv("POUF_EC2_NETBSD_MEDIATED") == "1" {
		cfg.EC2EBSCoherentDMA, cfg.EC2ENACoherentDMA = true, true
	}

	jumbo := "true"
	if os.Getenv("POUF_EBS_NETBSD_ARM64_MTU_9001") == "1" {
		cfg.NetworkMTU = 9001
		jumbo = "ifconfig ena0 mtu 9001 && ping -D -c 2 -w 8 -s 8973 10.0.2.2 >/dev/null"
	}
	command := fmt.Sprintf(`ready=; for i in $(seq 1 40); do state=$(ifconfig ena0); if echo "$state" | grep -q 'inet 10.0.2.15/24' && ! echo "$state" | grep 'inet 10.0.2.15/24' | grep -qi tentative; then ready=yes; break; fi; sleep 1; done; route add -host 169.254.169.254 10.0.2.2 >/dev/null 2>&1 || true; if [ "$ready" = yes ] && [ "$(sysctl -n hw.ncpuonline)" = %d ] && ping -c 2 -w 8 10.0.2.2 >/dev/null && %s && ftp -o - http://169.254.169.254/latest/meta-data/block-device-mapping/root 2>/dev/null | grep -q '^/dev/sda1$'; then printf 'POUF_ARM64_EC2_%%s\n' OK; else printf 'POUF_ARM64_EC2_%%s\n' FAIL; fi`, cpus, jumbo) + "\r"
	opts := RunOptions{Image: info, Config: cfg, OutputRoot: t.TempDir(), ExpectSerial: regexp.MustCompile(`POUF_ARM64_EC2_(OK|FAIL)`), SerialSteps: []SerialStep{{Trigger: "login:", Input: "root\r"}, {Trigger: "# ", Input: command}}}
	reboot := os.Getenv("POUF_EC2_NETBSD_REBOOT") == "1"
	if reboot {
		if !cfg.EC2EBSCoherentDMA || !cfg.EC2ENACoherentDMA {
			t.Fatal("NetBSD EC2 reboot test requires both mediated devices")
		}
		cfg.AllowGuestReboot = true
		opts.Config = cfg
		check := fmt.Sprintf(`ready=; for i in $(seq 1 40); do state=$(ifconfig ena0); if echo "$state" | grep -q 'inet 10.0.2.15/24' && ! echo "$state" | grep 'inet 10.0.2.15/24' | grep -qi tentative; then ready=yes; break; fi; sleep 1; done; route add -host 169.254.169.254 10.0.2.2 >/dev/null 2>&1 || true; [ "$ready" = yes ] && [ "$(sysctl -n hw.ncpuonline)" = %d ] && ping -c 2 -w 8 10.0.2.2 >/dev/null && %s && ftp -o - http://169.254.169.254/latest/meta-data/block-device-mapping/root 2>/dev/null | grep -q '^/dev/sda1$'`, cpus, jumbo)
		first := `if ` + check + `; then echo pouf > /etc/pouf-ec2-reboot && sync && reboot; else printf 'POUF_ARM64_EC2_%s\n' FAIL; fi`
		second := `if ` + check + ` && [ "$(cat /etc/pouf-ec2-reboot)" = pouf ]; then printf 'POUF_ARM64_EC2_%s\n' OK; else printf 'POUF_ARM64_EC2_%s\n' FAIL; fi`
		opts.SerialSteps = []SerialStep{{Trigger: "login:", Input: "root\r"}, {Trigger: "# ", Input: first + "\r"}, {Trigger: "login:", Input: "root\r"}, {Trigger: "# ", Input: second + "\r"}}
	}
	r, err := Run(ctx, opts)
	if err != nil || r == nil || r.Status != report.Passed {
		if r != nil {
			serial, _ := os.ReadFile(filepath.Join(r.Directory, "serial.log"))
			log, _ := os.ReadFile(filepath.Join(r.Directory, "qemu.log"))
			t.Fatalf("ARM64 NetBSD EC2 runner: %v report=%+v\nqemu: %s\nserial: %s", err, r, log, serial)
		}
		t.Fatal(err)
	}
	serial, err := os.ReadFile(filepath.Join(r.Directory, "serial.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"nvme0 at pci", "Amazon Elastic Block Store", "ena0 at pci", "at nvme0 nsid 1", "root on dk1", "POUF_ARM64_EC2_OK"} {
		if !strings.Contains(string(serial), want) {
			t.Fatalf("missing %q:\n%s", want, serial)
		}
	}
	namespace := regexp.MustCompile(`(ld[0-9]+) at nvme0 nsid 1`).FindSubmatch(serial)
	if len(namespace) != 2 || !regexp.MustCompile(`dk1 at `+regexp.QuoteMeta(string(namespace[1]))+`:`).Match(serial) {
		t.Fatalf("root wedge is not on the EBS namespace:\n%s", serial)
	}
	minimum := uint64(1)
	if reboot {
		minimum = 2
	}
	if r.Network.DHCPACKs < minimum || r.Network.MetadataRequests < minimum {
		t.Fatalf("missing ENA DHCP or EC2 metadata evidence: %+v", r.Network)
	}
	if cfg.EC2EBSCoherentDMA && cfg.EC2ENACoherentDMA {
		mediatedReported := false
		for _, check := range r.Checks {
			if check.Name == "tcg-shared-dma-coherency" {
				t.Fatal("both-mediated run reported a direct DMA device")
			}
			if check.Name == "tcg-mediated-dma" && check.Status == report.Unsupported {
				mediatedReported = true
			}
		}
		if !mediatedReported {
			t.Fatal("missing mediated DMA limitations in report")
		}
	}
	if reboot {
		boots := strings.Split(string(serial), "UEFI firmware")
		if len(boots) < 3 {
			t.Fatal("missing two UEFI boot transcripts")
		}
		for _, boot := range boots[len(boots)-2:] {
			ns := regexp.MustCompile(`(ld[0-9]+) at nvme0 nsid 1`).FindStringSubmatch(boot)
			if len(ns) != 2 || !regexp.MustCompile(`dk1 at `+regexp.QuoteMeta(ns[1])+`:`).MatchString(boot) {
				t.Fatal("root wedge is not on the EBS namespace in both boots")
			}
		}
		for _, want := range []string{"nvme0 at pci", "Amazon Elastic Block Store", "ena0 at pci", "at nvme0 nsid 1", "root on dk1"} {
			if strings.Count(string(serial), want) < 2 {
				t.Fatalf("missing second-boot identity %q", want)
			}
		}
		metadata, err := os.ReadFile(filepath.Join(r.Directory, "metadata.jsonl"))
		if err != nil || strings.Count(string(metadata), "/latest/meta-data/block-device-mapping/root") < 2 {
			t.Fatalf("missing metadata requests across boots: %v", err)
		}
		qmp, err := os.ReadFile(filepath.Join(r.Directory, "qmp.jsonl"))
		if err != nil || !strings.Contains(string(qmp), `"event":"RESET"`) {
			t.Fatalf("missing guest reset: %v", err)
		}
	}
	if cfg.NetworkMTU == 9001 && (r.Network.MTU != 9001 || r.Network.JumboFramesReceived < 2*minimum || r.Network.JumboFramesSent < 2*minimum) {
		t.Fatalf("missing 9001 MTU network evidence: %+v", r.Network)
	}
	digest, err := image.Digest(ctx, info.Path)
	if err != nil || digest != info.SHA256 {
		t.Fatalf("source image changed: %v", err)
	}
	t.Logf("ARM64 NetBSD booted through EBS, used ENA and read EC2 metadata: %+v", r.Network)
}

// Verify AWS's link-local DNS address with the independent EBS and ENA path.
func TestEC2VFIOLinkLocalDNS(t *testing.T) {
	path, binary, code, vars, user := os.Getenv("POUF_EBS_ROOT_IMAGE"), os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_EBS_UEFI_CODE"), os.Getenv("POUF_EBS_UEFI_VARS"), os.Getenv("POUF_CLOUD_INIT_USER")
	if path == "" || binary == "" || code == "" || vars == "" || user == "" || os.Getenv("POUF_EBS_LINKLOCAL_DNS") != "1" {
		t.Skip("set the EBS guest variables and POUF_EBS_LINKLOCAL_DNS=1")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	info, err := image.Inspect(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Profile: "ec2", ProviderHardware: true, RootDevice: "nitro-ebs-vfio", NetworkDevice: "ena-vfio", Network: "isolated", Metadata: "ec2", Arch: "amd64", Boot: "uefi", Accel: "tcg", CPUs: 2, MemoryMiB: 1024, QEMUBinary: binary, FirmwareCode: code, FirmwareVars: vars, VerifyProvisioning: true, VerifyGuestNetwork: true, SSHUser: user}
	const check = `python3 - <<'PYDNS'
import socket, struct, subprocess
address = '169.254.169.253'
route = subprocess.check_output(['ip', '-4', 'route', 'get', address], text=True)
assert 'via 10.0.2.2' in route, route
name = b'\x07gateway\x04pouf\x08internal\x00'
query = struct.pack('!HHHHHH', 0x4532, 0x100, 1, 0, 0, 0) + name + struct.pack('!HH', 1, 1)
def exact(sock, count):
    data = b''
    while len(data) < count:
        part = sock.recv(count - len(data))
        if not part: raise RuntimeError('short DNS response')
        data += part
    return data
for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.settimeout(10)
        sock.connect((address, 53))
        if kind == socket.SOCK_STREAM:
            sock.sendall(struct.pack('!H', len(query)) + query)
            response = exact(sock, struct.unpack('!H', exact(sock, 2))[0])
        else:
            sock.sendall(query)
            response = sock.recv(4096)
    assert len(response) >= 16 and response[:2] == query[:2], response
    assert struct.unpack_from('!H', response, 2)[0] & 15 == 0 and struct.unpack_from('!H', response, 6)[0] == 1, response
    assert response[-4:] == socket.inet_aton('10.0.2.2'), response
print('EC2 link-local DNS UDP and TCP passed')
PYDNS`
	result, err := Run(ctx, RunOptions{Image: info, Config: cfg, OutputRoot: t.TempDir(), ExpectSerial: regexp.MustCompile(`login:`), AssertCommands: []string{check}})
	if err != nil || result == nil || result.Status != report.Passed {
		if result != nil {
			log, _ := os.ReadFile(filepath.Join(result.Directory, "provisioning.log"))
			t.Logf("guest provisioning log:\n%s", log)
		}
		t.Fatalf("EC2 link-local DNS guest: %v report=%+v", err, result)
	}
	if digest, err := image.Digest(ctx, info.Path); err != nil || digest != info.SHA256 {
		t.Fatalf("source image changed: %v", err)
	}
}
