// SPDX-License-Identifier: MIT OR Apache-2.0

//go:build linux

package qemu

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"pouf/internal/gce/gvnic"
	"pouf/internal/image"
	"pouf/internal/report"
)

// Boot an unmodified GCE cloud guest with the independent gVNIC endpoint.
func TestGCEVFIOGuestBoot(t *testing.T) {
	testGCEVFIOGuestBoot(t, "amd64")
}

func TestGCEVFIOARM64GuestBoot(t *testing.T) {
	testGCEVFIOGuestBoot(t, "arm64")
}

func testGCEVFIOGuestBoot(t *testing.T, arch string) {
	t.Helper()
	path, binary, user := os.Getenv("POUF_GVNIC_VFIO_IMAGE"), os.Getenv("POUF_PLUGIN_QEMU"), os.Getenv("POUF_CLOUD_INIT_USER")
	if arch == "arm64" {
		path, binary = os.Getenv("POUF_GVNIC_VFIO_ARM64_IMAGE"), os.Getenv("POUF_PLUGIN_QEMU_ARM64")
	}
	if path == "" || binary == "" || user == "" {
		t.Skip("set POUF_GVNIC_VFIO_IMAGE, POUF_PLUGIN_QEMU and POUF_CLOUD_INIT_USER")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	info, err := image.Inspect(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Profile: "gce", ProviderHardware: true, NetworkDevice: "gvnic-vfio", Network: "isolated", Metadata: "gce", Arch: arch, Boot: "bios", Accel: "tcg", CPUs: 2, MemoryMiB: 1024, QEMUBinary: binary, VerifyProvisioning: true, VerifyGuestNetwork: true, SSHUser: user}
	cfg.GCEGVNICCoherentDMA = os.Getenv("POUF_TEST_GCE_COHERENT_GVNIC") == "1"
	googleNVMe := os.Getenv("POUF_GCE_NVME_VFIO") == "1"
	if googleNVMe {
		cfg.RootDevice = "gce-nvme-vfio"
		cfg.GCENVMeCoherentDMA = os.Getenv("POUF_TEST_GCE_COHERENT_NVME") == "1"
		cfg.GCEDiskDeviceName = "boot-abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuv"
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
	var assertions []string
	if googleNVMe {
		assertions = append(assertions, `set -eux
root=$(findmnt -n -o SOURCE /)
test "$(lsblk -no PKNAME "$root")" = nvme0n1
test "$(cat /sys/class/nvme/nvme0/model | xargs)" = nvme_card-pd
test "$(cat /sys/class/nvme/nvme0/serial | xargs)" = nvme_card-pd
test "$(cat /sys/class/nvme/nvme0/device/vendor)" = 0x1ae0
test "$(cat /sys/class/nvme/nvme0/device/device)" = 0x001f
sudo -n python3 - <<'PYNVME'
import ctypes, fcntl, json, os, struct, urllib.request
buf = ctypes.create_string_buffer(4096)
cmd = bytearray(72)
cmd[0] = 6
struct.pack_into('<I', cmd, 4, 1)
struct.pack_into('<Q', cmd, 24, ctypes.addressof(buf))
struct.pack_into('<I', cmd, 36, len(buf))
fd = os.open('/dev/nvme0', os.O_RDONLY)
try:
    assert fcntl.ioctl(fd, 0xc0484e41, cmd, True) == 0
finally:
    os.close(fd)
name = json.loads(buf.raw[384:].split(b'\0', 1)[0])['device_name']
request = urllib.request.Request('http://169.254.169.254/computeMetadata/v1/instance/disks/0/device-name', headers={'Metadata-Flavor': 'Google'})
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
with opener.open(request, timeout=10) as response:
    assert response.read().decode() == name
assert name == 'boot-abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuv'
PYNVME`)
	}
	if value := os.Getenv("POUF_GVNIC_VFIO_CPUS"); value != "" {
		cpus, err := strconv.Atoi(value)
		if err != nil || cpus < 1 || cpus > 32 {
			t.Fatal("POUF_GVNIC_VFIO_CPUS must be between 1 and 32")
		}
		cfg.CPUs = cpus
	}
	if os.Getenv("POUF_GVNIC_VFIO_FOUR") == "1" {
		if cfg.CPUs != 2 && cfg.CPUs != 4 {
			t.Fatal("FOUR conflicts with POUF_GVNIC_VFIO_CPUS")
		}
		cfg.CPUs = 4
	}
	lastQueue := min(cfg.CPUs, gvnic.MaxQueuePairs) - 1
	assertions = append(assertions, fmt.Sprintf(`test "$(getconf _NPROCESSORS_ONLN)" -eq %d && test -d /sys/class/net/enp0s3/queues/rx-%d && test -d /sys/class/net/enp0s3/queues/tx-%d`, cfg.CPUs, lastQueue, lastQueue))
	if os.Getenv("POUF_GVNIC_VFIO_GCE_DNS") == "1" {
		assertions = append(assertions, `python3 - <<'PYDNS'
import socket, struct
address = '169.254.169.254'
name = b'\x08metadata\x06google\x08internal\x00'
query = struct.pack('!HHHHHH', 0x1753, 0x0100, 1, 0, 0, 0) + name + struct.pack('!HH', 1, 1)
def exact(sock, length):
    data = b''
    while len(data) < length:
        part = sock.recv(length - len(data))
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
    flags, answers = struct.unpack_from('!HH', response, 2)[0], struct.unpack_from('!H', response, 6)[0]
    assert flags & 15 == 0 and answers == 1 and response[-4:] == socket.inet_aton(address), response
print('guest resolv.conf:', open('/etc/resolv.conf').read(), flush=True)
assert address in {entry[4][0] for entry in socket.getaddrinfo('metadata', 80, socket.AF_INET)}
print('GCE metadata DNS UDP, TCP and short-name lookup passed')
PYDNS`)
	}
	jumbo := os.Getenv("POUF_GVNIC_VFIO_JUMBO") == "1"
	if jumbo {
		assertions = append(assertions, `set -e
test "$(cat /sys/class/net/enp0s3/mtu)" = 9000
sudo -n python3 - <<'PYJUMBO'
import os, socket, struct
payload = bytes(i % 251 for i in range(8972))
ident = os.getpid() & 0xffff
packet = struct.pack('!BBHHH', 8, 0, 0, ident, 1) + payload
s = sum(struct.unpack('!%dH' % (len(packet) // 2), packet))
while s >> 16:
    s = (s & 0xffff) + (s >> 16)
packet = struct.pack('!BBHHH', 8, 0, (~s) & 0xffff, ident, 1) + payload
capture = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
capture.bind(('enp0s3', 0))
capture.settimeout(12)
sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
sock.setsockopt(socket.IPPROTO_IP, 10, 2)  # IP_MTU_DISCOVER, IP_PMTUDISC_DO
sock.sendto(packet, ('10.0.2.2', 0))
while True:
    frame, _ = capture.recvfrom(16384)
    if len(frame) < 42 or frame[12:14] != b'\x08\x00' or frame[23] != 1:
        continue
    off = 14 + (frame[14] & 15) * 4
    msg = frame[off:]
    if len(msg) >= 8 and msg[0] == 0 and struct.unpack_from('!H', msg, 4)[0] == ident:
        assert struct.unpack_from('!H', frame, 16)[0] == 9000, 'wrong IP length'
        assert struct.unpack_from('!H', frame, 20)[0] & 0x3fff == 0, 'fragmented reply'
        assert msg[8:] == payload, 'jumbo echo payload mismatch'
        break
PYJUMBO`)
	}
	if os.Getenv("POUF_GVNIC_VFIO_SCSI_ERRORS") == "1" {
		assertions = append(assertions, `set -eu
root=$(findmnt -n -o SOURCE /)
disk=$(lsblk -no PKNAME "$root")
test -n "$disk"
test "$(tr -d ' ' < "/sys/class/block/$disk/device/vendor")" = Google
sudo -n python3 - "/dev/$disk" <<'PY'
import ctypes, os, sys
class SGIO(ctypes.Structure):
    _fields_ = [('interface_id', ctypes.c_int), ('direction', ctypes.c_int),
        ('cmd_len', ctypes.c_ubyte), ('max_sense', ctypes.c_ubyte), ('iovecs', ctypes.c_ushort),
        ('data_len', ctypes.c_uint), ('data', ctypes.c_void_p), ('cmd', ctypes.c_void_p),
        ('sense', ctypes.c_void_p), ('timeout', ctypes.c_uint), ('flags', ctypes.c_uint),
        ('pack_id', ctypes.c_int), ('user', ctypes.c_void_p), ('status', ctypes.c_ubyte),
        ('masked', ctypes.c_ubyte), ('message', ctypes.c_ubyte), ('sense_len', ctypes.c_ubyte),
        ('host_status', ctypes.c_ushort), ('driver_status', ctypes.c_ushort),
        ('residual', ctypes.c_int), ('duration', ctypes.c_uint), ('info', ctypes.c_uint)]
fd = os.open(sys.argv[1], os.O_RDONLY)
try:
    libc = ctypes.CDLL(None, use_errno=True)
    for raw, expected_asc, size in [([0x5a, 8, 0xc8, 0, 0, 0, 0, 0, 64, 0], None, 64),
                                    ([0x12, 1, 0xff, 0, 64, 0], -1, 64),
                                    ([0x28, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 1, 0], 0x21, 512)]:
        cmd = (ctypes.c_ubyte * len(raw))(*raw)
        sense = (ctypes.c_ubyte * 32)(); data = (ctypes.c_ubyte * size)()
        req = SGIO(interface_id=ord('S'), direction=-3, cmd_len=len(raw), max_sense=32,
                   data_len=size, data=ctypes.addressof(data), cmd=ctypes.addressof(cmd),
                   sense=ctypes.addressof(sense), timeout=10000)
        if libc.ioctl(fd, 0x2285, ctypes.byref(req)) != 0:
            raise OSError(ctypes.get_errno(), 'SG_IO')
        print('SCSI control:', hex(raw[0]), req.status, req.sense_len, req.residual, bytes(sense).hex(), flush=True)
        if expected_asc is not None:
            assert req.host_status == 0 and req.status == 2 and sense[2] & 15 == 5, (raw, req.status, bytes(sense).hex())
            if expected_asc >= 0:
                assert sense[12] == expected_asc, (raw, bytes(sense).hex())
finally:
    os.close(fd)
PY`)
	}
	if os.Getenv("POUF_GVNIC_VFIO_DISTRIBUTION") == "1" {
		assertions = append(assertions, fmt.Sprintf(`python3 - <<'PYQUEUES'
import socket
ids = set()
for _ in range(128):
    with socket.create_connection(('169.254.169.254', 80), timeout=5) as conn:
        conn.sendall(b'GET /computeMetadata/v1/instance/id HTTP/1.0\r\nHost: metadata.google.internal\r\nMetadata-Flavor: Google\r\n\r\n')
        response = bytearray()
        while True:
            chunk = conn.recv(4096)
            if not chunk: break
            response.extend(chunk)
        if not response.startswith(b'HTTP/1.0 200') and not response.startswith(b'HTTP/1.1 200'):
            raise RuntimeError('metadata response: %%r' %% response[:80])
        ids.add(conn.getsockopt(socket.SOL_SOCKET, 56))  # SO_INCOMING_NAPI_ID
if 0 in ids or len(ids) != %d:
    raise RuntimeError('expected %d receive NAPI IDs, got %%s' %% sorted(ids))
print('gVNIC receive NAPI IDs:', sorted(ids))
PYQUEUES`, lastQueue+1, lastQueue+1))
	}
	if os.Getenv("POUF_GVNIC_VFIO_TX_DISTRIBUTION") == "1" {
		assertions = append(assertions, `python3 - <<'PYTX'
import os, socket

def workload():
    for _ in range(24):
        with socket.create_connection(('169.254.169.254', 80), timeout=8) as conn:
            conn.sendall(b'GET /computeMetadata/v1/instance/id HTTP/1.0\r\nHost: metadata.google.internal\r\nMetadata-Flavor: Google\r\n\r\n')
            response = bytearray()
            while True:
                part = conn.recv(4096)
                if not part: break
                response.extend(part)
            if not response.startswith((b'HTTP/1.0 200', b'HTTP/1.1 200')):
                raise RuntimeError('metadata response: %r' % response[:80])

children = []
for cpu in sorted(os.sched_getaffinity(0)):
    pid = os.fork()
    if pid == 0:
        try:
            os.sched_setaffinity(0, {cpu})
            workload()
            os._exit(0)
        except Exception as exc:
            print('TX workload failure:', repr(exc), flush=True)
            os._exit(1)
    children.append(pid)
for pid in children:
    _, status = os.waitpid(pid, 0)
    if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
        raise RuntimeError('TX workload child failed: %d' % status)
print('TX workload completed on all CPUs')
PYTX`)
	}
	if os.Getenv("POUF_GVNIC_VFIO_REOPEN") == "1" {
		assertions = append(assertions, fmt.Sprintf(`set -e
for n in 1 2; do
    sudo -n sh -c 'ip link set enp0s3 down; ip link set enp0s3 up'
    test -d /sys/class/net/enp0s3/queues/rx-%d
    test -d /sys/class/net/enp0s3/queues/tx-%d
    python3 - <<'PYREOPEN'
import time, urllib.request
request = urllib.request.Request('http://metadata.google.internal/computeMetadata/v1/instance/id', headers={'Metadata-Flavor': 'Google'})
for attempt in range(30):
    try:
        with urllib.request.urlopen(request, timeout=2) as response:
            assert response.status == 200 and response.read().strip()
        break
    except (OSError, urllib.error.URLError):
        if attempt == 29: raise
        time.sleep(0.5)
PYREOPEN
done`, lastQueue, lastQueue))
	}
	var txCounts [gvnic.MaxQueuePairs]atomic.Uint64
	var badQueue atomic.Bool
	var observeTX func(uint32)
	if os.Getenv("POUF_GVNIC_VFIO_TX_DISTRIBUTION") == "1" {
		observeTX = func(queue uint32) {
			if queue >= uint32(len(txCounts)) {
				badQueue.Store(true)
				return
			}
			txCounts[queue].Add(1)
		}
	}
	r, err := Run(ctx, RunOptions{Image: info, Config: cfg, OutputRoot: t.TempDir(), ExpectSerial: regexp.MustCompile(`login:`), AssertCommands: assertions, onGVNICTX: observeTX})
	if err != nil || r == nil || r.Status != report.Passed {
		if r != nil {
			serial, _ := os.ReadFile(filepath.Join(r.Directory, "serial.log"))
			qlog, _ := os.ReadFile(filepath.Join(r.Directory, "qemu.log"))
			plog, _ := os.ReadFile(filepath.Join(r.Directory, "provisioning.log"))
			t.Fatalf("GCE independent gVNIC: %v report=%+v\nqemu: %s\nprovisioning: %s\nserial: %s", err, r, qlog, plog, serial)
		}
		t.Fatal(err)
	}
	serial, err := os.ReadFile(filepath.Join(r.Directory, "serial.log"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.ToLower(string(serial)), "gve ") || r.Network.DHCPACKs == 0 || r.Network.MetadataRequests == 0 {
		t.Fatalf("missing gVNIC driver, DHCP or metadata evidence: %+v\n%s", r.Network, serial)
	}
	if jumbo && (r.Network.MTU != 9000 || r.Network.JumboFramesReceived == 0 || r.Network.JumboFramesSent == 0) {
		t.Fatalf("missing bidirectional jumbo traffic: %+v", r.Network)
	}
	if os.Getenv("POUF_GVNIC_VFIO_SCSI_ERRORS") == "1" {
		log, err := os.ReadFile(filepath.Join(r.Directory, "provisioning.log"))
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(log), "\n") {
			if strings.HasPrefix(line, "SCSI control:") {
				t.Log(line)
			}
		}
	}
	if os.Getenv("POUF_GVNIC_VFIO_DISTRIBUTION") == "1" {
		log, err := os.ReadFile(filepath.Join(r.Directory, "provisioning.log"))
		if err != nil {
			t.Fatal(err)
		}
		evidence := regexp.MustCompile(`gVNIC receive NAPI IDs: \[[^\r\n]+\]`).Find(log)
		if len(evidence) == 0 {
			t.Fatalf("missing guest queue evidence: %s", log)
		}
		t.Logf("%s", evidence)
	}
	if observeTX != nil {
		if badQueue.Load() {
			t.Fatal("observed out-of-range TX queue")
		}
		counts := make([]uint64, lastQueue+1)
		for i := range counts {
			counts[i] = txCounts[i].Load()
			if counts[i] == 0 {
				t.Fatalf("no accepted frame on TX queue %d: %v", i, counts)
			}
		}
		t.Logf("gVNIC accepted TX frames per queue: %v", counts)
	}
	if digest, err := image.Digest(ctx, info.Path); err != nil || digest != info.SHA256 {
		t.Fatalf("source image changed: %v", err)
	}
	t.Logf("GCE guest booted and provisioned with independent gVNIC: %+v", r.Network)
}
