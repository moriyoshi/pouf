// SPDX-License-Identifier: MIT OR Apache-2.0

package qemu

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"pouf/internal/image"
	"pouf/internal/provider/ec2"
	"pouf/internal/provider/gce"
	"pouf/internal/report"
)

// This optional integration test uses an unmodified cloud image, an isolated
// network, and a raw ICMP echo with IPv4 fragmentation explicitly disabled.
func TestGVEJumboGuestIntegration(t *testing.T) {
	testJumboGuest(t, "POUF_TEST_GVNIC_JUMBO", "POUF_GVE_QEMU", "gce", "gvnic")
}

func TestENAJumboGuestIntegration(t *testing.T) {
	testJumboGuest(t, "POUF_TEST_ENA_JUMBO", "POUF_ENA_QEMU", "ec2", "ena")
}

func testJumboGuest(t *testing.T, enabledEnv, binaryEnv, profile, device string) {
	t.Helper()
	path, binary, user := os.Getenv("POUF_CLOUD_INIT_IMAGE"), os.Getenv(binaryEnv), os.Getenv("POUF_CLOUD_INIT_USER")
	if os.Getenv(enabledEnv) != "1" || path == "" || binary == "" || user == "" {
		t.Skipf("set %s, POUF_CLOUD_INIT_IMAGE, %s, and POUF_CLOUD_INIT_USER", enabledEnv, binaryEnv)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	info, err := image.Inspect(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Arch: "amd64", Boot: "bios", Accel: "tcg", MemoryMiB: 1024, CPUs: 2,
		Profile: profile, NetworkDevice: device, QEMUBinary: binary, VerifyProvisioning: true, SSHUser: user}
	if os.Getenv("POUF_TEST_GROW_DISK") == "1" {
		cfg.DiskSizeMiB = 4096
	}
	mtu := 9000
	if device == "ena" && os.Getenv("POUF_TEST_ENA_MTU_9001") == "1" {
		mtu, cfg.NetworkMTU = 9001, 9001
	}
	gcePD := device == "gvnic" && os.Getenv("POUF_TEST_GCE_PD") == "1"
	if gcePD {
		// Exercise a long SCSI identity and optionally the GCE name limit.
		cfg.RootDevice = "gce-pd"
		cfg.GCEDiskDeviceName = "boot-abcdefghijklmnopqrstuvwxyz01234"
		if os.Getenv("POUF_TEST_GCE_PD_63") == "1" {
			cfg.GCEDiskDeviceName = "boot-abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuv"
		}
	}
	enaEBS := device == "ena" && os.Getenv("POUF_TEST_ENA_EBS") == "1"
	if enaEBS {
		cfg.RootDevice = "nitro-ebs"
		cfg.EBSVolumeID = "vol-0123456789abcdef0"
	}
	oneGVEQueue := device == "gvnic" && os.Getenv("POUF_TEST_GVNIC_ONE") == "1"
	if oneGVEQueue && (os.Getenv("POUF_TEST_GVNIC_FOUR") == "1" || os.Getenv("POUF_TEST_GVNIC_LINK_CHANGE") != "1" || os.Getenv("POUF_TEST_GVNIC_REOPEN") == "1" || os.Getenv("POUF_TEST_GVNIC_RSS") == "1" || os.Getenv("POUF_TEST_GVNIC_TSO") == "1") {
		t.Fatal("single-queue gVNIC test requires the link-change workload and no multi-queue probes")
	}
	if oneGVEQueue {
		cfg.CPUs = 1
	} else if (device == "gvnic" && os.Getenv("POUF_TEST_GVNIC_FOUR") == "1") ||
		(device == "ena" && os.Getenv("POUF_TEST_ENA_FOUR") == "1") {
		cfg.CPUs = 4
	}
	rxProbes := (device == "gvnic" && os.Getenv("POUF_TEST_GVNIC_RX_PROBES") == "1") ||
		(device == "ena" && os.Getenv("POUF_TEST_ENA_RX_PROBES") == "1")
	enaECN := device == "ena" && os.Getenv("POUF_TEST_ENA_ECN_TSO") == "1"
	enaRSSConfig := device == "ena" && os.Getenv("POUF_TEST_ENA_RSS_CONFIGURE") == "1"
	enaLink := device == "ena" && os.Getenv("POUF_TEST_ENA_LINK_PROBE") == "1"
	enaKeepAlive := device == "ena" && os.Getenv("POUF_TEST_ENA_KEEPALIVE") == "1"
	enaRetry := device == "ena" && os.Getenv("POUF_TEST_ENA_TX_RETRY") == "1"
	enaCompletionRetry := device == "ena" && os.Getenv("POUF_TEST_ENA_COMPLETION_RETRY") == "1"
	if enaRetry && enaCompletionRetry {
		t.Fatal("select one ENA retry diagnostic at a time")
	}
	if enaRetry || enaCompletionRetry {
		t.Setenv("POUF_ENA_TRACE_RETRY", "1")
	}
	gveSustained := device == "gvnic" && os.Getenv("POUF_TEST_GVNIC_SUSTAINED") == "1"
	gveLink := device == "gvnic" && os.Getenv("POUF_TEST_GVNIC_LINK_CHANGE") == "1"
	gveStartDown := device == "gvnic" && os.Getenv("POUF_TEST_GVNIC_START_DOWN") == "1"
	if gveStartDown && gveLink {
		t.Fatal("select either startup link recovery or the post-boot link-change workload")
	}
	if gveStartDown {
		t.Setenv("POUF_GVE_TRACE", "1")
	}
	if enaKeepAlive {
		t.Setenv("POUF_ENA_TRACE_KEEPALIVE", "1")
	}
	enaRSS := device == "ena" && (os.Getenv("POUF_TEST_ENA_RSS_PROBES") == "1" || enaRSSConfig)
	if rxProbes || enaRSS || enaECN {
		proxy, err := os.ReadFile(filepath.Join("testdata", "rx_packet_proxy.py"))
		if err != nil {
			t.Fatal(err)
		}
		wrapper := filepath.Join(t.TempDir(), "qemu-proxy")
		if err := os.WriteFile(wrapper, proxy, 0700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("POUF_TEST_REAL_QEMU", binary)
		if enaECN {
			t.Setenv("POUF_TEST_ENA_ECN_PROXY", "1")
		}
		cfg.QEMUBinary = wrapper
	}
	echo := `sudo -n python3 - <<'PY'
import os, socket, struct
payload = bytes(i % 251 for i in range(POUF_PAYLOAD))
ident = os.getpid() & 0xffff
packet = struct.pack('!BBHHH', 8, 0, 0, ident, 1) + payload
padded = packet + b'\x00' if len(packet) % 2 else packet
s = sum(struct.unpack('!%dH' % (len(padded) // 2), padded))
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
        assert struct.unpack_from('!H', frame, 16)[0] == POUF_MTU, 'reply had the wrong IP length'
        assert struct.unpack_from('!H', frame, 20)[0] & 0x3fff == 0, 'reply was fragmented'
        assert msg[8:] == payload, 'jumbo echo payload mismatch'
        break
PY`
	echo = strings.ReplaceAll(echo, "POUF_PAYLOAD", fmt.Sprint(mtu-28))
	echo = strings.ReplaceAll(echo, "POUF_MTU", fmt.Sprint(mtu))
	qplOnly := device == "gvnic" && os.Getenv("POUF_TEST_GVNIC_QPL_ONLY") == "1"
	txRetry := device == "gvnic" && os.Getenv("POUF_TEST_GVNIC_TX_RETRY") == "1"
	txRetryControl := device == "gvnic" && os.Getenv("POUF_TEST_GVNIC_TX_RETRY_CONTROL") == "1"
	if txRetry && txRetryControl {
		t.Fatal("select either the TX retry fault or its control")
	}
	if (txRetry || txRetryControl) && !qplOnly {
		t.Fatal("the TX retry diagnostic requires QPL-only mode")
	}
	if qplOnly && os.Getenv("POUF_TEST_GVNIC_RAW") == "1" {
		t.Fatal("QPL-only and raw-DMA expectations conflict")
	}
	if device == "gvnic" && (os.Getenv("POUF_TEST_GVNIC_RAW") == "1" || qplOnly) {
		t.Setenv("POUF_GVE_TRACE", "1")
	}
	gveTSO := device == "gvnic" && os.Getenv("POUF_TEST_GVNIC_TSO") == "1"
	enaTSO := device == "ena" && os.Getenv("POUF_TEST_ENA_TSO") == "1"
	if enaECN && !enaTSO {
		t.Fatal("ENA ECN TSO check requires POUF_TEST_ENA_TSO=1")
	}
	if gveTSO {
		t.Setenv("POUF_GVE_TRACE_TSO", "1")
		t.Setenv("POUF_GVE_TRACE_TSO_MATCH", strings.Repeat("x", 128))
	}
	if enaTSO {
		t.Setenv("POUF_ENA_TRACE_TSO", "1")
		t.Setenv("POUF_ENA_TRACE_TSO_MATCH", strings.Repeat("x", 128))
	}
	var metadata gce.Config
	var ec2Metadata ec2.Config
	commands := []string{fmt.Sprintf(`test "$(cat /sys/class/net/enp0s3/mtu)" = %d`, mtu)}
	if cfg.DiskSizeMiB != 0 {
		commands = append(commands, `set -e
root=$(findmnt -n -o SOURCE /)
disk=$(lsblk -no PKNAME "$root" | head -n 1)
test -n "$disk"
test "$(cat /sys/class/block/$disk/size)" = 8388608`)
	}
	if gveLink {
		commands = append(commands, `python3 - <<'PYLINK'
import pathlib, time, urllib.error, urllib.request
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
base = 'http://metadata.google.internal/computeMetadata/v1/instance/'
headers = {'Metadata-Flavor': 'Google'}
assert pathlib.Path('/sys/class/net/enp0s3/carrier').read_text().strip() == '1'
carrier = pathlib.Path('/sys/class/net/enp0s3/carrier')
for cycle in range(3):
    try:
        opener.open(urllib.request.Request(base + 'attributes/pouf-link-probe-' + str(cycle), headers=headers), timeout=10)
    except urllib.error.HTTPError as e:
        assert e.code == 404
    else:
        raise RuntimeError('link probe attribute unexpectedly exists')
    for expected in ('0', '1'):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if carrier.read_text().strip() == expected: break
            time.sleep(0.05)
        else: raise RuntimeError('cycle %d: carrier never became %s' % (cycle, expected))
    for attempt in range(30):
        try:
            with opener.open(urllib.request.Request(base + 'id', headers=headers), timeout=3) as response:
                assert response.read().strip()
            break
        except (OSError, urllib.error.URLError):
            time.sleep(1)
    else: raise RuntimeError('cycle %d: metadata did not recover after link up' % cycle)
print('POUF_GVNIC_LINK_CHANGE_OK', flush=True)
PYLINK`)
	}
	if txRetry || txRetryControl {
		commands = append(commands, `python3 - <<'PYRETRY'
import urllib.request
request = urllib.request.Request('http://169.254.169.254/computeMetadata/v1/instance/id', headers={'Metadata-Flavor': 'Google', 'X-Pouf-Retry': 'POUF_GVNIC_RETRY_TOKEN_V1'})
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
with opener.open(request, timeout=30) as response:
    assert response.status == 200 and response.read().strip()
print('POUF_GVNIC_RETRY_OK')
PYRETRY`)
	}
	if enaRetry {
		commands = append(commands, `python3 - <<'PYENARETRY'
import urllib.request
request = urllib.request.Request('http://169.254.169.254/latest/meta-data/instance-id', headers={'X-Pouf-Retry': 'POUF_ENA_RETRY_TOKEN_V1'})
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
with opener.open(request, timeout=30) as response:
    assert response.status == 200 and response.read().strip()
print('POUF_ENA_RETRY_OK')
PYENARETRY`)
	}
	if enaCompletionRetry {
		commands = append(commands, `python3 - <<'PYENACOMPLETION'
import urllib.request
request = urllib.request.Request('http://169.254.169.254/latest/meta-data/instance-id', headers={'X-Pouf-Retry': 'POUF_ENA_COMPLETION_TOKEN_V1'})
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
with opener.open(request, timeout=30) as response:
    assert response.status == 200 and response.read().strip()
print('POUF_ENA_COMPLETION_OK')
PYENACOMPLETION`)
	}
	if gveSustained {
		commands = append(commands, `python3 - <<'PYGVE'
import pathlib, time, urllib.request
stats = pathlib.Path('/sys/class/net/enp0s3/statistics')
before = [int((stats / name).read_text()) for name in ('rx_packets', 'tx_packets')]
expected = None
for i in range(6):
    req = urllib.request.Request('http://metadata.google.internal/computeMetadata/v1/instance/id', headers={'Metadata-Flavor': 'Google'})
    with urllib.request.urlopen(req, timeout=5) as response: value = response.read().strip()
    assert value and (expected is None or value == expected)
    expected = value
    if i != 5: time.sleep(13)
after = [int((stats / name).read_text()) for name in ('rx_packets', 'tx_packets')]
assert all(a > b for a, b in zip(after, before)), (before, after)
print('gVNIC packet counts:', before, after)
PYGVE`)
	}
	if enaTSO {
		commands = append(commands, `test -d /sys/class/net/enp0s3/queues/tx-1`)
	}
	if gcePD {
		commands = append(commands, `set -e
root=$(findmnt -n -o SOURCE /)
disk=$(lsblk -no PKNAME "$root")
test -n "$disk"
test "$(tr -d ' ' < "/sys/class/block/$disk/device/vendor")" = Google
test "$(tr -d ' ' < "/sys/class/block/$disk/device/model")" = PersistentDisk
sudo -n python3 -c 'import pathlib,sys; data=pathlib.Path(sys.argv[1]).read_bytes(); print("GCE VPD page 0x80:",repr(data)); assert data[4:] == b"pouf-vpd-serial"' "/sys/class/block/$disk/device/vpd_pg80"
sudo -n python3 -c 'import pathlib,sys; data=pathlib.Path(sys.argv[1]).read_bytes(); print("GCE VPD page 0x83:",repr(data)); assert b"persistent-disk-0" in data' "/sys/class/block/$disk/device/vpd_pg83"
ls -l /dev/disk/by-id/
test "$(readlink -f /dev/disk/by-id/scsi-0Google_PersistentDisk_persistent-disk-0)" = "/dev/$disk"
python3 -c 'import urllib.request; r=urllib.request.Request("http://metadata.google.internal/computeMetadata/v1/instance/disks/0/device-name",headers={"Metadata-Flavor":"Google"}); assert urllib.request.urlopen(r,timeout=5).read()==b"persistent-disk-0"'`)
		serial := cfg.GCEDiskDeviceName[:min(len(cfg.GCEDiskDeviceName), maxGCESCSISerialBytes)]
		commands[len(commands)-1] = strings.ReplaceAll(commands[len(commands)-1], "pouf-vpd-serial", serial)
		commands[len(commands)-1] = strings.ReplaceAll(commands[len(commands)-1], "persistent-disk-0", cfg.GCEDiskDeviceName)
	}
	if enaEBS {
		commands = append(commands, `set -e
root=$(findmnt -n -o SOURCE /)
disk=$(lsblk -no PKNAME "$root")
test "$disk" = nvme0n1
test "$(cat /sys/class/nvme/nvme0/model | xargs)" = "Amazon Elastic Block Store"
test "$(cat /sys/class/nvme/nvme0/serial | xargs)" = vol0123456789abcdef0
test "$(cat /sys/class/nvme/nvme0/device/vendor)" = 0x1d0f
test "$(cat /sys/class/nvme/nvme0/device/device)" = 0x8061
sudo -n python3 - <<'PYEBS'
# Linux NVMe passthrough fields are documented by libnvme's API manual.
# https://manpages.debian.org/testing/libnvme-dev/nvme_passthru_cmd.2.en.html
# AWS documents the controller's serial and vendor-specific launch mapping:
# https://docs.aws.amazon.com/ebs/latest/userguide/identify-nvme-ebs-device.html
import ctypes, fcntl, os, struct, urllib.request
class Command(ctypes.Structure):
    _fields_ = [(name, typ) for name, typ in (
        ('opcode', ctypes.c_uint8), ('flags', ctypes.c_uint8), ('reserved', ctypes.c_uint16),
        ('nsid', ctypes.c_uint32), ('cdw2', ctypes.c_uint32), ('cdw3', ctypes.c_uint32),
        ('metadata', ctypes.c_uint64), ('addr', ctypes.c_uint64),
        ('metadata_len', ctypes.c_uint32), ('data_len', ctypes.c_uint32),
        ('cdw10', ctypes.c_uint32), ('cdw11', ctypes.c_uint32), ('cdw12', ctypes.c_uint32),
        ('cdw13', ctypes.c_uint32), ('cdw14', ctypes.c_uint32), ('cdw15', ctypes.c_uint32),
        ('timeout_ms', ctypes.c_uint32), ('result', ctypes.c_uint32))]
assert ctypes.sizeof(Command) == 72
buf = ctypes.create_string_buffer(4096)
cmd = Command(opcode=6, addr=ctypes.addressof(buf), data_len=len(buf), cdw10=1)
fd = os.open('/dev/nvme0', os.O_RDONLY)
try:
    assert fcntl.ioctl(fd, 0xc0484e41, cmd, True) == 0
finally:
    os.close(fd)
data = buf.raw
assert struct.unpack_from('<HH', data) == (0x1d0f, 0x1d0f)
assert data[4:24].rstrip(b' ') == b'vol0123456789abcdef0'
assert data[24:64].rstrip(b' ') == b'Amazon Elastic Block Store'
mapping = data[3072:3104].rstrip(b' ')
assert mapping == b'sda1'
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
base = 'http://169.254.169.254/latest/meta-data/block-device-mapping/'
for key in ('ami', 'root'):
    assert opener.open(base + key, timeout=5).read() == b'/dev/' + mapping
PYEBS
test "$(basename "$(readlink -f /sys/class/net/enp0s3/device/driver)")" = ena`)
	}
	if device == "ena" && os.Getenv("POUF_TEST_ENA_FOUR") == "1" {
		commands = append(commands, `test -d /sys/class/net/enp0s3/queues/rx-3 && test -d /sys/class/net/enp0s3/queues/tx-3`)
	}
	if device == "gvnic" {
		if oneGVEQueue {
			commands = append(commands, `test -d /sys/class/net/enp0s3/queues/rx-0 && test -d /sys/class/net/enp0s3/queues/tx-0 && test ! -d /sys/class/net/enp0s3/queues/rx-1 && test ! -d /sys/class/net/enp0s3/queues/tx-1`)
		} else {
			commands = append(commands, `test -d /sys/class/net/enp0s3/queues/rx-1 && test -d /sys/class/net/enp0s3/queues/tx-1`)
		}
		if os.Getenv("POUF_TEST_GVNIC_FOUR") == "1" {
			commands = append(commands, `test -d /sys/class/net/enp0s3/queues/rx-3 && test -d /sys/class/net/enp0s3/queues/tx-3`)
		}
		if os.Getenv("POUF_TEST_GVNIC_REOPEN") == "1" {
			commands = append(commands, `set -e
for n in 1 2; do
    sudo -n sh -c 'ip link set enp0s3 down; ip link set enp0s3 up'
    test -d /sys/class/net/enp0s3/queues/rx-1
    test -d /sys/class/net/enp0s3/queues/tx-1
    python3 - <<'PYREOPEN'
import time, urllib.request
request = urllib.request.Request('http://metadata.google.internal/computeMetadata/v1/instance/id', headers={'Metadata-Flavor': 'Google'})
for attempt in range(20):
    try:
        with urllib.request.urlopen(request, timeout=2) as response:
            assert response.status == 200 and response.read().strip()
        break
    except (OSError, urllib.error.URLError):
        if attempt == 19:
            raise
        time.sleep(0.5)
PYREOPEN
done`)
		}
		if os.Getenv("POUF_TEST_GVNIC_RSS") == "1" {
			tool := "ethtool"
			if toolPath := os.Getenv("POUF_TEST_GVNIC_ETHTOOL"); toolPath != "" {
				binary, err := os.ReadFile(toolPath)
				if err != nil {
					t.Fatal(err)
				}
				var compressed bytes.Buffer
				writer := gzip.NewWriter(&compressed)
				if _, err := writer.Write(binary); err != nil {
					t.Fatal(err)
				}
				if err := writer.Close(); err != nil {
					t.Fatal(err)
				}
				encoded := base64.StdEncoding.EncodeToString(compressed.Bytes())
				metadata.Initial.InstanceAttributes = map[string]*string{"test-ethtool": &encoded}
				commands = append(commands, `set -e
python3 - <<'PYTOOL'
import base64, gzip, urllib.request
request = urllib.request.Request('http://metadata.google.internal/computeMetadata/v1/instance/attributes/test-ethtool', headers={'Metadata-Flavor': 'Google'})
with urllib.request.urlopen(request) as response:
    data = gzip.decompress(base64.b64decode(response.read(), validate=True))
with open('/tmp/pouf-test-ethtool', 'wb') as output:
    output.write(data)
PYTOOL
chmod 755 /tmp/pouf-test-ethtool`)
				tool = "/tmp/pouf-test-ethtool"
			}
			commands = append(commands, `if ! command -v `+tool+` >/dev/null; then echo "ethtool is not installed" >&2; exit 1; fi; sudo -n `+tool+` -X enp0s3 equal 2`)
		}
	}
	if rxProbes {
		commands = append(commands, `set -e
sudo -n ip link add link enp0s3 name pouf100 type vlan id 100
trap 'sudo -n ip link del pouf100; sudo -n ip -6 addr del fd42:7075:6666::2/64 dev enp0s3' EXIT
sudo -n ip addr add 198.18.0.2/24 dev pouf100
sudo -n ip link set pouf100 up
sudo -n ip -6 addr add fd42:7075:6666::2/64 dev enp0s3 nodad
python3 - <<'PYRX'
import select, socket
v4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
v4.bind(('198.18.0.2', 41004))
v6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
v6.bind(('fd42:7075:6666::2', 41002))
trigger = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
trigger.sendto(b'POUF_RX_CSUM_PROBE_v1', ('10.0.2.2', 41000))
expected = {v4: b'pouf-vlan-ipv4', v6: b'pouf-ipv6-extension'}
while expected:
    ready, _, _ = select.select(list(expected), [], [], 15)
    if not ready:
        raise RuntimeError('VLAN or IPv6 extension UDP packet not delivered')
    for sock in ready:
        payload, _ = sock.recvfrom(4096)
        assert payload == expected.pop(sock), 'unexpected UDP payload'
ready, _, _ = select.select([v4, v6], [], [], 2)
assert not ready, 'packet with a corrupted UDP checksum was delivered'
PYRX`)
	}
	if enaRSS && !enaRSSConfig {
		commands = append(commands, `set -e
test -d /sys/class/net/enp0s3/queues/rx-1
sudo -n ip addr add 198.19.0.2/24 dev enp0s3
trap 'sudo -n ip addr del 198.19.0.2/24 dev enp0s3' EXIT
python3 - <<'PYRSS'
import select, socket, struct, time
sockets = {}
for index in range(128):
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind(('198.19.0.2', 43000 + index))
    sockets[rx] = index
trigger = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
trigger.sendto(b'POUF_RX_RSS_PROBE_v1' + b'0', ('10.0.2.2', 41000))
ids = set()
received = set()
deadline = time.monotonic() + 15
while time.monotonic() < deadline and len(received) < 128:
    ready, _, _ = select.select(list(sockets), [], [], max(0, deadline-time.monotonic()))
    if not ready:
        break
    for rx in ready:
        payload, _ = rx.recvfrom(1024)
        if len(payload) != 12 or not payload.startswith(b'pouf-rss-') or struct.unpack('!H', payload[-2:])[0] != sockets.pop(rx):
            raise RuntimeError('unexpected RSS probe payload')
        received.add(struct.unpack('!H', payload[-2:])[0])
        ids.add(rx.getsockopt(socket.SOL_SOCKET, 56))  # SO_INCOMING_NAPI_ID
if len(received) < 64 or 0 in ids or len(ids) < 2:
    raise RuntimeError('RSS packets or NAPI distribution missing: packets=%d ids=%s' % (len(received), sorted(ids)))
print('ENA RSS packets=%d napi_ids=%s' % (len(received), sorted(ids)))
PYRSS`)
	}
	if enaRSSConfig || enaLink || enaECN {
		tool := "ethtool"
		if toolPath := os.Getenv("POUF_TEST_ENA_ETHTOOL"); toolPath != "" {
			binary, err := os.ReadFile(toolPath)
			if err != nil {
				t.Fatal(err)
			}
			var compressed bytes.Buffer
			writer := gzip.NewWriter(&compressed)
			if _, err := writer.Write(binary); err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			ec2Metadata.UserData = []byte("#cloud-config\npouf_test_ethtool: " + base64.StdEncoding.EncodeToString(compressed.Bytes()) + "\n")
			commands = append(commands, `set -e
python3 - <<'PYTOOL'
import base64, gzip, urllib.request
with urllib.request.urlopen('http://169.254.169.254/latest/user-data') as response:
    encoded = response.read().split(b'pouf_test_ethtool: ', 1)[1].strip()
with open('/tmp/pouf-test-ethtool', 'wb') as output:
    output.write(gzip.decompress(base64.b64decode(encoded, validate=True)))
PYTOOL
chmod 755 /tmp/pouf-test-ethtool`)
			tool = "/tmp/pouf-test-ethtool"
		}
		if enaECN {
			commands = append(commands, `set -e
command -v `+tool+` >/dev/null
sudo -n `+tool+` -K enp0s3 tx-tcp-ecn-segmentation on
`+tool+` -k enp0s3 | tee /tmp/pouf-ena-features | grep -Eq '^[[:space:]]*tx-tcp-ecn-segmentation: on([[:space:]]|$)' || { cat /tmp/pouf-ena-features; exit 1; }
sudo -n sysctl -w net.ipv4.tcp_ecn=1`)
		}
		if enaLink {
			commands = append(commands, `set -e
command -v `+tool+` >/dev/null
python3 - `+tool+` <<'PYLINK'
import subprocess, sys
output = subprocess.check_output([sys.argv[1], 'enp0s3'], text=True)
for expected in ('Speed: 10000Mb/s', 'Duplex: Full', 'Link detected: yes'):
    if expected not in output:
        raise RuntimeError('missing %r in ethtool output:\n%s' % (expected, output))
print('ENA synthetic link: 10000Mb/s full duplex, link up')
PYLINK`)
		}
		if enaRSSConfig {
			commands = append(commands, `set -e
test -d /sys/class/net/enp0s3/queues/rx-1
command -v `+tool+` >/dev/null
sudo -n ip addr add 198.19.0.2/24 dev enp0s3
trap 'sudo -n ip addr del 198.19.0.2/24 dev enp0s3' EXIT
python3 - `+tool+` <<'PYCONFIG'
import re, select, socket, struct, subprocess, sys, time
tool = sys.argv[1]
for stage, queues in enumerate((1, 2)):
    subprocess.run(['sudo', '-n', tool, '-X', 'enp0s3', 'equal', str(queues)], check=True)
    table = subprocess.check_output([tool, '-x', 'enp0s3'], text=True)
    entries = []
    for line in table.splitlines():
        match = re.match(r'^\s*\d+:\s*((?:\d+\s*)+)$', line)
        if match:
            entries.extend(int(value) for value in match.group(1).split())
    if len(entries) != 128 or set(entries) != set(range(queues)):
        raise RuntimeError('unexpected RSS table after equal %d: %s' % (queues, table))
    sockets = {}
    for index in range(128):
        rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        rx.bind(('198.19.0.2', 43000 + index))
        sockets[rx] = index
    trigger = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    trigger.sendto(b'POUF_RX_RSS_PROBE_v1' + str(stage).encode(), ('10.0.2.2', 41000))
    ids, received = set(), set()
    deadline = time.monotonic() + 15
    while sockets and time.monotonic() < deadline:
        ready, _, _ = select.select(list(sockets), [], [], max(0, deadline-time.monotonic()))
        if not ready:
            break
        for rx in ready:
            payload, _ = rx.recvfrom(1024)
            if len(payload) != 12 or not payload.startswith(b'pouf-rss-') or struct.unpack('!H', payload[-2:])[0] != sockets.pop(rx):
                raise RuntimeError('unexpected RSS probe payload')
            received.add(struct.unpack('!H', payload[-2:])[0])
            ids.add(rx.getsockopt(socket.SOL_SOCKET, 56))  # SO_INCOMING_NAPI_ID
            rx.close()
    for rx in sockets:
        rx.close()
    if len(received) < 64 or 0 in ids or len(ids) != queues:
        raise RuntimeError('RSS equal %d: packets=%d napi_ids=%s' % (queues, len(received), sorted(ids)))
    print('ENA RSS configured queues=%d packets=%d napi_ids=%s' % (queues, len(received), sorted(ids)))
PYCONFIG`)
		}
	}
	if gveTSO || enaTSO {
		setup := `path = '/computeMetadata/v1/instance/id'
headers = {'Metadata-Flavor': 'Google'}`
		if enaTSO {
			setup = `token_conn = http.client.HTTPConnection('169.254.169.254', timeout=30)
token_conn.request('PUT', '/latest/api/token', headers={'X-aws-ec2-metadata-token-ttl-seconds': '60'})
token_response = token_conn.getresponse()
token = token_response.read().decode('ascii')
assert token_response.status == 200 and token
token_conn.close()
path = '/latest/meta-data/instance-id'
headers = {'X-aws-ec2-metadata-token': token}`
		}
		command := `python3 - <<'PYTSO'
import concurrent.futures, http.client, os, threading
cpus = sorted(os.sched_getaffinity(0))
assert len(cpus) >= 2, 'two guest CPUs required'
PROVIDER_SETUP
barrier = threading.Barrier(8)
def worker(index):
    os.sched_setaffinity(0, {cpus[index % len(cpus)]})
    conn = http.client.HTTPConnection('169.254.169.254', timeout=30)
    conn.connect()
    barrier.wait(timeout=30)
    conn.request('GET', path, headers={**headers, 'X-Pouf-Workload': 'x' * 12288})
    response = conn.getresponse()
    body = response.read()
    conn.close()
    assert response.status == 200 and body.strip(), (response.status, body)
    return body
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
    results = list(pool.map(worker, range(8)))
assert len(set(results)) == 1
print('POUF_CONCURRENT_TCP_OK')
PYTSO`
		commands = append(commands, strings.Replace(command, "PROVIDER_SETUP", setup, 1))
	}
	if enaKeepAlive {
		commands = append(commands, `python3 - <<'PYKEEPALIVE'
import time, urllib.request
expected = None
for i in range(6):
    with urllib.request.urlopen('http://169.254.169.254/latest/meta-data/instance-id', timeout=5) as response:
        value = response.read().strip()
    assert value and (expected is None or value == expected)
    expected = value
    if i != 5:
        time.sleep(13)
print('ENA keepalive workload completed')
PYKEEPALIVE`)
	}
	commands = append(commands, echo)
	opts := RunOptions{Image: info, Config: cfg, OutputRoot: t.TempDir(), GCEMetadata: metadata, Metadata: ec2Metadata, AssertCommands: commands}
	var linkResult chan error
	if gveLink || gveStartDown {
		linkResult = make(chan error, 1)
		opts.onMonitorReady = func(ctx context.Context, monitor *QMP, dir string) {
			if gveStartDown {
				linkResult <- exerciseGVNICStartDown(ctx, monitor, dir)
			} else {
				linkResult <- exerciseGVNICLink(ctx, monitor, dir)
			}
		}
	}
	r, err := Run(ctx, opts)
	if gveLink || gveStartDown {
		select {
		case linkErr := <-linkResult:
			if linkErr != nil {
				t.Fatalf("gVNIC link transition: %v; guest run: %v", linkErr, err)
			}
		default:
			t.Fatalf("gVNIC link transition did not start; guest run: %v", err)
		}
	}
	if err != nil || r == nil || r.Status != report.Passed {
		if r != nil {
			for _, name := range []string{"provisioning.log", "serial.log", "qemu.log", "metadata.jsonl"} {
				if data, readErr := os.ReadFile(filepath.Join(r.Directory, name)); readErr == nil {
					if len(data) > 6000 {
						data = data[len(data)-6000:]
					}
					t.Logf("%s tail: %s", name, data)
				}
			}
		}
		t.Fatalf("guest jumbo verification failed: %v", err)
	}
	if cfg.DiskSizeMiB != 0 && r.GuestDiskSizeBytes != int64(cfg.DiskSizeMiB)<<20 {
		t.Fatalf("report guest disk capacity: %d", r.GuestDiskSizeBytes)
	}
	if enaEBS && r.EBSVolumeID != cfg.EBSVolumeID {
		t.Fatalf("report lost EBS volume ID: got %q, want %q", r.EBSVolumeID, cfg.EBSVolumeID)
	}
	if gcePD && r.GCEDiskDeviceName != cfg.GCEDiskDeviceName {
		t.Fatalf("report lost GCE disk device name: got %q, want %q", r.GCEDiskDeviceName, cfg.GCEDiskDeviceName)
	}
	if gcePD && len(cfg.GCEDiskDeviceName) > maxGCESCSISerialBytes {
		found := false
		for _, check := range r.Checks {
			if check.Name == "cloud-hardware" && strings.Contains(check.Detail, "only the first 36 characters") {
				found = true
			}
		}
		if !found {
			t.Fatal("report omitted the truncated SCSI serial limitation")
		}
	}
	// A successful aggregate report is not sufficient evidence if a required
	// source-preservation check was accidentally omitted from the report.
	preserved := false
	for _, check := range r.Checks {
		if check.Name == "source-unchanged" && check.Required && check.Status == report.Passed {
			preserved = true
		}
	}
	if !preserved {
		t.Fatal("guest workload did not verify that the source image was unchanged")
	}
	if gveSustained {
		verifyMetadataSpan(t, r.Directory, "/computeMetadata/v1/instance/id")
		log, err := os.ReadFile(filepath.Join(r.Directory, "provisioning.log"))
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(log), "\n") {
			if strings.HasPrefix(line, "gVNIC packet counts:") {
				t.Log(line)
			}
		}
	}
	if device == "gvnic" && os.Getenv("POUF_TEST_GVNIC_RAW") == "1" {
		log, readErr := os.ReadFile(filepath.Join(r.Directory, "qemu.log"))
		if readErr != nil {
			t.Fatal(readErr)
		}
		if !bytes.Contains(log, []byte("gve queue format 1")) {
			t.Fatalf("guest did not select raw DMA: %s", log)
		}
	}
	if qplOnly {
		log, readErr := os.ReadFile(filepath.Join(r.Directory, "qemu.log"))
		if readErr != nil {
			t.Fatal(readErr)
		}
		if !bytes.Contains(log, []byte("gve queue format 2")) || bytes.Contains(log, []byte("gve queue format 1")) {
			t.Fatalf("guest did not select page-list addressing: %s", log)
		}
	}
	if txRetry {
		log, readErr := os.ReadFile(filepath.Join(r.Directory, "qemu.log"))
		if readErr != nil {
			t.Fatal(readErr)
		}
		const injection = "gve test rejected matching frame"
		if bytes.Count(log, []byte(injection)) != 3 {
			t.Fatalf("expected exactly three injected rejections: %s", log)
		}
		_, after, _ := bytes.Cut(log, []byte(injection))
		blocked := regexp.MustCompile(`gve TX queue ([0-9]+) send rejected`).FindSubmatch(after)
		if len(blocked) != 2 {
			t.Fatalf("no rejected queue recorded: %s", after)
		}
		timerAt := bytes.Index(after, []byte("gve TX retry timer fired"))
		acceptedAt := bytes.Index(after, []byte("gve TX queue "+string(blocked[1])+" rejected frame accepted on retry"))
		if timerAt < 0 || acceptedAt < timerAt || bytes.Contains(after, []byte("retry frame changed")) {
			t.Fatalf("rejected frame did not recover unchanged: %s", after)
		}
		beforeAcceptance := after[:acceptedAt]
		intervals := bytes.Split(beforeAcceptance, []byte(injection))
		if len(intervals) != 3 {
			t.Fatalf("repeated rejections did not each reach the retry path: %s", beforeAcceptance)
		}
		for _, interval := range intervals {
			if !bytes.Contains(interval, []byte("gve TX retry timer fired")) {
				t.Fatalf("rejection was not followed by a timer retry: %s", beforeAcceptance)
			}
		}
		t.Log("three injected send rejections retried the same frame and completed a metadata request")
	}
	if enaRetry {
		log, err := os.ReadFile(filepath.Join(r.Directory, "qemu.log"))
		if err != nil {
			t.Fatal(err)
		}
		const injection = "ena test rejected matching frame"
		parts := bytes.Split(log, []byte(injection))
		if len(parts) != 4 {
			t.Fatalf("expected three rejected sends: %s", log)
		}
		accepted := bytes.Index(parts[3], []byte("ena test rejected frame accepted unchanged"))
		if accepted < 0 {
			t.Fatalf("rejected frame was not accepted unchanged: %s", log)
		}
		parts[3] = parts[3][:accepted]
		for _, part := range parts[1:] {
			if !bytes.Contains(part, []byte("ena I/O retry timer fired")) {
				t.Fatalf("rejection was not followed by a timer retry: %s", log)
			}
		}
		t.Log("three rejected ENA sends retried the unchanged frame and completed a metadata request")
	}
	if enaCompletionRetry {
		log, err := os.ReadFile(filepath.Join(r.Directory, "qemu.log"))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Count(log, []byte("ena test accepted completion frame")) != 1 ||
			bytes.Count(log, []byte("ena test rejected completion write")) != 3 {
			t.Fatalf("completion fault did not occur exactly once per intended operation: %s", log)
		}
		_, after, _ := bytes.Cut(log, []byte("ena test rejected completion write"))
		recovered := bytes.Index(after, []byte("ena test completion write recovered"))
		if recovered < 0 || !bytes.Contains(after[:recovered], []byte("ena I/O retry timer fired")) {
			t.Fatalf("pending completion did not recover on a timer: %s", log)
		}
		t.Log("accepted ENA frame was not replayed after repeated completion faults")
	}
	if gveTSO {
		log, err := os.ReadFile(filepath.Join(r.Directory, "qemu.log"))
		if err != nil {
			t.Fatal(err)
		}
		for _, marker := range []string{"pouf gve TSO queue=0 ", "pouf gve TSO queue=1 "} {
			if !bytes.Contains(log, []byte(marker)) {
				t.Fatalf("guest did not use TSO on both transmit queues (missing %q):\n%s", marker, log)
			}
		}
	}
	if enaTSO {
		log, err := os.ReadFile(filepath.Join(r.Directory, "qemu.log"))
		if err != nil {
			t.Fatal(err)
		}
		if enaECN && !regexp.MustCompile(`pouf ena TSO queue=[0-9]+ bytes=[0-9]+ mss=[0-9]+ ecn=[12] `).Match(log) {
			t.Fatalf("guest workload did not submit an ECN-capable TSO packet:\n%s", log)
		}
		if enaECN && !bytes.Contains(log, []byte("pouf test proxy negotiated ECN for metadata")) {
			t.Fatal("test proxy did not negotiate ECN")
		}
		seen := make(map[string]bool)
		for _, match := range regexp.MustCompile(`pouf ena TSO queue=([0-9]+) `).FindAllSubmatch(log, -1) {
			seen[string(match[1])] = true
		}
		if len(seen) < 2 {
			t.Fatalf("guest did not use TSO on at least two ENA transmit queues: %s", log)
		}
		t.Logf("ENA workload TSO queues: %v", seen)
	}
	if device == "gvnic" || (device == "ena" && rxProbes) {
		serial, readErr := os.ReadFile(filepath.Join(r.Directory, "serial.log"))
		if readErr != nil {
			t.Fatal(readErr)
		}
		if bytes.Contains(bytes.ToLower(serial), []byte("hw csum failure")) {
			t.Fatalf("%s guest reported a hardware checksum failure", device)
		}
	}
	if device == "ena" {
		if enaKeepAlive {
			log, err := os.ReadFile(filepath.Join(r.Directory, "qemu.log"))
			if err != nil {
				t.Fatal(err)
			}
			count, first, last := enaKeepAliveEvidence(t, log)
			if r.Network.MetadataRequests < 6 {
				t.Fatalf("missing repeated metadata requests: %+v", r.Network)
			}
			verifyMetadataSpan(t, r.Directory, "/latest/meta-data/instance-id")
			t.Logf("Linux maintained ENA connectivity over at least 65 seconds: %d published keepalives, AENQ head %d to %d, %d metadata requests", count, first, last, r.Network.MetadataRequests)
		}
		serial, readErr := os.ReadFile(filepath.Join(r.Directory, "serial.log"))
		if readErr != nil {
			t.Fatal(readErr)
		}
		if bytes.Contains(serial, []byte("Failed to set host attributes")) {
			t.Fatal("ENA guest could not set host attributes")
		}
		if enaRSS || enaLink {
			log, err := os.ReadFile(filepath.Join(r.Directory, "provisioning.log"))
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range strings.Split(string(log), "\n") {
				if strings.HasPrefix(line, "ENA RSS packets=") || strings.HasPrefix(line, "ENA RSS configured ") || strings.HasPrefix(line, "ENA synthetic link:") {
					t.Log(line)
				}
			}
		}
	}
	if int(r.Network.MTU) != mtu || r.Network.JumboFramesReceived == 0 || r.Network.JumboFramesSent == 0 {
		t.Fatalf("no bidirectional jumbo frame evidence: %+v", r.Network)
	}
	t.Logf("%d-byte unfragmented IP echo passed: received %d jumbo frames, sent %d", mtu, r.Network.JumboFramesReceived, r.Network.JumboFramesSent)
}

func exerciseGVNICLink(ctx context.Context, monitor *QMP, dir string) error {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for cycle := 0; cycle < 3; cycle++ {
		marker := []byte(fmt.Sprintf(`"path":"/computeMetadata/v1/instance/attributes/pouf-link-probe-%d"`, cycle))
		for {
			trace, _ := os.ReadFile(filepath.Join(dir, "metadata.jsonl"))
			if bytes.Contains(trace, marker) {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-ticker.C:
			}
		}
		// Let the marker response reach the guest before taking its link down.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
		if _, err := monitor.ExecuteArgs(ctx, "set_link", map[string]any{"name": "pouf-net", "up": false}); err != nil {
			return fmt.Errorf("cycle %d set link down: %w", cycle, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
		}
		if _, err := monitor.ExecuteArgs(ctx, "set_link", map[string]any{"name": "pouf-net", "up": true}); err != nil {
			return fmt.Errorf("cycle %d set link up: %w", cycle, err)
		}
	}
	return nil
}

// Start with no carrier, then wait for the guest to configure its data
// notification resources before restoring the link. The trace marker comes
// from the device core, so this does not depend on guest network connectivity.
func exerciseGVNICStartDown(ctx context.Context, monitor *QMP, dir string) error {
	if _, err := monitor.ExecuteArgs(ctx, "set_link", map[string]any{"name": "pouf-net", "up": false}); err != nil {
		return fmt.Errorf("set initial link down: %w", err)
	}
	if log, _ := os.ReadFile(filepath.Join(dir, "qemu.log")); bytes.Contains(log, []byte("gve queue format ")) {
		return fmt.Errorf("guest configured notification resources before link was taken down")
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		log, _ := os.ReadFile(filepath.Join(dir, "qemu.log"))
		if bytes.Contains(log, []byte("gve queue format ")) {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
	// The log is written while processing the command; allow its completion
	// to reach the guest before generating the management notification.
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(2 * time.Second):
	}
	if _, err := monitor.ExecuteArgs(ctx, "set_link", map[string]any{"name": "pouf-net", "up": true}); err != nil {
		return fmt.Errorf("restore startup link: %w", err)
	}
	return nil
}
