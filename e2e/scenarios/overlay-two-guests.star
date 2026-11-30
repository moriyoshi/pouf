# SPDX-License-Identifier: MIT OR Apache-2.0

# Two guests on one in-process EC2 overlay. Each must read its own metadata
# (not its peer's), resolve its peer by name, reach the peer's SSH port and
# ping it. Ported from TestOverlayTwoGuestsIntegration; the guests stay up
# between start() and stop(), so no sleep is needed to keep a peer alive.
#
# Environment:
#   POUF_CLOUD_INIT_IMAGE  guest disk image (required; the scenario skips without it)
#   POUF_CLOUD_INIT_USER   guest login account (required)
#   POUF_BOOT_ARCH         guest ISA, amd64 or arm64 (default: the host's)
#   POUF_QEMU              explicit QEMU executable (default: by architecture)
#
# Evidence: EC2 metadata, TCG, virtio-net, the chosen image and ISA, two
# instances. Reachability is shown by guest-side commands only.

image = require_env("POUF_CLOUD_INIT_IMAGE")
user = require_env("POUF_CLOUD_INIT_USER")
arch = getenv("POUF_BOOT_ARCH", HOST_ARCH)

def guest_args():
    timeout = "15m" if arch == HOST_ARCH else "30m"
    args = ["--verify-provisioning", "--ssh-user", user, "--accel", "tcg", "--arch", arch,
            "--memory", "1024", "--cpus", "2", "--timeout", timeout, "--capture-network"]
    if arch == "arm64":
        args += ["--boot", "uefi", "--firmware-code", "/usr/share/AAVMF/AAVMF_CODE.fd",
                 "--firmware-vars", "/usr/share/AAVMF/AAVMF_VARS.fd"]
    elif arch == "amd64":
        args += ["--boot", "bios"]
    else:
        skip("unsupported POUF_BOOT_ARCH " + arch)
    qemu = getenv("POUF_QEMU", "")
    if qemu:
        args += ["--qemu-binary", qemu]
    return args

def py(code):
    return "python3 - <<'POUF_PY'\n" + code + "\nPOUF_PY"

IMDS = """
import urllib.request as u
t = u.urlopen(u.Request("http://169.254.169.254/latest/api/token", method="PUT",
    headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"}), timeout=10).read().decode()
print(u.urlopen(u.Request("http://169.254.169.254/latest/meta-data/instance-id",
    headers={"X-aws-ec2-metadata-token": t}), timeout=10).read().decode())
"""

lab = overlay("lab", "ec2")
a = vm("a", image, args = guest_args(), overlay = lab)
b = vm("b", image, args = guest_args(), overlay = lab)
start(a, b)
assert_true(a.ip != b.ip, "the instances share a lease: " + a.ip)

ids = {}
for guest, peer in [(a, b), (b, a)]:
    imds = guest.sh(py(IMDS))
    assert_eq(imds["code"], 0, guest.name + ": IMDS: " + imds["stderr"])
    cached = guest.sh("cat /var/lib/cloud/data/instance-id")
    assert_eq(imds["stdout"].strip(), cached["stdout"].strip(),
              guest.name + ": IMDS answered with an instance ID cloud-init did not cache")
    ids[guest.name] = imds["stdout"].strip()

    hosts = guest.sh("getent hosts " + peer.name + ".pouf.internal")
    assert_eq(hosts["code"], 0, guest.name + ": peer name did not resolve")
    assert_contains(hosts["stdout"], peer.ip, guest.name + ": peer name resolved to the wrong lease")

    banner = guest.sh(py("""
import socket
c = socket.create_connection(("%s.pouf.internal", 22), timeout=10)
print(c.recv(64).decode(errors="replace"))
""" % peer.name))
    assert_contains(banner["stdout"], "SSH-2.0", guest.name + ": no SSH banner from the peer: " + banner["stderr"])

    ping = guest.sh("command -v ping >/dev/null || exit 77; ping -c 3 -W 5 " + peer.name + ".pouf.internal")
    if ping["code"] == 77:
        log(guest.name + ": ping not installed; ICMP not checked")
    else:
        assert_eq(ping["code"], 0, guest.name + ": ping to the peer failed: " + ping["stdout"])

assert_true(ids["a"] != ids["b"], "both instances got the same instance ID")
leases = {"a": a.ip, "b": b.ip}  # .ip is only available while the VMs run
stop(a, b)

for guest in [a, b]:
    network = guest.report()["network"]
    assert_eq(network["mode"], "overlay", guest.name + ": network mode")
    assert_eq(network["instance_name"], guest.name, guest.name + ": instance name")
    assert_eq(network.get("spoofed_frames_dropped", 0), 0, guest.name + ": spoofed frames dropped")
log("overlay: a " + leases["a"] + " and b " + leases["b"] + " reached each other; instance IDs " + ids["a"] + ", " + ids["b"])
