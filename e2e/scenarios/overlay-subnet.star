# SPDX-License-Identifier: MIT OR Apache-2.0

# Two guests on one in-process EC2 overlay with a custom subnet,
# 172.31.16.0/20. As in an EC2 VPC the gateway is the subnet's first host
# address (172.31.16.1) and .0-.3 are reserved, so a, reserved at
# 172.31.16.10, and b, the first automatic lease, get fixed addresses
# whatever order they boot in. Each guest must show its lease and default
# route, read the same facts from IMDS (local-ipv4 and the NIC's
# subnet-ipv4-cidr-block, with an IMDSv2 token), reach its peer's SSH port by
# name and ping it.
#
# Environment:
#   POUF_CLOUD_INIT_IMAGE  guest disk image (required; the scenario skips without it)
#   POUF_CLOUD_INIT_USER   guest login account (required)
#   POUF_BOOT_ARCH         guest ISA, amd64 or arm64 (default: the host's)
#   POUF_QEMU              explicit QEMU executable (default: by architecture)
#
# Evidence: EC2 metadata, TCG, virtio-net, the chosen image and ISA, two
# instances, a /20 custom subnet. Reachability is shown by guest-side
# commands only.

load("lib/guest.star", "guest_args", "py")

image = require_env("POUF_CLOUD_INIT_IMAGE")
user = require_env("POUF_CLOUD_INIT_USER")

SUBNET = "172.31.16.0/20"
GATEWAY = "172.31.16.1"
LEASES = {"a": "172.31.16.10", "b": "172.31.16.4"}

IMDS = """
import urllib.request as u
t = u.urlopen(u.Request("http://169.254.169.254/latest/api/token", method="PUT",
    headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"}), timeout=10).read().decode()
def get(path):
    return u.urlopen(u.Request("http://169.254.169.254/latest/meta-data/" + path,
        headers={"X-aws-ec2-metadata-token": t}), timeout=10).read().decode().strip()
mac = get("mac")
print(get("local-ipv4"))
print(mac)
print(get("network/interfaces/macs/" + mac + "/subnet-ipv4-cidr-block"))
"""

args = ["--verify-provisioning", "--capture-network"] + guest_args(user)
vpc = overlay("vpc", "ec2", subnet = SUBNET)
a = vm("a", image, args = args, overlay = vpc, ip = LEASES["a"])
b = vm("b", image, args = args, overlay = vpc)
start(a, b)
snap = vpc.snapshot()
assert_eq(snap["subnet"], SUBNET, "overlay snapshot subnet")
assert_eq(snap["gateway"], GATEWAY, "overlay snapshot gateway")

for guest, peer in [(a, b), (b, a)]:
    want = LEASES[guest.name]
    assert_eq(guest.ip, want, guest.name + ": lease")

    addr = guest.sh("ip -4 -o addr show")
    assert_eq(addr["code"], 0, guest.name + ": ip addr: " + addr["stderr"])
    assert_contains(addr["stdout"], " " + want + "/20 ", guest.name + ": the guest does not hold its /20 lease")

    routes = guest.sh("ip -4 route")
    assert_eq(routes["code"], 0, guest.name + ": ip route: " + routes["stderr"])
    assert_contains(routes["stdout"], "default via " + GATEWAY + " ", guest.name + ": no default route via the subnet gateway")

    imds = guest.sh(py(IMDS))
    assert_eq(imds["code"], 0, guest.name + ": IMDS: " + imds["stderr"])
    local_ipv4, mac, cidr = imds["stdout"].strip().split("\n")
    assert_eq(local_ipv4, want, guest.name + ": IMDS local-ipv4")
    assert_eq(cidr, SUBNET, guest.name + ": IMDS subnet-ipv4-cidr-block for " + mac)

    hosts = guest.sh("getent hosts " + peer.name + ".pouf.internal")
    assert_eq(hosts["code"], 0, guest.name + ": peer name did not resolve")
    assert_contains(hosts["stdout"], LEASES[peer.name], guest.name + ": peer name resolved to the wrong lease")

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

stop(a, b)

for guest in [a, b]:
    network = guest.report()["network"]
    assert_eq(network["mode"], "overlay", guest.name + ": network mode")
    assert_eq(network["instance_name"], guest.name, guest.name + ": instance name")
    assert_eq(network.get("subnet"), SUBNET, guest.name + ": report subnet")
    assert_eq(network.get("gateway"), GATEWAY, guest.name + ": report gateway")
    assert_eq(network.get("guest_ip"), LEASES[guest.name], guest.name + ": report lease")
    assert_eq(network.get("lease_prefix", 0), 20, guest.name + ": lease prefix")
    assert_eq(network.get("spoofed_frames_dropped", 0), 0, guest.name + ": spoofed frames dropped")
log("overlay subnet " + SUBNET + ": a " + LEASES["a"] + " and b " + LEASES["b"] + " reached each other through gateway " + GATEWAY)
