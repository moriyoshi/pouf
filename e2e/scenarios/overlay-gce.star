# SPDX-License-Identifier: MIT OR Apache-2.0

# Two guests on one in-process GCE overlay. As on Compute Engine, DHCP leases
# each instance a /32 with RFC 3442 routes (an on-link host route to the
# gateway and the default route through it), so the peer is not on-link and
# all guest-to-guest traffic goes through the gateway MAC. Each guest must
# show its /32 lease and default route, read its own GCE metadata, resolve
# its peer by name, reach the peer's SSH port and ping it.
#
# Environment:
#   POUF_CLOUD_INIT_IMAGE  guest disk image (required; the scenario skips without it)
#   POUF_CLOUD_INIT_USER   guest login account (required)
#   POUF_BOOT_ARCH         guest ISA, amd64 or arm64 (default: the host's)
#   POUF_QEMU              explicit QEMU executable (default: by architecture)
#
# Evidence: GCE metadata, TCG, virtio-net, the chosen image and ISA, two
# instances, /32 leases. Reachability is shown by guest-side commands only.

load("lib/guest.star", "guest_args", "py")

image = require_env("POUF_CLOUD_INIT_IMAGE")
user = require_env("POUF_CLOUD_INIT_USER")

GATEWAY = "10.0.2.2"
GATEWAY_MAC = "52:54:00:12:34:01"

METADATA = """
import urllib.request as u
def get(path):
    r = u.urlopen(u.Request("http://169.254.169.254/computeMetadata/v1/" + path,
        headers={"Metadata-Flavor": "Google"}), timeout=10)
    assert r.headers.get("Metadata-Flavor") == "Google", r.headers
    return r.read().decode().strip()
for path in ["instance/id", "instance/hostname", "instance/network-interfaces/0/ip"]:
    print(get(path))
"""

args = ["--verify-provisioning", "--metadata", "gce", "--capture-network"] + guest_args(user)
lab = overlay("lab", "gce")
a = vm("a", image, args = args, overlay = lab)
b = vm("b", image, args = args, overlay = lab)
start(a, b)
assert_true(a.ip != b.ip, "the instances share a lease: " + a.ip)
assert_eq(lab.snapshot().get("lease_prefix"), 32, "the GCE overlay does not lease /32")

ids = {}
for guest, peer in [(a, b), (b, a)]:
    addr = guest.sh("ip -4 -o addr show")
    assert_eq(addr["code"], 0, guest.name + ": ip addr: " + addr["stderr"])
    assert_contains(addr["stdout"], " " + guest.ip + "/32 ", guest.name + ": the lease is not a /32")

    routes = guest.sh("ip -4 route")
    assert_eq(routes["code"], 0, guest.name + ": ip route: " + routes["stderr"])
    assert_contains(routes["stdout"], "default via " + GATEWAY + " ", guest.name + ": no default route via the gateway")
    assert_true("10.0.2.0/24" not in routes["stdout"],
                guest.name + ": the subnet is on-link, so the /32 lease was not applied: " + routes["stdout"])

    md = guest.sh(py(METADATA))
    assert_eq(md["code"], 0, guest.name + ": GCE metadata: " + md["stderr"])
    instance_id, hostname, ip = md["stdout"].strip().split("\n")
    assert_true(hostname.startswith(guest.name + "."), guest.name + ": metadata hostname " + hostname)
    assert_eq(ip, guest.ip, guest.name + ": metadata network-interfaces/0/ip")
    cached = guest.sh("cat /var/lib/cloud/data/instance-id")
    assert_eq(instance_id, cached["stdout"].strip(),
              guest.name + ": metadata answered with an instance ID cloud-init did not cache")
    ids[guest.name] = instance_id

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

    # The peer is reached through the gateway: the guest resolved the
    # gateway's MAC and never ARPed for the peer.
    neigh = guest.sh("ip -4 neigh show " + GATEWAY + "; echo ---; ip -4 neigh show " + peer.ip)
    assert_eq(neigh["code"], 0, guest.name + ": ip neigh: " + neigh["stderr"])
    gateway_entry, peer_entry = neigh["stdout"].split("---")
    assert_contains(gateway_entry, GATEWAY_MAC, guest.name + ": the gateway's neighbor entry")
    assert_eq(peer_entry.strip(), "", guest.name + ": the guest has a neighbor entry for its peer")

assert_true(ids["a"] != ids["b"], "both instances got the same instance ID")
leases = {"a": a.ip, "b": b.ip}  # .ip is only available while the VMs run
stop(a, b)

for guest in [a, b]:
    network = guest.report()["network"]
    assert_eq(network["mode"], "overlay", guest.name + ": network mode")
    assert_eq(network["instance_name"], guest.name, guest.name + ": instance name")
    assert_eq(network.get("lease_prefix", 0), 32, guest.name + ": lease prefix")
    assert_eq(network.get("spoofed_frames_dropped", 0), 0, guest.name + ": spoofed frames dropped")
log("gce overlay: a " + leases["a"] + "/32 and b " + leases["b"] + "/32 reached each other through the gateway; instance IDs " + ids["a"] + ", " + ids["b"])
