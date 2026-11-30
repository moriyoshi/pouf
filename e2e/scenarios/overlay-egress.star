# SPDX-License-Identifier: MIT OR Apache-2.0

# Two guests on one in-process EC2 overlay with egress. Each must fetch from
# the internet, still reach its peer by name, and see denied destinations
# refused; the overlay's shared trace must attribute every flow to its
# instance. Ported from TestOverlayEgressIntegration.
#
# This scenario contacts the real internet; run it with --allow-internet.
#
# Environment: POUF_CLOUD_INIT_IMAGE, POUF_CLOUD_INIT_USER (required),
# POUF_BOOT_ARCH, POUF_QEMU (optional), as in smoke.star.

image = require_env("POUF_CLOUD_INIT_IMAGE")
user = require_env("POUF_CLOUD_INIT_USER")
arch = getenv("POUF_BOOT_ARCH", HOST_ARCH)
host_ip = host_ipv4()
if not host_ip:
    skip("the host has no non-loopback IPv4 address to check")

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

lab = overlay("eg", "ec2", egress = "public")
a = vm("a", image, args = guest_args(), overlay = lab)
b = vm("b", image, args = guest_args(), overlay = lab)
start(a, b)

denied = ["169.254.170.2", "192.168.0.1", host_ip]
for guest, peer in [(a, b), (b, a)]:
    fetch = guest.sh(py("""
import urllib.request as u
r = u.urlopen("http://deb.debian.org/debian/dists/bookworm/Release", timeout=30)
assert r.status == 200 and "Debian" in r.read(4096).decode(errors="replace")
print("fetched", r.status)
"""), timeout = 90)
    assert_eq(fetch["code"], 0, guest.name + ": HTTP fetch through egress failed: " + fetch["stderr"])

    banner = guest.sh(py("""
import socket
c = socket.create_connection(("%s.pouf.internal", 22), timeout=10)
print(c.recv(64).decode(errors="replace"))
""" % peer.name))
    assert_contains(banner["stdout"], "SSH-2.0", guest.name + ": peer unreachable with egress on: " + banner["stderr"])

    probe = guest.sh(py("""
import socket, sys, time
for host in %s:
    t = time.monotonic()
    try:
        socket.create_connection((host, 80), timeout=8).close()
        print(host, "connected"); sys.exit(1)
    except OSError as e:
        d = time.monotonic() - t
        print(host, "refused", round(d, 2))
        if d >= 5: sys.exit(2)
""" % repr(denied)))
    assert_eq(probe["code"], 0, guest.name + ": a denied destination was not refused promptly: " + probe["stdout"])

stop(a, b)

allowed = {"a": 0, "b": 0}
denials = {"a": 0, "b": 0}
for rec in lab.trace():
    assert_true(rec["instance"] in allowed, "trace record not attributed to an instance: " + str(rec))
    if rec["verdict"] == "allowed" and rec["proto"] == "tcp" and rec["dst"].endswith(":80"):
        allowed[rec["instance"]] += 1
    elif rec["verdict"] == "denied":
        denials[rec["instance"]] += 1
for name in ["a", "b"]:
    assert_true(allowed[name] >= 1, name + ": no allowed TCP :80 flow in the shared trace")
    assert_eq(denials[name], len(denied), name + ": denials in the shared trace")
log("overlay egress: allowed " + str(allowed) + ", denied " + str(denials))
