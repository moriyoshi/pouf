# SPDX-License-Identifier: MIT OR Apache-2.0

# One guest with --egress public. From inside the guest: forwarded DNS and an
# HTTP fetch from deb.debian.org work, denied destinations are refused
# promptly, and ICMP is not relayed. The egress trace must record the fetch
# and each denial with its reason. Ported from TestEgressGuestIntegration.
#
# This scenario contacts the real internet; run it with --allow-internet.
#
# Environment: POUF_CLOUD_INIT_IMAGE, POUF_CLOUD_INIT_USER (required),
# POUF_BOOT_ARCH, POUF_QEMU (optional), as in smoke.star.
#
# Evidence: EC2 metadata, TCG, the chosen image and ISA, one guest.

image = require_env("POUF_CLOUD_INIT_IMAGE")
user = require_env("POUF_CLOUD_INIT_USER")
arch = getenv("POUF_BOOT_ARCH", HOST_ARCH)
host_ip = host_ipv4()
if not host_ip:
    skip("the host has no non-loopback IPv4 address to check")

def guest_args():
    timeout = "15m" if arch == HOST_ARCH else "30m"
    args = ["--verify-provisioning", "--ssh-user", user, "--accel", "tcg", "--arch", arch,
            "--memory", "1024", "--cpus", "2", "--timeout", timeout, "--capture-network",
            "--egress", "public"]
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

def refused(guest, host):
    r = guest.sh(py("""
import socket, sys, time
t = time.monotonic()
try:
    socket.create_connection(("%s", 80), timeout=8).close()
    print("connected"); sys.exit(1)
except OSError as e:
    print("refused %%r in %%.2f s" %% (e, time.monotonic() - t))
    sys.exit(0 if time.monotonic() - t < 5 else 2)
""" % host))
    assert_eq(r["code"], 0, host + " was not refused promptly: " + r["stdout"] + r["stderr"])
    log(host + ": " + r["stdout"].strip())

g = vm("egress", image, args = guest_args())
start(g)

dns = g.sh("getent ahostsv4 deb.debian.org")
assert_eq(dns["code"], 0, "deb.debian.org did not resolve through DNS forwarding")

fetch = g.sh(py("""
import urllib.request as u
r = u.urlopen("http://deb.debian.org/debian/dists/bookworm/Release", timeout=30)
body = r.read(4096).decode(errors="replace")
print(r.status, body.splitlines()[0])
assert r.status == 200 and "Debian" in body
"""), timeout = 90)
assert_eq(fetch["code"], 0, "HTTP fetch through egress failed: " + fetch["stderr"])

denied = ["169.254.170.2", "168.63.129.16", "192.168.0.1", host_ip]
for host in denied:
    refused(g, host)

ping = g.sh("command -v ping >/dev/null || exit 77; ping -c 2 -W 2 1.1.1.1")
assert_true(ping["code"] != 0, "ICMP was relayed, but egress documents that it is not")

stop(g)
network = g.report()["network"]
assert_eq(network["egress"], "public", "egress label")
assert_eq(network.get("egress_denied", 0), len(denied), "egress_denied counts only the guest's denials")
assert_true(network.get("egress_tcp_connections", 0) >= 1, "no relayed TCP connection")
assert_true(network.get("dns_forwarded", 0) >= 1, "no forwarded DNS query")

reasons = {}
allowed = 0
for line in read_file(g.dir + "/egress.jsonl").splitlines():
    rec = json.decode(line)
    if rec["verdict"] == "denied":
        reasons[rec["dst"].rsplit(":", 1)[0]] = rec.get("reason", "")
    elif rec["verdict"] == "allowed" and rec["proto"] == "tcp" and rec["dst"].endswith(":80"):
        allowed += 1
assert_true(allowed >= 1, "the trace has no allowed TCP :80 flow")
for host in denied:
    assert_true(reasons.get(host, "") != "", "the trace has no denial with a reason for " + host)
log("egress: fetch allowed; denials " + str(reasons))
