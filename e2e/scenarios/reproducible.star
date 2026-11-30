# SPDX-License-Identifier: MIT OR Apache-2.0

# Reproducible runs: pin what pouf otherwise varies. One guest runs with a
# fixed --seed, a --clock and the image's --image-sha256. Its EC2 instance ID
# must be the value the documented derivation gives for that seed (the golden
# vector of internal/qemu/identity_test.go), its clock must start at the
# pinned time, and the report must record the seed, the clock and a passed
# image-digest check. A second run with a wrong digest must fail before QEMU
# starts.
#
# Environment: POUF_CLOUD_INIT_IMAGE, POUF_CLOUD_INIT_USER (required),
# POUF_BOOT_ARCH, POUF_QEMU (optional), as in smoke.star.
#
# Evidence: EC2 metadata, TCG, the chosen image and ISA, one guest.

load("lib/guest.star", "guest_args", "py", "checks")

image = require_env("POUF_CLOUD_INIT_IMAGE")
user = require_env("POUF_CLOUD_INIT_USER")

SEED = "0123456789abcdef"
WANT_ID = "i-fdb81f22d64e5fa5e"     # HMAC derivation for (seed, ec2, instance-id, "")
# Later than the guest's systemd build time: systemd advances an earlier clock
# to its build time ("System time before build time, advancing clock").
CLOCK = "2030-01-01T00:00:00Z"
CLOCK_EPOCH = 1893456000            # date -u -d 2030-01-01T00:00:00Z +%s

pinned = vm("pinned", image, args = ["--verify-provisioning", "--seed", SEED, "--clock", CLOCK,
                                     "--image-sha256", file_sha256(image)] + guest_args(user))
wrong = vm("wrong-digest", image, args = ["--verify-provisioning", "--image-sha256", "0" * 64] + guest_args(user))

run(wrong)
r = wrong.report()
assert_eq(r["status"], "failed", "a wrong digest must fail the run")
assert_eq(checks(r).get("image-digest"), "failed", "image-digest check")
assert_true(not path_exists(wrong.dir + "/serial.log"), "QEMU started despite the digest mismatch")

start(pinned)
imds = pinned.sh(py("""
import urllib.request as u
t = u.urlopen(u.Request("http://169.254.169.254/latest/api/token", method="PUT",
    headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"}), timeout=10).read().decode()
print(u.urlopen(u.Request("http://169.254.169.254/latest/meta-data/instance-id",
    headers={"X-aws-ec2-metadata-token": t}), timeout=10).read().decode())
"""))
assert_eq(imds["stdout"].strip(), WANT_ID, "seed-derived instance ID seen by the guest")
# The RTC starts at CLOCK and advances with the run, and the guest's system
# clock was set from it at boot: allow an hour for the boot.
for what, cmd in [("system clock", "date -u +%s"), ("RTC", "cat /sys/class/rtc/rtc0/since_epoch")]:
    got = pinned.sh(cmd)
    assert_eq(got["code"], 0, what + ": " + got["stderr"])
    now = int(got["stdout"].strip())
    assert_true(now >= CLOCK_EPOCH and now < CLOCK_EPOCH + 3600,
                "guest %s %d is not within an hour after %s" % (what, now, CLOCK))
stop(pinned)

r = pinned.report()
assert_eq(r["instance_id"], WANT_ID, "report instance_id")
assert_eq(r.get("identity_source"), "seed", "identity_source")
assert_eq(r["invocation"].get("seed"), SEED, "recorded seed")
assert_eq(r["invocation"].get("seed_source"), "flag", "seed_source")
assert_eq(r.get("clock"), CLOCK, "recorded clock")
assert_eq(checks(r).get("image-digest"), "passed", "image-digest check")
log("seed %s -> %s; guest clock %d (pinned %d); wrong digest refused before boot" % (SEED, WANT_ID, now, CLOCK_EPOCH))
