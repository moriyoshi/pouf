# SPDX-License-Identifier: MIT OR Apache-2.0

# EC2 reprovisioning: provision an instance, power it off, capture its disk
# and boot the capture as a new EC2 instance with replacement user data.
# fresh-instance must pass: a new instance identity, a new boot, the new
# user data applied and once-per-instance commands run again. In
# trusted-stale-cache the first instance sets manual_cache_clean, so
# cloud-init keeps the old instance's state; that run must fail with the
# cached-instance-state diagnosis. Ported from TestEC2ReprovisioningIntegration.
# Reprovisioning cannot be held, so both runs use run().
#
# Environment: POUF_CLOUD_INIT_IMAGE, POUF_CLOUD_INIT_USER (required),
# POUF_BOOT_ARCH, POUF_QEMU (optional), as in smoke.star.
#
# Evidence: EC2 metadata (IMDSv2), TCG, the chosen image and ISA, disk capture.

load("lib/guest.star", "guest_args", "file", "checks", "assert_run")

image = require_env("POUF_CLOUD_INIT_IMAGE")
user = require_env("POUF_CLOUD_INIT_USER")

def user_data(value, stale):
    s = """#cloud-config
package_update: false
package_upgrade: false
write_files:
  - path: /var/tmp/pouf-reprovision-value
    content: %s
""" % value
    if stale:
        s += """  - path: /etc/cloud/cloud.cfg.d/99-pouf-cache.cfg
    content: 'manual_cache_clean: true'
"""
    return s + """runcmd:
  - [sh, -c, 'echo once >> /var/tmp/pouf-reprovision-runs']
"""

def reprovision_vm(name, stale):
    return vm(name, image, args = [
        "--verify-reprovisioning",
        "--user-data", file("user-data", user_data("initial", stale)),
        "--reprovision-user-data", file("user-data", user_data("replacement", stale)),
        "--assert-command", "test -s /var/tmp/pouf-reprovision-value",
        "--assert-reprovision-command", 'test "$(cat /var/tmp/pouf-reprovision-value)" = replacement',
        "--assert-reprovision-command", 'test "$(wc -l < /var/tmp/pouf-reprovision-runs)" -eq 2',
    ] + guest_args(user))

fresh = reprovision_vm("fresh-instance", False)
stale = reprovision_vm("trusted-stale-cache", True)
run(fresh, stale)

for guest, want in [(fresh, "passed"), (stale, "failed")]:
    r = assert_run(guest, want)
    assert_eq(r["scope"], "ec2-reprovisioning", guest.name + ": scope")
    assert_eq(len(r.get("instances", [])), 2, guest.name + ": instance records")
    assert_true(r.get("cached_image") != None, guest.name + ": no captured image")
    first, second = [json.decode(read_file(guest.dir + "/" + i["report"])) for i in r["instances"]]
    assert_true(first["instance_id"] != second["instance_id"], guest.name + ": the instance ID was reused")
    assert_true(first["machine_identity"]["uuid"] != second["machine_identity"]["uuid"], guest.name + ": the machine UUID was reused")
    assert_eq(checks(first).get("guest-poweroff"), "passed", guest.name + ": captured before a verified poweroff")
    if want == "failed":
        assert_eq(checks(second).get("cached-instance-state"), "failed", guest.name + ": missing stale-cache diagnosis")
    else:
        assert_true(first["boots"][0]["boot_id"] != second["boots"][0]["boot_id"], guest.name + ": the boot ID did not change")
    log(guest.name + ": " + r["status"] + ", instances " + first["instance_id"] + " -> " + second["instance_id"])
