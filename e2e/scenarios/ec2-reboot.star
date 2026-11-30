# SPDX-License-Identifier: MIT OR Apache-2.0

# EC2 reboot: verify provisioning, request a graceful guest reboot and verify
# the second boot: a new kernel boot ID, the same SSH host identity, a file
# written on the first boot still present and once-per-instance user data
# not run again. The guest is held on the second boot, so the scenario also
# checks from inside it that it is the boot the report calls the second.
# Ported from TestEC2RebootIntegration.
#
# Environment: POUF_CLOUD_INIT_IMAGE, POUF_CLOUD_INIT_USER (required),
# POUF_BOOT_ARCH, POUF_QEMU (optional), as in smoke.star.
#
# Evidence: EC2 metadata (IMDSv2), TCG, the chosen image and ISA, one reboot.

load("lib/guest.star", "guest_args", "file", "assert_checks")

image = require_env("POUF_CLOUD_INIT_IMAGE")
user = require_env("POUF_CLOUD_INIT_USER")

user_data = file("user-data", """#cloud-config
package_update: false
package_upgrade: false
write_files:
  - path: /var/tmp/pouf-reboot-persistent
    permissions: '0644'
    content: persisted
runcmd:
  - [sh, -c, 'echo once >> /var/tmp/pouf-instance-runs; echo POUF_REBOOT_READY > /dev/console']
""")
persistent = 'test "$(cat /var/tmp/pouf-reboot-persistent)" = persisted'
once = 'test "$(wc -l < /var/tmp/pouf-instance-runs)" -eq 1'

g = vm("reboot", image, args = ["--verify-reboot", "--user-data", user_data, "--expect-serial", "POUF_REBOOT_READY",
                                "--assert-command", persistent, "--assert-command", once] + guest_args(user))
start(g)

# Held on the second boot.
for cmd in [persistent, once]:
    r = g.sh(cmd)
    assert_eq(r["code"], 0, "second boot: " + cmd + ": " + r["stderr"])
held_boot = g.sh("cat /proc/sys/kernel/random/boot_id")["stdout"].strip()
stop(g)

r = g.report()
assert_eq(r["scope"], "ec2-reboot", "scope")
boots = r.get("boots", [])
assert_eq(len(boots), 2, "boot records")
assert_true(boots[0]["boot_id"] != "" and boots[1]["boot_id"] != "", "empty boot ID")
assert_true(boots[0]["boot_id"] != boots[1]["boot_id"], "the kernel boot ID did not change")
assert_eq(held_boot, boots[1]["boot_id"], "the held session was not on the second boot")
assert_eq(boots[0]["ssh_host_key_fingerprint"], boots[1]["ssh_host_key_fingerprint"], "the SSH host identity changed")
for boot in boots:
    e = json.decode(read_file(g.dir + "/" + boot["evidence"]))
    assert_true(e["complete"] and e["current_boot"], boot["name"] + ": stale or incomplete evidence")
    assert_eq(e["instance_id"], r["instance_id"], boot["name"] + ": evidence instance ID")
    assert_eq(e["uuid"], r["machine_identity"]["uuid"], boot["name"] + ": evidence machine UUID")
assert_checks(r, ["workload-1", "workload-2", "reboot-boot-id", "reboot-cloud-init", "reboot-workload-1",
                  "reboot-workload-2", "source-unchanged", "held-session"])
log("reboot: " + boots[0]["boot_id"] + " -> " + boots[1]["boot_id"] + "; instance " + r["instance_id"])
