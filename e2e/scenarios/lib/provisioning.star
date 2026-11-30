# SPDX-License-Identifier: MIT OR Apache-2.0

# The provisioning pair shared by ec2-, gce- and azure-provisioning.star: one
# run whose workload passes and one whose workload exits 7. Both deliver user
# data, a caller-supplied SSH key and a serial marker; the failing one must
# produce a failed report while every provisioning check still passes.

load("guest.star", "guest_args", "file", "checks", "assert_checks", "assert_run")

PROVISIONING_CHECKS = ["ssh-key-delivery", "cloud-init", "datasource-selected", "machine-identity",
                       "instance-identity", "serial-assertion", "source-unchanged"]

def provisioning_pair(image, user, marker, profile = "", arch = "", extra = [], extra_commands = []):
    """Defines and runs the success and workload-failure VMs; returns them."""
    user_key = ssh_public_key()
    key_file = file("user.pub", user_key + "\n")
    user_data = file("user-data", """#cloud-config
package_update: false
package_upgrade: false
write_files:
  - path: /var/tmp/pouf-provisioned
    permissions: '0644'
    content: ready
runcmd:
  - [sh, -c, 'echo %s > /dev/console']
""" % marker)
    base = ["--verify-provisioning", "--user-data", user_data, "--ssh-key", key_file, "--expect-serial", marker]
    if profile:
        base += ["--profile", profile]
    base += guest_args(user, arch = arch) + extra
    vms = []
    for name, workload in [("success", 'test "$(cat /var/tmp/pouf-provisioned)" = ready'), ("workload-failure", "exit 7")]:
        args = list(base)
        for c in [workload, "grep -F '" + user_key + "' ~/.ssh/authorized_keys >/dev/null"] + extra_commands:
            args += ["--assert-command", c]
        vms.append(vm(name, image, args = args))
    run(vms[0], vms[1])
    return vms

def assert_provisioning(ok, bad, extra_checks = []):
    """The common assertions; returns the two reports."""
    reports = []
    for guest, want in [(ok, "passed"), (bad, "failed")]:
        r = assert_run(guest, want)
        assert_checks(r, PROVISIONING_CHECKS + extra_checks, what = guest.name)
        assert_eq(checks(r).get("workload-1"), want, guest.name + ": workload status")
        if want == "passed":
            assert_eq(checks(r).get("workload-2"), "passed", "the user-supplied key was not preserved")
        assert_eq(r["network"].get("ssh_address", ""), "", guest.name + ": verification exposed a host SSH listener")
        assert_true(r.get("ssh_host_key_fingerprint", "") != "" and r.get("guest_evidence", "") != "",
                    guest.name + ": missing authenticated guest evidence")
        assert_true(path_exists(guest.dir + "/guest-evidence.json"), guest.name + ": guest-evidence.json missing")
        reports.append(r)
    return reports
