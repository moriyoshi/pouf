# SPDX-License-Identifier: MIT OR Apache-2.0

# EC2 provisioning: IMDSv2 metadata, cloud-init, user data, a caller-supplied
# SSH key and a serial marker, verified over the authenticated SSH session.
# Two runs: one whose workload passes and one whose workload exits 7, which
# must produce a failed report while every provisioning check still passes.
# Ported from TestEC2ProvisioningIntegration.
#
# Environment:
#   POUF_CLOUD_INIT_IMAGE, POUF_CLOUD_INIT_USER  guest image and login (required)
#   POUF_BOOT_ARCH, POUF_QEMU                    as in smoke.star
#   POUF_TEST_NVME=1                             boot from an NVMe root disk
#   POUF_TEST_ENA=1 with POUF_ENA_QEMU           amd64 guest with the experimental ENA device
#
# Evidence: EC2 metadata (IMDSv2 required), TCG, the chosen image, ISA, root
# disk and network device. Not evidence for other providers or accelerators.

load("lib/provisioning.star", "provisioning_pair", "assert_provisioning")

image = require_env("POUF_CLOUD_INIT_IMAGE")
user = require_env("POUF_CLOUD_INIT_USER")

arch = ""
extra = []
extra_commands = []
if getenv("POUF_TEST_NVME") == "1":
    extra += ["--root-device", "nvme"]
    extra_commands.append("test -e /sys/class/nvme/nvme0 && test -b /dev/nvme0n1")
if getenv("POUF_TEST_ENA") == "1":
    ena_qemu = getenv("POUF_ENA_QEMU")
    if not ena_qemu:
        fail("POUF_TEST_ENA requires POUF_ENA_QEMU")
    arch = "amd64"
    extra += ["--network-device", "ena", "--qemu-binary", ena_qemu]
    # The guest's only NIC must be bound to the ena driver.
    extra_commands.append("for d in /sys/class/net/*/device/driver; do basename \"$(readlink -f \"$d\")\"; done | grep -qx ena")

ok, bad = provisioning_pair(image, user, "POUF_USER_DATA_READY", arch = arch, extra = extra, extra_commands = extra_commands)
for r in assert_provisioning(ok, bad):
    assert_eq(r["scope"], "ec2-provisioning", "scope")
    if getenv("POUF_TEST_ENA") == "1":
        assert_true("pouf-ena-experimental" in " ".join(r["command"]), "QEMU was not given the ENA device")
log("EC2 IMDSv2, cloud-init, user data, user key, serial marker, source preservation passed; workload failure reported as failed")
