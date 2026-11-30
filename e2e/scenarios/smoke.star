# SPDX-License-Identifier: MIT OR Apache-2.0

# Smoke: boot one cloud-init guest on the default isolated network, check its
# architecture and cloud-init status over the verified SSH session, then stop it.
#
# Environment:
#   POUF_CLOUD_INIT_IMAGE  guest disk image (required; the scenario skips without it)
#   POUF_CLOUD_INIT_USER   guest login account (required)
#   POUF_BOOT_ARCH         guest ISA, amd64 or arm64 (default: the host's)
#   POUF_QEMU              explicit QEMU executable (default: by architecture)
#
# Evidence: one guest, EC2 metadata, TCG, the chosen image and ISA. It is not
# evidence for other providers, accelerators or images.

image = require_env("POUF_CLOUD_INIT_IMAGE")
user = require_env("POUF_CLOUD_INIT_USER")
arch = getenv("POUF_BOOT_ARCH", HOST_ARCH)

# Emulating a foreign ISA under TCG is several times slower.
timeout = "15m"
if arch != HOST_ARCH:
    timeout = "30m"

args = [
    "--verify-provisioning",
    "--ssh-user", user,
    "--accel", "tcg",
    "--arch", arch,
    "--memory", "1024",
    "--cpus", "2",
    "--timeout", timeout,
]
if arch == "arm64":
    args += [
        "--boot", "uefi",
        "--firmware-code", "/usr/share/AAVMF/AAVMF_CODE.fd",
        "--firmware-vars", "/usr/share/AAVMF/AAVMF_VARS.fd",
    ]
elif arch == "amd64":
    args += ["--boot", "bios"]
else:
    skip("unsupported POUF_BOOT_ARCH " + arch)

qemu_binary = getenv("POUF_QEMU", "")
if qemu_binary:
    args += ["--qemu-binary", qemu_binary]

guest = vm("smoke", image, args = args)
start(guest)
assert_true(guest.ip != "", "the guest has no lease address")

machine = guest.sh("uname -m")
assert_eq(machine["code"], 0, "uname -m failed: " + machine["stderr"])
want = {"amd64": "x86_64", "arm64": "aarch64"}[arch]
assert_eq(machine["stdout"].strip(), want, "guest architecture")

cloud_init = guest.sh("cloud-init status --wait", timeout = 600)
assert_eq(cloud_init["code"], 0, "cloud-init status --wait: " + cloud_init["stdout"] + cloud_init["stderr"])
assert_contains(cloud_init["stdout"], "done", "cloud-init did not report done")

stop(guest)
assert_eq(guest.report()["status"], "passed", "report status")
log("smoke: " + arch + " guest " + want + ", cloud-init done")
