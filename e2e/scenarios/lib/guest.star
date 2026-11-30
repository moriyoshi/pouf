# SPDX-License-Identifier: MIT OR Apache-2.0

# Shared helpers for guest scenarios: load("lib/guest.star", "guest_args", ...).
#
# guest_args() builds the pouf check arguments common to the TCG cloud-init
# guests: the ISA from POUF_BOOT_ARCH (default: the host's), BIOS on amd64,
# AAVMF UEFI on arm64, POUF_QEMU as the emulator when set, and a boot
# timeout that is longer for a foreign ISA. Scenarios add the verification
# mode and their own options.

AAVMF_CODE = "/usr/share/AAVMF/AAVMF_CODE.fd"
AAVMF_VARS = "/usr/share/AAVMF/AAVMF_VARS.fd"

def guest_arch():
    return getenv("POUF_BOOT_ARCH", HOST_ARCH)

def guest_args(user = "", timeout = "", memory = "1024", cpus = "2", arch = ""):
    """The common arguments; user is the --ssh-user (omitted when empty)."""
    if not arch:
        arch = guest_arch()
    if not timeout:
        timeout = "15m" if arch == HOST_ARCH else "30m"
    args = ["--accel", "tcg", "--arch", arch, "--memory", memory, "--cpus", cpus, "--timeout", timeout]
    if user:
        args += ["--ssh-user", user]
    if arch == "arm64":
        for fw in [AAVMF_CODE, AAVMF_VARS]:
            if not path_exists(fw):
                skip("AAVMF firmware not installed: " + fw)
        args += ["--boot", "uefi", "--firmware-code", AAVMF_CODE, "--firmware-vars", AAVMF_VARS]
    elif arch == "amd64":
        args += ["--boot", "bios"]
    else:
        skip("unsupported guest ISA " + arch)
    qemu = getenv("POUF_QEMU", "")
    if qemu:
        args += ["--qemu-binary", qemu]
    return args

def py(code):
    """A guest shell command that runs a Python 3 program."""
    return "python3 - <<'POUF_PY'\n" + code + "\nPOUF_PY"

def file(name, content, mode = 0o644):
    """Writes content to a new file under a fresh temp_dir() and returns its path."""
    return write_file(temp_dir() + "/" + name, content, mode = mode)

def checks(report):
    """The report's checks as {name: status}."""
    return {c["name"]: c["status"] for c in report.get("checks", [])}

def assert_checks(report, names, status = "passed", what = ""):
    """Fails unless every named check has the status."""
    got = checks(report)
    for name in names:
        assert_eq(got.get(name, "missing"), status, (what + ": " if what else "") + "check " + name)

def assert_run(guest, status):
    """Fails unless the finished run has the report status, with a run error exactly when it did not pass."""
    r = guest.report()
    detail = guest.name + ": " + str(guest.error()) + "; checks " + str(checks(r))
    assert_eq(r["status"], status, detail)
    if status == "passed":
        assert_eq(guest.error(), None, detail)
    else:
        assert_true(guest.error() != None, guest.name + ": a " + status + " run returned no error")
    return r
