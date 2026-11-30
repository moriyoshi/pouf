#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Build the pinned QEMU distribution for Bazel; never modify source inputs."""
import argparse
import bz2
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tarfile
import tempfile

SOURCE_SHA256 = "847346c1b82c1a54b2c38f6edbd85549edeb17430b7d4d3da12620e2962bc4f3"


def source_filter(member, destination):
    # The pinned release includes this macOS-only EDK2 emulator include link.
    # We use prebuilt firmware, so it is unnecessary; retain safe extraction
    # for the rest of the archive rather than allowing absolute links.
    if (member.name == "qemu-8.2.2/roms/edk2/EmulatorPkg/Unix/Host/X11IncludeHack"
            and member.issym() and member.linkname == "/opt/X11/include"):
        return None
    return tarfile.data_filter(member, destination)


def sha256(path):
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


def run(args, **kwargs):
    print("+ " + " ".join(str(arg) for arg in args), flush=True)
    return subprocess.run([str(arg) for arg in args], check=True, **kwargs)


def tool_path(value):
    # Bazel's compiler may be an execroot-relative wrapper.
    found = shutil.which(value)
    if found:
        return str(Path(found).absolute())
    path = Path(value).absolute()
    if not path.is_file():
        raise RuntimeError(f"missing build tool: {value}")
    return str(path)


def smoke_test(output, acceleration, target="x86_64"):
    qemu = output / ("bin/qemu-system-" + target)
    version = subprocess.check_output([qemu, "--version"], text=True)
    if not version.startswith("QEMU emulator version 8.2.2"):
        raise RuntimeError("unexpected QEMU executable version")
    devices = subprocess.check_output([qemu, "-device", "help"], text=True)
    accelerators = subprocess.check_output([qemu, "-accel", "help"], text=True)
    if acceleration not in accelerators.split():
        raise RuntimeError(f"built QEMU lacks {acceleration}")
    required = ("vmbus-bridge", "pouf-hv-heartbeat", "pouf-hv-scsi")
    if acceleration == "kvm" and any(f'name "{name}"' not in devices for name in required):
        raise RuntimeError("built QEMU is missing a Pouf VMBus device")
    # Runs without /dev/kvm, also on an ARM host. Exercises linked startup,
    # relocated firmware lookup and QMP; it does not boot a guest kernel.
    commands = [
        {"execute": "qmp_capabilities"},
        {"execute": "query-status"},
        {"execute": "quit"},
    ]
    probe = subprocess.run(
        [qemu, "-machine", ("virt" if target == "aarch64" else "q35") + ",accel=tcg", "-m", "64", "-S",
         "-nodefaults", "-display", "none", "-serial", "none",
         "-monitor", "none", "-qmp", "stdio"],
        input="".join(json.dumps(cmd) + "\n" for cmd in commands),
        capture_output=True, text=True, timeout=30, check=True,
    )
    replies = [json.loads(line) for line in probe.stdout.splitlines() if line.strip()]
    if any("error" in reply for reply in replies) or sum("return" in reply for reply in replies) != 3:
        raise RuntimeError(f"QMP smoke test failed: {probe.stdout} {probe.stderr}")
    run([output / "bin/qemu-img", "--version"], timeout=10)
    return version.splitlines()[0]


def build_manifest(args, cc, ninja, kind):
    manifest = {
        "qemu_version": "8.2.2",
        "source_url": "https://download.qemu.org/qemu-8.2.2.tar.xz",
        "source_sha256": SOURCE_SHA256,
        "host": platform.machine(),
        "acceleration": args.acceleration,
        "build_kind": kind,
        "vmbus_devices": kind == "executable" and args.acceleration == "kvm",
        "guest_acceptance": "not_run",
        "compiler": subprocess.check_output([cc, "--version"], text=True).splitlines()[0],
        "meson": subprocess.check_output(
            ["python3", "-m", "mesonbuild.mesonmain", "--version"], text=True).strip(),
        "ninja": subprocess.check_output([ninja, "--version"], text=True).strip(),
    }
    if args.acceleration == "kvm" or args.api_check:
        for name in ("archive", "archive_header", "heartbeat", "storage", "abi_header"):
            manifest[name + "_sha256"] = sha256(getattr(args, name))
        # Retain the original executable bundle manifest field.
        manifest["go_archive_sha256"] = manifest.pop("archive_sha256")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--acceleration", required=True, choices=("kvm", "tcg"))
    parser.add_argument("--jobs", type=int, default=8)
    parser.add_argument("--api-check", action="store_true")
    parser.add_argument("--tcg-hyperv", action="store_true")
    parser.add_argument("--arm64", action="store_true")
    parser.add_argument("--nitro-ebs-patcher", type=Path)
    parser.add_argument("--nitro-ebs-probe", type=Path)
    for name in ("ena-archive", "ena-archive-header", "ena-source", "ena-abi-header", "ena-probe", "gve-source", "gve-probe"):
        parser.add_argument("--" + name, type=Path)
    for name in ("tcg-patcher", "tcg-implementation", "tcg-header", "tcg-fixture", "tcg-probe", "tcg-probe-source"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--checker", type=Path)
    parser.add_argument("--cc", default="cc")
    parser.add_argument("--cxx", default="c++")
    parser.add_argument("--ar", default="ar")
    for name in ("archive", "archive-header", "installer", "abi-header", "heartbeat", "storage"):
        parser.add_argument("--" + name, type=Path)
    args = parser.parse_args()
    if args.jobs < 1 or args.jobs > 128:
        parser.error("--jobs must be in 1..128")
    if platform.system() != "Linux":
        parser.error("the initial QEMU build supports Linux hosts")
    if args.acceleration == "kvm":
        if platform.machine() not in ("x86_64", "amd64"):
            parser.error("the VMBus build requires a Linux/x86-64 build host")
    if args.acceleration == "kvm" or args.api_check:
        if any(getattr(args, name) is None for name in
               ("archive", "archive_header", "installer", "abi_header", "heartbeat", "storage")):
            parser.error("the VMBus build/API check requires all bridge/archive inputs")
    if args.nitro_ebs_patcher and any(getattr(args, name) is None for name in
                                     ("ena_archive", "ena_archive_header", "ena_source", "ena_abi_header", "ena_probe", "gve_source", "gve_probe")):
        parser.error("nitro build requires ENA archive, header and source inputs")
    if bool(args.nitro_ebs_patcher) != bool(args.nitro_ebs_probe):
        parser.error("EBS patcher and probe are both required")
    if args.api_check and args.nitro_ebs_patcher:
        parser.error("EBS probe requires a runnable executable")
    if args.arm64 and (args.acceleration != "tcg" or not args.nitro_ebs_patcher or args.api_check or args.tcg_hyperv):
        parser.error("ARM64 provider bundle requires standalone TCG and Nitro devices")
    if args.api_check and args.checker is None:
        parser.error("--api-check requires --checker")
    if args.tcg_hyperv:
        if args.acceleration != "tcg" or args.api_check:
            parser.error("the CPU bootstrap requires a standalone TCG executable build")
        if any(getattr(args, name) is None for name in (
                "tcg_patcher", "tcg_implementation", "tcg_header", "tcg_fixture", "tcg_probe", "tcg_probe_source")):
            parser.error("TCG bootstrap requires all patch and probe inputs")
    source_archive = args.source.resolve()
    if sha256(source_archive) != SOURCE_SHA256:
        parser.error("QEMU source SHA-256 mismatch")
    output = args.output.absolute()
    cc, cxx, ar = (tool_path(value) for value in (args.cc, args.cxx, args.ar))
    ninja = tool_path("ninja")
    # QEMU's configure creates a venv using this installed Meson; downloads are
    # disabled. The Python/Meson/Ninja and development libraries are host tools.
    run(["python3", "-c", "import mesonbuild"], timeout=10)
    with tempfile.TemporaryDirectory(prefix="pouf-qemu-build-") as temporary:
        work = Path(temporary)
        with tarfile.open(source_archive) as archive:
            archive.extractall(work, filter=source_filter)
        source = work / "qemu-8.2.2"
        if args.nitro_ebs_patcher:
            run(["python3", args.nitro_ebs_patcher.resolve(), source])
            ena_dir = work / "ena"
            ena_dir.mkdir()
            shutil.copyfile(args.ena_archive, ena_dir / "libpouf_ena.a")
            shutil.copyfile(args.ena_archive_header, ena_dir / "libpouf_ena.h")
            shutil.copyfile(args.ena_abi_header, ena_dir / "pouf_ena.h")
            shutil.copyfile(args.ena_source, source / "hw/net/pouf-ena.c")
            shutil.copyfile(args.gve_source, source / "hw/net/pouf-gve.c")
            with (source / "meson_options.txt").open("a") as dest:
                dest.write("\noption('pouf_ena_lib', type: 'string', value: '')\n")
            with (source / "hw/net/meson.build").open("a") as dest:
                dest.write("""
pouf_ena_lib = get_option('pouf_ena_lib')
if pouf_ena_lib != ''
  pouf_ena_dep = declare_dependency(
    compile_args: ['-I' + fs.parent(pouf_ena_lib)],
    link_args: [pouf_ena_lib, '-lpthread', '-ldl', '-lm'])
  system_ss.add(when: 'CONFIG_PCI', if_true: [files('pouf-ena.c', 'pouf-gve.c'), pouf_ena_dep])
endif
""")
        if args.tcg_hyperv:
            run(["python3", args.tcg_patcher.resolve(), source,
                 "--implementation", args.tcg_implementation.resolve(),
                 "--header", args.tcg_header.resolve(), "--fixture", args.tcg_fixture.resolve()])
        build = work / "build"
        build.mkdir()
        flags = [
            "--target-list=x86_64-softmmu" + (",aarch64-softmmu" if args.arm64 else ""),
            "--prefix=/pouf-qemu",
            "--without-default-features",
            "--enable-tcg",
            "--enable-tools",
            "--enable-fdt",
            "--disable-docs",
            "--disable-guest-agent",
            "--disable-download",
            "--cc=" + cc,
            "--cxx=" + cxx,
        ]
        if args.acceleration == "kvm" or args.api_check:
            archive_dir = work / "go"
            archive_dir.mkdir()
            shutil.copyfile(args.archive, archive_dir / "libpouf_vmbus.a")
            shutil.copyfile(args.archive_header, archive_dir / "libpouf_vmbus.h")
            run([
                "python3", args.installer.resolve(), source, archive_dir,
                "--abi-header", args.abi_header.resolve(),
                "--heartbeat-source", args.heartbeat.resolve(),
                "--storage-source", args.storage.resolve(),
            ])
            flags.append("-Dpouf_vmbus_lib=" + str(archive_dir / "libpouf_vmbus.a"))
        if args.nitro_ebs_patcher:
            flags.append("-Dpouf_ena_lib=" + str(ena_dir / "libpouf_ena.a"))
        if args.acceleration == "kvm":
            flags.append("--enable-kvm")
        else:
            flags.append("--disable-kvm")
        # Explicit action environment settings allow an isolated development SDK
        # without hardcoding local paths into the repository.
        for env, option in (("QEMU_EXTRA_CFLAGS", "--extra-cflags="),
                            ("QEMU_EXTRA_LDFLAGS", "--extra-ldflags=")):
            if os.environ.get(env):
                flags.append(option + os.environ[env])
        if args.tcg_hyperv:
            flags.append("-Dpouf_hyperv_tcg=true")
        build_env = dict(os.environ, AR=ar)
        run([source / "configure", *flags], cwd=build, env=build_env)
        if args.api_check:
            output.mkdir(parents=True, exist_ok=True)
            objects = []
            for device in ("heartbeat", "storvsp"):
                object_file = output / ("pouf-" + device + ".o")
                run([
                    "python3", args.checker.resolve(), build, archive_dir, object_file,
                    "--device", device,
                    "--source-directory", source / "hw/hyperv",
                ])
                if not object_file.is_file() or object_file.stat().st_size == 0:
                    raise RuntimeError("API checker did not produce " + object_file.name)
                objects.append(object_file.name)
            manifest = build_manifest(args, cc, ninja, "api_check")
            manifest["objects"] = {name: sha256(output / name) for name in objects}
            manifest["linked_qemu"] = False
            (output / "build-manifest.json").write_text(
                json.dumps(manifest, indent=2) + "\n")
            return
        binaries = ["qemu-system-x86_64", "qemu-img"]
        if args.arm64:
            binaries.append("qemu-system-aarch64")
        run([ninja, "-j", args.jobs] + binaries, cwd=build)
        output.mkdir(parents=True, exist_ok=True)
        (output / "bin").mkdir()
        for name in binaries:
            shutil.copy2(build / name, output / "bin" / name)
        # Package the firmware beside the executable so it does not depend on
        # an installed system QEMU or on the temporary source/build directory.
        firmware = output / "share/qemu"
        shutil.copytree(source / "pc-bios", firmware)
        for compressed in firmware.glob("*.fd.bz2"):
            with bz2.open(compressed, "rb") as src, compressed.with_suffix("").open("wb") as dst:
                shutil.copyfileobj(src, dst)
        for name in ("COPYING", "COPYING.LIB", "LICENSE"):
            shutil.copyfile(source / name, output / name)
        version = smoke_test(output, args.acceleration)
        manifest = build_manifest(args, cc, ninja, "executable")
        manifest["version_output"] = version
        manifest["guest_targets"] = ["x86_64"] + (["aarch64"] if args.arm64 else [])
        if args.arm64:
            manifest["aarch64_version_output"] = smoke_test(output, "tcg", "aarch64")
            arm_devices = subprocess.check_output(
                [output / "bin/qemu-system-aarch64", "-device", "help"], text=True)
            for device in ("pouf-ena-experimental", "pouf-gve-experimental"):
                if f'name "{device}"' not in arm_devices:
                    raise RuntimeError(f"ARM64 executable missing {device}")
        if args.nitro_ebs_patcher:
            manifest["provider_pci_probe_target"] = "x86_64"
            run(["python3", args.nitro_ebs_probe.resolve(), output / "bin/qemu-system-x86_64"])
            devices = subprocess.check_output([output / "bin/qemu-system-x86_64", "-device", "help"], text=True)
            if 'name "pouf-ena-experimental"' not in devices:
                raise RuntimeError("experimental ENA PCI device missing")
            for name in ("ena_archive", "ena_archive_header", "ena_source", "ena_abi_header"):
                manifest[name + "_sha256"] = sha256(getattr(args, name))
            run(["python3", args.ena_probe.resolve(), output / "bin/qemu-system-x86_64"])
            manifest["ena_pci_probe"] = "passed"
            manifest["ena_probe_sha256"] = sha256(args.ena_probe)
            manifest["experimental_ena"] = True
            if 'name "pouf-gve-experimental"' not in devices:
                raise RuntimeError("experimental gVNIC PCI device missing")
            run(["python3", args.gve_probe.resolve(), output / "bin/qemu-system-x86_64"])
            manifest["experimental_gvnic"] = True
            manifest["gvnic_pci_probe"] = "passed"
            manifest["gve_source_sha256"] = sha256(args.gve_source)
            manifest["gve_probe_sha256"] = sha256(args.gve_probe)
            manifest["experimental_ebs_identify"] = True
            manifest["ebs_identify_probe"] = "passed"
            manifest["nitro_ebs_probe_sha256"] = sha256(args.nitro_ebs_probe)
            manifest["nitro_ebs_patcher_sha256"] = sha256(args.nitro_ebs_patcher)
        if args.tcg_hyperv:
            run(["python3", args.tcg_probe.resolve(),
                 "--qemu", output / "bin/qemu-system-x86_64",
                 "--source", args.tcg_probe_source.resolve(),
                 "--output", output / "checks"])
            manifest["tcg_hyperv_cpu_probe"] = "passed"
            manifest["tcg_hyperv_synic_probe"] = "passed"
            manifest["synic"] = True
            devices = subprocess.check_output(
                [output / "bin/qemu-system-x86_64", "-device", "help"], text=True)
            if any('name "' + name + '"' in devices for name in
                   ("vmbus-bridge", "pouf-hv-heartbeat", "pouf-hv-scsi")):
                raise RuntimeError("TCG VMBus devices must remain gated pending acceptance")
            for name in ("tcg_patcher", "tcg_implementation", "tcg_header", "tcg_fixture",
                         "tcg_probe", "tcg_probe_source"):
                manifest[name + "_sha256"] = sha256(getattr(args, name))
        (output / "build-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")


if __name__ == "__main__":
    main()
