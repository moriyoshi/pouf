#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Boot the x86 CPU probe with TCG; this does not test a Linux VMBus driver."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import socket
import time
import subprocess
import tempfile


def tool(name, fallback):
    found = shutil.which(name) or shutil.which(fallback)
    if not found:
        raise RuntimeError(
            f"need {name} (install binutils-x86-64-linux-gnu on ARM hosts)")
    return found


def build_image(source, image):
    assembler = tool("x86_64-linux-gnu-as", "as")
    linker = tool("x86_64-linux-gnu-ld", "ld")
    with tempfile.TemporaryDirectory(prefix="pouf-tcg-probe-") as directory:
        obj = Path(directory) / "probe.o"
        binary = Path(directory) / "probe.bin"
        subprocess.run([assembler, "--32", source, "-o", obj], check=True)
        subprocess.run([linker, "-m", "elf_i386", "-Ttext", "0x7c00",
                        "--oformat", "binary", "-o", binary, obj], check=True)
        data = binary.read_bytes()
        if len(data) != 8192 or data[510:512] != b"\x55\xaa":
            raise RuntimeError("invalid CPU probe boot image")
        image.write_bytes(data + bytes(1440 * 1024 - len(data)))


def run_probe(qemu, image, enabled):
    result = subprocess.run([
        qemu, "-machine", "q35,accel=tcg", "-cpu",
        "max,x-pouf-hyperv-tcg=" + ("on" if enabled else "off"),
        "-m", "64", "-smp", "1", "-no-reboot",
        "-nodefaults", "-display", "none", "-serial", "none", "-monitor", "none",
        "-debugcon", "stdio", "-device", "pouf-hv-synic-test", "-device", "isa-debug-exit,iobase=0xf4,iosize=4",
        "-drive", "file=" + str(image) + ",if=ide,format=raw",
    ], capture_output=True, text=True, timeout=30)
    marker = "POUF_HV_TCG_CPU_PASS" if enabled else "POUF_HV_TCG_CPU_ABSENT"
    expected = 33 if enabled else 37
    if result.returncode != expected or marker not in result.stdout:
        raise RuntimeError(
            f"TCG CPU probe enabled={enabled}: exit {result.returncode}, "
            f"stdout={result.stdout!r}, stderr={result.stderr!r}")
    if enabled and "POUF_HV_TCG_SYNIC_PASS" not in result.stdout:
        raise RuntimeError("TCG probe did not exercise the SynIC")
    return result.stdout.strip()


def validate_rejections(qemu, directory):
    for extra, expected in [
        (["-smp", "2"], "one vCPU"),
        (["-smp", "1,maxcpus=2"], "one vCPU"),
        (["-cpu", "max,x-pouf-hyperv-tcg=on,hv-synic=on"], "does not accept hv-*"),
    ]:
        result = subprocess.run([
            qemu, "-machine", "q35,accel=tcg", "-cpu", "max,x-pouf-hyperv-tcg=on",
            "-nodefaults", "-display", "none", "-S", *extra,
        ], capture_output=True, text=True, timeout=10)
        if result.returncode == 0 or expected not in result.stderr:
            raise RuntimeError("TCG CPU configuration rejection failed: " + result.stderr)
    commands = [
        {"execute": "qmp_capabilities"},
        {"execute": "migrate", "arguments": {"uri": "unix:" + str(directory / "absent.sock")}},
        {"execute": "quit"},
    ]
    result = subprocess.run([
        qemu, "-machine", "q35,accel=tcg", "-cpu", "max,x-pouf-hyperv-tcg=on",
        "-nodefaults", "-display", "none", "-S", "-qmp", "stdio",
    ], input="".join(json.dumps(c) + "\n" for c in commands),
        capture_output=True, text=True, timeout=10, check=True)
    replies = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
    if not any("Pouf Hyper-V TCG bootstrap is not migratable" in
               reply.get("error", {}).get("desc", "") for reply in replies):
        raise RuntimeError("CPU bootstrap migration was not blocked: " + result.stdout)



def validate_reset(qemu, image, output):
    data = bytearray(image.read_bytes())
    data[504] = 1
    reset_image = output / "tcg-cpu-reset-probe.img"
    reset_image.write_bytes(data)
    debug = output / "tcg-cpu-reset.log"
    debug.unlink(missing_ok=True)
    marker = "POUF_HV_TCG_CPU_RESET_READY"
    with tempfile.TemporaryDirectory(prefix="pouf-tcg-reset-") as directory:
        endpoint = Path(directory) / "qmp.sock"
        proc = subprocess.Popen([
            qemu, "-machine", "q35,accel=tcg", "-cpu", "max,x-pouf-hyperv-tcg=on",
            "-m", "64", "-smp", "1", "-nodefaults",
            "-display", "none", "-serial", "none", "-monitor", "none",
            "-debugcon", "file:" + str(debug), "-device", "pouf-hv-synic-test",
            "-qmp", "unix:" + str(endpoint) + ",server=on,wait=off",
            "-drive", "file=" + str(reset_image) + ",if=ide,format=raw",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        client = None
        try:
            deadline = time.monotonic() + 30

            def wait_marker(count):
                while time.monotonic() < deadline:
                    text = debug.read_text() if debug.exists() else ""
                    if "CPU_FAIL" in text or proc.poll() is not None:
                        raise RuntimeError("CPU reset probe failed: " + text)
                    if text.count(marker) >= count:
                        return
                    time.sleep(0.01)
                raise RuntimeError("timed out waiting for CPU reset probe")

            wait_marker(1)
            client = socket.socket(socket.AF_UNIX)
            client.settimeout(5)
            client.connect(str(endpoint))
            stream = client.makefile("rwb")
            greeting = json.loads(stream.readline())
            if "QMP" not in greeting:
                raise RuntimeError("missing QMP greeting")

            def command(name):
                stream.write((json.dumps({"execute": name, "id": name}) + "\n").encode())
                stream.flush()
                while True:
                    reply = json.loads(stream.readline())
                    if reply.get("id") == name:
                        if "error" in reply:
                            raise RuntimeError("QMP reset probe: " + str(reply))
                        return

            command("qmp_capabilities")
            command("system_reset")
            wait_marker(2)
            reset_text = debug.read_text()
            if (reset_text.count("POUF_HV_TCG_SYNIC_PENDING") != 2 or
                    reset_text.count("POUF_HV_TCG_SYNIC_PASS") != 2):
                raise RuntimeError("missing pending-message reset evidence: " + reset_text)
            command("quit")
            if proc.wait(timeout=5) != 0:
                raise RuntimeError("QEMU reset probe exited abnormally")
            stream.close()
        finally:
            if client:
                client.close()
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
            if proc.stderr:
                proc.stderr.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu", required=True, type=Path)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    qemu = args.qemu.resolve()
    args.output.mkdir(parents=True, exist_ok=True)
    report = args.output / "tcg-cpu-probe.json"
    report.unlink(missing_ok=True)
    image = args.output / "tcg-cpu-probe.img"
    build_image(args.source.resolve(), image)
    result = {
        "scope": "tcg-hyperv-synic",
        "enabled": run_probe(qemu, image, True),
        "disabled": run_probe(qemu, image, False),
        "image_sha256": hashlib.sha256(image.read_bytes()).hexdigest(),
        "linux_driver_acceptance": False,
        "synic": True,
        "vmbus": False,
    }
    validate_rejections(qemu, args.output)
    validate_reset(qemu, image, args.output)
    result["cpu_reset"] = "passed"
    result["synic_reset_with_pending_message"] = "passed"
    result["configuration_and_migration_rejection"] = True
    temporary = args.output / "tcg-cpu-probe.json.tmp"
    temporary.write_text(json.dumps(result, indent=2) + "\n")
    temporary.replace(report)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
