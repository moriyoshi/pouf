#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Measure the x86 BSP LAPIC SVR at UEFI entry and ExitBootServices."""
import argparse
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import socket
import subprocess
import tempfile
import time


def tool(cross, native):
    result = shutil.which(cross) or shutil.which(native)
    if not result:
        raise RuntimeError(f"missing {cross} or {native}")
    return result


def reset_probe(command, qmp_path, root):
    """Wait for one completed probe, reset the same VM, then wait for another."""
    marker = b"exit_boot_services=ok\n"
    deadline = time.monotonic() + 180
    qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    stderr_path = root / "qemu.stderr"
    with stderr_path.open("wb") as stderr:
        proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=stderr)
        selector = selectors.DefaultSelector()
        selector.register(proc.stdout, selectors.EVENT_READ)
        output = bytearray()
        try:
            while True:
                try:
                    qmp.connect(str(qmp_path))
                    break
                except (FileNotFoundError, ConnectionRefusedError):
                    if proc.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("QMP socket did not become ready")
                    time.sleep(0.05)
            qmp.settimeout(10)
            stream = qmp.makefile("rwb", buffering=0)
            greeting = json.loads(stream.readline())
            if "QMP" not in greeting:
                raise RuntimeError(f"invalid QMP greeting: {greeting}")

            def execute(name):
                stream.write((json.dumps({"execute": name}) + "\n").encode())
                while True:
                    response = json.loads(stream.readline())
                    if "error" in response:
                        raise RuntimeError(f"QMP {name}: {response['error']}")
                    if "return" in response:
                        return

            execute("qmp_capabilities")

            def wait_for(count):
                while output.count(marker) < count:
                    if proc.poll() is not None:
                        raise RuntimeError(f"QEMU exited before probe {count}: {output!r}")
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise RuntimeError(f"probe {count} timed out: {output!r}")
                    events = selector.select(min(remaining, 1))
                    if events:
                        chunk = os.read(proc.stdout.fileno(), 4096)
                        if not chunk:
                            raise RuntimeError(f"QEMU closed probe output: {output!r}")
                        output.extend(chunk)
                        if len(output) > 65536:
                            raise RuntimeError("probe output exceeded limit")

            wait_for(1)
            execute("system_reset")
            wait_for(2)
            first, second, _ = bytes(output).split(marker, 2)
            return [(first + marker).decode("ascii"), (second + marker).decode("ascii")]
        finally:
            selector.close()
            qmp.close()
            if proc.poll() is None:
                proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            proc.stdout.close()


def parse_result(output, args):
    if args.chainloader and output.count("pouf_nitro_exit_ok\n") != 1:
        raise RuntimeError(f"missing or duplicate chainloader handoff marker: {output!r}")
    values = {}
    keys = {"entry_svr", "exit_svr", "exit_lint0", "exit_lint1", "exit_apic_version",
            "exit_lvt_timer", "exit_lvt_thermal", "exit_lvt_performance", "exit_lvt_error", "exit_lvt_cmci", "svr_disabled", "svr_enabled",
            "lint_after_disable", "lint_disabled", "lint_enabled",
            "disabled_ap_started", "disabled_ap_svr", "disabled_ap_id", "disabled_icr", "disabled_esr",
            "enabled_ap_started", "enabled_ap_svr", "enabled_ap_id", "enabled_icr", "enabled_esr",
            "enabled_fixed_received", "disabled_fixed_received", "reenabled_fixed_received",
            "enabled_sender_icr", "enabled_sender_esr", "disabled_sender_icr", "disabled_sender_esr",
            "enabled_nmi_received", "disabled_nmi_received", "reenabled_nmi_received",
            "nmi_enabled_sender_icr", "nmi_enabled_sender_esr", "nmi_disabled_sender_icr", "nmi_disabled_sender_esr"}
    if args.chain_fresh_icr:
        keys.update(("forwarded_icr", "later_disabled_icr"))
    for key, value in re.findall(r"(?m)^([a-z0-9_]+)=([0-9a-f]{8})$", output):
        if key not in keys:
            raise RuntimeError(f"unexpected {key} in {output!r}")
        if key in values:
            raise RuntimeError(f"duplicate {key} in {output!r}")
        values[key] = int(value, 16)
    if set(values) != keys or "exit_boot_services=ok\n" not in output:
        raise RuntimeError(f"unexpected probe output: {output!r}")
    if (values["svr_disabled"] != (values["exit_svr"] & ~0x100) or
            values["svr_enabled"] != (values["exit_svr"] | 0x100) or
            values["lint_enabled"] & 0x10700 != 0x400):
        raise RuntimeError(f"APIC control checks failed: {values}")
    if (values["disabled_ap_started"] not in (0, 1) or values["enabled_ap_started"] != 1 or
            values["enabled_ap_id"] != 1 or values["enabled_esr"] != 0 or
            (values["disabled_ap_started"] == 1 and values["disabled_ap_id"] != 1)):
        raise RuntimeError(f"AP startup control checks failed: {values}")
    if (values["enabled_fixed_received"] != 1 or values["enabled_sender_esr"] != 0 or
            values["disabled_fixed_received"] not in (0, 1) or
            values["reenabled_fixed_received"] not in (0, 1)):
        raise RuntimeError(f"fixed interrupt control checks failed: {values}")
    if (values["enabled_nmi_received"] != 1 or values["nmi_enabled_sender_esr"] != 0 or
            values["disabled_nmi_received"] not in (0, 1) or
            values["reenabled_nmi_received"] not in (0, 1)):
        raise RuntimeError(f"NMI IPI control checks failed: {values}")
    if args.expect_disabled_start is not None and values["disabled_ap_started"] != args.expect_disabled_start:
        raise RuntimeError(f"disabled AP marker {values['disabled_ap_started']}, expected {args.expect_disabled_start}")
    if args.expect_matching_icr and (values["disabled_icr"] != values["enabled_icr"] or values["disabled_esr"] != 0):
        raise RuntimeError(f"disabled ICR readback or ESR does not match: {values}")
    if args.chain_fresh_icr and (values["forwarded_icr"] == values["disabled_icr"] or
                                 values["later_disabled_icr"] != values["forwarded_icr"]):
        raise RuntimeError(f"stale disabled ICR readback: {values}")
    for key, expected in (("disabled_fixed_received", args.expect_disabled_fixed),
                          ("reenabled_fixed_received", args.expect_reenabled_fixed),
                          ("disabled_nmi_received", args.expect_disabled_nmi),
                          ("reenabled_nmi_received", args.expect_reenabled_nmi)):
        if expected is not None and values[key] != expected:
            raise RuntimeError(f"{key} {values[key]}, expected {expected}")
    for key, expected in (("entry_svr", args.expect_entry), ("exit_svr", args.expect_exit)):
        if expected is not None and values[key] != expected:
            raise RuntimeError(f"{key} {values[key]:#x}, expected {expected:#x}")
    if args.expect_handoff_masked:
        maximum = (values["exit_apic_version"] >> 16) & 0xff
        for minimum, key in enumerate(("exit_lvt_timer", "exit_lint0", "exit_lint1", "exit_lvt_error",
                                       "exit_lvt_performance", "exit_lvt_thermal", "exit_lvt_cmci")):
            if maximum >= minimum and values[key] & 0x10000 == 0:
                raise RuntimeError(f"{key} not masked at handoff: {values}")
    if args.expect_disabled_lint_masked and values["lint_disabled"] & 0x10000 == 0:
        raise RuntimeError(f"disabled LINT write was not kept masked: {values}")
    return {key: f"0x{value:08x}" for key, value in values.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("qemu", help="x86_64 QEMU system executable")
    parser.add_argument("--code", required=True, help="x86-64 UEFI firmware code image")
    parser.add_argument("--vars", required=True, help="matching UEFI variable-store template")
    parser.add_argument("--expect-entry", type=lambda s: int(s, 0))
    parser.add_argument("--expect-exit", type=lambda s: int(s, 0))
    parser.add_argument("--expect-handoff-masked", action="store_true")
    parser.add_argument("--expect-disabled-lint-masked", action="store_true")
    parser.add_argument("--expect-disabled-start", type=int, choices=(0, 1))
    parser.add_argument("--expect-matching-icr", action="store_true")
    parser.add_argument("--expect-disabled-fixed", type=int, choices=(0, 1))
    parser.add_argument("--expect-reenabled-fixed", type=int, choices=(0, 1))
    parser.add_argument("--expect-disabled-nmi", type=int, choices=(0, 1))
    parser.add_argument("--expect-reenabled-nmi", type=int, choices=(0, 1))
    parser.add_argument("--verify-reset", action="store_true", help="repeat the probe after QMP system reset")
    parser.add_argument("--handoff-hook", action="store_true", help="install the experimental ExitBootServices wrapper")
    parser.add_argument("--chainloader", action="store_true", help="boot the probe through a separate experimental Nitro chainloader")
    parser.add_argument("--chainloader-return", action="store_true", help="check cleanup when a child returns to the chainloader")
    parser.add_argument("--expect-chain-interceptor", action="store_true", help="require the bounded chainloader IPI/LVT interceptor")
    parser.add_argument("--chain-moffs", action="store_true", help="use direct-offset MOV for the chain interceptor fixture")
    parser.add_argument("--chain-fresh-icr", action="store_true", help="check readback after a forwarded ICR write")
    args = parser.parse_args()
    if args.chainloader_return:
        args.chainloader = True
        if args.verify_reset:
            parser.error("--chainloader-return cannot be combined with --verify-reset")
    if args.chainloader and args.handoff_hook:
        parser.error("--chainloader already installs the handoff wrapper")
    if args.chain_fresh_icr and not args.expect_chain_interceptor:
        parser.error("--chain-fresh-icr requires --expect-chain-interceptor")
    if args.chain_moffs and not args.expect_chain_interceptor:
        parser.error("--chain-moffs requires --expect-chain-interceptor")
    if args.expect_chain_interceptor and (not args.chainloader or args.verify_reset or args.chainloader_return):
        parser.error("--expect-chain-interceptor requires a non-reset chainloader probe")
    qemu = shutil.which(args.qemu) if not os.path.dirname(args.qemu) else os.path.abspath(args.qemu)
    if not qemu:
        parser.error("QEMU executable not found")
    code, template = Path(args.code).resolve(strict=True), Path(args.vars).resolve(strict=True)
    source = Path(__file__).with_name("nitro-uefi-lapic.S").resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="pouf-uefi-lapic-") as directory:
        root = Path(directory)
        binary, disk = root / "BOOTX64.EFI", root / "disk.img"
        variables = root / "vars.fd"
        shutil.copyfile(template, variables)
        assembler = [tool("x86_64-linux-gnu-as", "as"), "--64"]
        if args.verify_reset:
            assembler += ["--defsym", "pouf_reset_hold=1"]
        if args.handoff_hook:
            assembler += ["--defsym", "pouf_handoff_hook=1"]
        if args.chainloader and not args.chainloader_return:
            assembler += ["--defsym", "pouf_chain_probe=1"]
        if args.chain_moffs:
            assembler += ["--defsym", "pouf_moffs_probe=1"]
        if args.chain_fresh_icr:
            assembler += ["--defsym", "pouf_fresh_icr_probe=1"]
        # Resolve ELF PC-relative relocations first; translating unresolved ELF
        # relocations directly into COFF changes their semantics. The probe is
        # position-independent. A separate absolute pointer makes the PE image
        # relocatable by firmware without changing the probe's relative layout.
        def build_image(name, program, with_hook):
            obj, flat = root / f"{name}.o", root / f"{name}.bin"
            wrapper, wrapper_obj, coff = root / f"{name}-wrapper.S", root / f"{name}-wrapper.o", root / f"{name}-coff.o"
            target = root / f"{name}.efi"
            subprocess.run(assembler + ["-o", obj, program], check=True)
            objects = [obj]
            if with_hook:
                hook = root / f"{name}-hook.o"
                subprocess.run(assembler + ["-o", hook, source.with_name("nitro-uefi-handoff.S")], check=True)
                objects.append(hook)
            subprocess.run([tool("x86_64-linux-gnu-ld", "ld"), "-m", "elf_x86_64", "-Ttext", "0",
                            "--oformat", "binary", "-e", "efi_main", "-o", flat, *objects], check=True)
            flat_escaped = str(flat).replace("\\", "\\\\").replace('"', '\\"')
            wrapper.write_text(f'.section .pouf,"awx"\n.global efi_main\nefi_main:\n.incbin "{flat_escaped}"\n'
                               '.section .data,"aw"\n.quad efi_main\n', encoding="ascii")
            subprocess.run([tool("x86_64-linux-gnu-as", "as"), "--64", "-o", wrapper_obj, wrapper], check=True)
            subprocess.run([tool("x86_64-linux-gnu-objcopy", "objcopy"), "-O", "pe-x86-64", wrapper_obj, coff], check=True)
            subprocess.run([tool("x86_64-linux-gnu-ld", "ld"), "-mi386pep", "--subsystem", "10",
                            "-e", "efi_main", "-o", target, coff], check=True)
            return target

        program = source.with_name("nitro-uefi-return.S") if args.chainloader_return else source
        probe = build_image("probe", program, args.handoff_hook)
        if args.chainloader:
            configured_chain = os.environ.get("POUF_TEST_NITRO_CHAIN_BINARY")
            if configured_chain:
                chain = Path(configured_chain)
            else:
                chain = root / "chain.efi"
                subprocess.run(["python3", source.with_name("build-nitro-uefi-chain.py"), "--trace", chain], check=True)
        else:
            chain = probe
        with disk.open("wb") as image:
            image.truncate(32 * 1024 * 1024)
        subprocess.run(["mkfs.vfat", "-F", "16", str(disk)], check=True, capture_output=True)
        subprocess.run(["mmd", "-i", str(disk), "::/EFI", "::/EFI/BOOT"], check=True)
        subprocess.run(["mcopy", "-i", str(disk), str(chain), "::/EFI/BOOT/BOOTX64.EFI"], check=True)
        if args.chainloader:
            backup = "::/EFI/BOOT/POUFORG.EFI"
            if os.environ.get("POUF_TEST_NITRO_VENDOR_CHILD") == "1":
                subprocess.run(["mmd", "-i", str(disk), "::/EFI/vendor"], check=True)
                backup = "::/EFI/vendor/POUFORG.EFI"
            subprocess.run(["mcopy", "-i", str(disk), str(probe), backup], check=True)
        escape = lambda path: str(path).replace(",", ",,")
        command = [qemu, "-machine", "q35,accel=tcg", "-cpu", "max", "-smp", "2", "-m", "256",
             "-nodefaults", "-display", "none", "-monitor", "none", "-serial", "none",
             "-debugcon", "stdio", "-no-reboot", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
             "-drive", f"if=pflash,format=raw,readonly=on,file={escape(code)}",
             "-drive", f"if=pflash,format=raw,file={escape(variables)}",
             "-drive", f"file={escape(disk)},format=raw,if=ide"]
        if args.chainloader_return:
            proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            selector = selectors.DefaultSelector()
            selector.register(proc.stdout, selectors.EVENT_READ)
            output = bytearray()
            deadline = time.monotonic() + 90
            try:
                while b"pouf_nitro_uninstalled\n" not in output:
                    if proc.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError(f"child return did not restore the hook: {output!r}")
                    if selector.select(1):
                        output.extend(os.read(proc.stdout.fileno(), 4096))
                        if len(output) > 65536:
                            raise RuntimeError("child-return output exceeded limit")
                if b"pouf_nitro_exit_ok\n" in output:
                    raise RuntimeError(f"unexpected ExitBootServices: {output!r}")
                print("chainloader_return=ok")
            finally:
                selector.close()
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                proc.stdout.close()
                proc.stderr.close()
            return
        if args.verify_reset:
            command.remove("-no-reboot")
            qmp_path = root / "qmp.sock"
            output = reset_probe(command + ["-qmp", f"unix:{qmp_path},server=on,wait=off"], qmp_path, root)
            print(json.dumps({"initial": parse_result(output[0], args), "after_reset": parse_result(output[1], args)}, indent=2))
            return
        result = subprocess.run(command, capture_output=True, text=True, timeout=90)
        if result.returncode != 33:
            raise RuntimeError(f"guest probe failed ({result.returncode}): {result.stdout} {result.stderr}")
        if args.expect_chain_interceptor:
            for evidence in ("pouf Nitro chain handoff interceptor activated",
                             "pouf Nitro disabled-BSP INIT/SIPI suppressed",
                             "pouf Nitro disabled-BSP ICR readback supplied",
                             "pouf Nitro disabled-BSP LVT mask retained"):
                if evidence not in result.stderr:
                    raise RuntimeError(f"missing {evidence}: {result.stderr}")
            if "pouf Nitro interceptor site limit or allocation failure" in result.stderr:
                raise RuntimeError("Nitro interceptor coverage limit reached")
        print(json.dumps(parse_result(result.stdout, args), indent=2))


if __name__ == "__main__":
    main()
