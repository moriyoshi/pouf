#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Test BIOS timer delivery with the experimental Nitro handoff and LINT0 control."""
import argparse
import importlib.util
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('qemu', help='x86_64 QEMU system executable')
    args = parser.parse_args()
    qemu = shutil.which(args.qemu) if not os.path.dirname(args.qemu) else os.path.abspath(args.qemu)
    if not qemu:
        parser.error('QEMU executable not found')
    source = Path(__file__).resolve().parent
    spec = importlib.util.spec_from_file_location('handoff', source / 'test-nitro-bios-handoff.py')
    handoff = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(handoff)
    with tempfile.TemporaryDirectory(prefix='pouf-nitro-irq-') as directory:
        root = Path(directory)
        _, probe = handoff.build(source / 'nitro-bios-irq-probe.S', root, 'probe')
        if len(probe) != 512 or probe[-2:] != b'\x55\xaa':
            raise RuntimeError('invalid boot probe')
        disk = root / 'disk.img'
        disk.write_bytes(probe + bytes(1024 * 1024 - len(probe)))
        for mode, expected in (('baseline', b'1\n'), ('masked', b'0\n'), ('keep-lint0', b'1\n')):
            path = str(root / 'gdb.sock')
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            cmd = [qemu, '-machine', 'q35,accel=tcg', '-cpu', 'max', '-smp', '2', '-m', '128',
                   '-nodefaults', '-display', 'none', '-monitor', 'none', '-serial', 'none',
                   '-debugcon', 'stdio', '-no-reboot', '-icount', 'shift=4,align=off,sleep=off',
                   '-device', 'isa-debug-exit,iobase=0xf4,iosize=4',
                   '-drive', f'file={disk},format=raw,if=ide']
            if mode != 'baseline':
                keep = mode == 'keep-lint0'
                code, symbols = handoff.handoff_image(source, root, keep)
                cmd += ['-S', '-gdb', f'unix:{path},server=on,wait=off']
            process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                if mode != 'baseline':
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                        sock.settimeout(30)
                        deadline = time.monotonic() + 10
                        while True:
                            try:
                                sock.connect(path)
                                break
                            except (FileNotFoundError, ConnectionRefusedError):
                                if process.poll() is not None or time.monotonic() >= deadline:
                                    raise RuntimeError('QEMU debugger did not start')
                                time.sleep(.05)
                        remote = handoff.Remote(sock)
                        before, after = handoff.apply_handoff(remote, code, symbols, keep)
                        remote.request('c', response=False)
                    print(f'{mode}: LINT0 before={before:#x} after={after:#x}', flush=True)
                stdout, stderr = process.communicate(timeout=30)
                if process.returncode != 33 or stdout != expected:
                    raise RuntimeError(f'{mode}: guest returned {process.returncode}, stdout={stdout!r}, stderr={stderr!r}')
                result = 'advanced' if stdout == b'1\n' else 'stalled'
                print(f'{mode}: BIOS timer {result}')
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()


if __name__ == '__main__':
    main()
