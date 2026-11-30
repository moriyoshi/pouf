#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise a test-only Nitro-like BIOS handoff on a QEMU TCG guest."""
import argparse
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
import time


def tool(name):
    path = shutil.which('x86_64-linux-gnu-' + name) or shutil.which(name)
    if not path:
        raise RuntimeError('missing x86 GNU ' + name)
    return path


def build(source, root, name, assembler_args=()):
    obj, elf, binary = (root / (name + ext) for ext in ('.o', '.elf', '.bin'))
    subprocess.run([tool('as'), '--32', *assembler_args, '-o', obj, source], check=True)
    subprocess.run([tool('ld'), '-m', 'elf_i386', '-Ttext', '0x7c00', '-o', elf, obj], check=True)
    subprocess.run([tool('objcopy'), '-O', 'binary', elf, binary], check=True)
    return elf, binary.read_bytes()


def handoff_image(source, root, keep_lint0=False):
    flags = ['--defsym', 'pouf_keep_lint0=1'] if keep_lint0 else []
    elf, code = build(source / 'nitro-bios-handoff.S', root, 'handoff', flags)
    if len(code) > 512:
        raise RuntimeError('oversized handoff trampoline')
    text = subprocess.check_output([tool('nm'), '-n', elf], text=True)
    symbols = {fields[-1]: int(fields[0], 16) for line in text.splitlines()
               if len(fields := line.split()) >= 3}
    return code, symbols


class Remote:
    def __init__(self, sock):
        self.sock = sock

    def packet(self):
        while True:
            byte = self.sock.recv(1)
            if not byte:
                raise EOFError('QEMU debugger disconnected')
            if byte == b'$':
                break
        data = bytearray()
        while True:
            byte = self.sock.recv(1)
            if not byte:
                raise EOFError('QEMU debugger disconnected')
            if byte == b'#':
                break
            data.extend(byte)
        checksum = bytearray()
        while len(checksum) < 2:
            part = self.sock.recv(2 - len(checksum))
            if not part:
                raise EOFError('QEMU debugger disconnected')
            checksum.extend(part)
        if int(checksum, 16) != sum(data) % 256:
            raise RuntimeError('invalid debugger packet checksum')
        self.sock.sendall(b'+')
        return data.decode('ascii')

    def request(self, command, response=True):
        data = command.encode('ascii')
        self.sock.sendall(b'$' + data + b'#' + f'{sum(data) % 256:02x}'.encode())
        if self.sock.recv(1) != b'+':
            raise RuntimeError('debugger did not acknowledge command')
        if not response:
            return None
        result = self.packet()
        if result.startswith('E'):
            raise RuntimeError(f'debugger rejected {command.split(",")[0]}: {result}')
        return result

    def monitor_registers(self):
        self.request('qRcmd,' + b'info registers'.hex(), response=False)
        output = bytearray()
        while True:
            packet = self.packet()
            if packet == 'OK':
                break
            if not packet.startswith('O'):
                raise RuntimeError('unexpected monitor response: ' + packet)
            output.extend(bytes.fromhex(packet[1:]))
        # GDB's register packet omits segment caches and descriptor table state.
        lines = output.decode().splitlines()
        result = [line for line in lines if re.match(
            r'^(?:CS|DS|ES|FS|GS|SS|GDT|IDT|CR0|EFER)\s*=', line)]
        if len(result) < 10:
            raise RuntimeError('incomplete monitor register state')
        return result


def apply_handoff(remote, trampoline, symbols, keep_lint0=False):
    """Run the test trampoline, rejecting unexpected guest CPU state."""
    done = symbols['trampoline_done']
    remote.request('qSupported:multiprocess+')
    if remote.request('Z1,7c00,1') != 'OK':
        raise RuntimeError('cannot set boot-sector breakpoint')
    stop = remote.request('c')
    if not stop.startswith('T05') or 'thread:p01.01;' not in stop:
        raise RuntimeError('unexpected boot breakpoint: ' + stop)
    registers = remote.request('g')
    # Only restore the registers modified by our trampoline. Restoring
    # the whole GDB packet also changes state the trampoline never uses.
    saved = {i: remote.request(f'p{i:x}') for i in (0, 2, 3, 6, 16, 17, 18, 20)}
    if int.from_bytes(bytes.fromhex(saved[16]), 'little') != 0x7c00 or int.from_bytes(bytes.fromhex(saved[18]), 'little') != 0:
        raise RuntimeError('unsupported boot entry address')
    hidden = remote.monitor_registers()
    if not any(line.startswith('CR0=00000010 ') for line in hidden):
        raise RuntimeError('unsupported initial CPU mode')
    original = remote.request('m7c00,200')
    if len(original) != 1024:
        raise RuntimeError('could not save boot memory')
    if remote.request(f'M7c00,{len(trampoline):x}:' + trampoline.hex()) != 'OK':
        raise RuntimeError('could not install test trampoline')
    remote.request('z1,7c00,1')
    remote.request(f'Z1,{done:x},1')
    stop = remote.request('c')
    if not stop.startswith('T05') or 'thread:p01.01;' not in stop:
        raise RuntimeError('unexpected trampoline stop: ' + stop)
    rip = int.from_bytes(bytes.fromhex(remote.request('p10')), 'little')
    if rip != done:
        raise RuntimeError(f'trampoline failed at {rip:#x}')
    remote.request(f'z1,{done:x},1')
    svr = int.from_bytes(bytes.fromhex(remote.request(f"m{symbols['handoff_svr']:x},4")), 'little')
    lint1 = int.from_bytes(bytes.fromhex(remote.request(f"m{symbols['handoff_lint1']:x},4")), 'little')
    lint0_before = int.from_bytes(bytes.fromhex(remote.request(f"m{symbols['handoff_lint0_before']:x},4")), 'little')
    lint0_after = int.from_bytes(bytes.fromhex(remote.request(f"m{symbols['handoff_lint0_after']:x},4")), 'little')
    expected_lint0 = lint0_before if keep_lint0 else lint0_before | 0x10000
    if svr != 0xff or not lint1 & 0x10000 or lint0_after != expected_lint0:
        raise RuntimeError(f'unexpected LAPIC handoff: SVR={svr:#x}, LINT0={lint0_after:#x}, LINT1={lint1:#x}')
    if keep_lint0 and lint0_before & 0x10000:
        raise RuntimeError('LINT0 was already masked; diagnostic cannot distinguish the modes')
    if remote.request('M7c00,200:' + original) != 'OK':
        raise RuntimeError('could not restore boot memory')
    for index, value in saved.items():
        if index == 18:
            continue
        if remote.request(f'P{index:x}={value}') != 'OK':
            raise RuntimeError('could not restore boot register')
    if remote.request('g') != registers or remote.request('m7c00,200') != original:
        raise RuntimeError('boot register or memory restoration mismatch')
    after = remote.monitor_registers()
    if after != hidden:
        raise RuntimeError(f'hidden CPU state changed: before={hidden!r} after={after!r}')
    return lint0_before, lint0_after


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('qemu', help='x86_64 QEMU system executable')
    args = parser.parse_args()
    qemu = shutil.which(args.qemu) if not os.path.dirname(args.qemu) else os.path.abspath(args.qemu)
    if not qemu:
        parser.error('QEMU executable not found')
    source = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix='pouf-nitro-handoff-') as directory:
        root = Path(directory)
        _, probe = build(source / 'nitro-lapic-probe.S', root, 'probe')
        trampoline, symbols = handoff_image(source, root)
        if len(probe) != 512 or probe[-2:] != b'\x55\xaa':
            raise RuntimeError('invalid probe boot sector')
        disk = root / 'disk.img'
        disk.write_bytes(probe + bytes(1024 * 1024 - len(probe)))
        path = str(root / 'gdb.sock')
        process = subprocess.Popen([qemu, '-machine', 'q35,accel=tcg', '-cpu', 'max', '-smp', '2',
            '-m', '128', '-nodefaults', '-display', 'none', '-monitor', 'none', '-serial', 'none',
            '-debugcon', 'stdio', '-no-reboot', '-device', 'isa-debug-exit,iobase=0xf4,iosize=4',
            '-drive', f'file={disk},format=raw,if=ide', '-S', '-gdb',
            f'unix:{path},server=on,wait=off'], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(30)
        try:
            deadline = time.monotonic() + 10
            while True:
                try:
                    sock.connect(path)
                    break
                except (FileNotFoundError, ConnectionRefusedError):
                    if process.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError('QEMU debugger did not start')
                    time.sleep(.05)
            remote = Remote(sock)
            apply_handoff(remote, trampoline, symbols)
            remote.request('c', response=False)
            stdout, stderr = process.communicate(timeout=30)
            if process.returncode != 33:
                raise RuntimeError(f'guest failed ({process.returncode}): {stdout!r} {stderr!r}')
            values = dict(line.split('=', 1) for line in stdout.decode().splitlines())
            expected = {'svr': 0xff, 'svr_disabled': 0xff, 'svr_enabled': 0x1ff}
            if (any(int(values[key], 16) != value for key, value in expected.items()) or
                    int(values['lint_after_disable'], 16) & 0x10000 == 0 or
                    int(values['lint_enabled'], 16) & 0x10700 != 0x400):
                raise RuntimeError('unexpected LAPIC probe result: ' + repr(values))
            print('Restored boot registers, segment caches, descriptor tables and memory.')
            print(stdout.decode(), end='')
        finally:
            sock.close()
            if process.poll() is None:
                process.kill()
                process.wait()


if __name__ == '__main__':
    main()
