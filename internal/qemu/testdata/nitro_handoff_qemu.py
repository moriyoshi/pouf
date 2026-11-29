#!/usr/bin/env python3
"""Test-only QEMU wrapper for the experimental BIOS LAPIC handoff."""
import importlib.util
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time

binary = os.environ['POUF_BOOT_NITRO_QEMU']
args = sys.argv[1:]
if '-qmp' not in args:
    os.execv(binary, [binary, *args])
if any(arg in args for arg in ('-S', '-gdb', '-s')):
    raise SystemExit('debugger already configured')
source = Path(__file__).resolve().parents[3] / 'contrib/qemu/test-nitro-bios-handoff.py'
spec = importlib.util.spec_from_file_location('nitro_handoff', source)
handoff = importlib.util.module_from_spec(spec)
spec.loader.exec_module(handoff)
with tempfile.TemporaryDirectory(prefix='pouf-nitro-boot-') as directory:
    root = Path(directory)
    keep_lint0 = os.environ.get('POUF_BOOT_NITRO_KEEP_LINT0') == '1'
    code, symbols = handoff.handoff_image(source.parent, root, keep_lint0)
    path = str(root / 'gdb.sock')
    process = subprocess.Popen([binary, *args, '-S', '-gdb', f'unix:{path},server=on,wait=off'])
    def forward(signum, _frame):
        if process.poll() is None:
            process.send_signal(signum)
    signal.signal(signal.SIGTERM, forward)
    signal.signal(signal.SIGINT, forward)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(120)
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
        remote = handoff.Remote(sock)
        before, after = handoff.apply_handoff(remote, code, symbols, keep_lint0)
        print(f'pouf-test: LINT0 before={before:#x} after={after:#x}', file=sys.stderr, flush=True)
        remote.request('c', response=False)
        print('pouf-test: Nitro BIOS handoff applied and state restored', file=sys.stderr, flush=True)
        sock.close()
        result = process.wait()
        sys.exit(128 - result if result < 0 else result)
    finally:
        sock.close()
        if process.poll() is None:
            process.kill()
            process.wait()
