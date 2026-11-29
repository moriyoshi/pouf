#!/usr/bin/env python3
"""Test-only bootstrap for the NetBSD live image's VGA boot menu.

The image is unchanged: keyboard input selects com0 and stdin supplies boot.
The QEMU process keeps its PID and stdout so the normal runner controls it.
"""
import json
import os
import re
import socket
import sys
import time


def bootstrap(write_fd):
    deadline = time.monotonic() + 60
    monitor = socket.socket(socket.AF_UNIX)
    while True:
        try:
            monitor.connect('netbsd-bootstrap.sock')
            break
        except (FileNotFoundError, ConnectionRefusedError):
            if time.monotonic() >= deadline:
                return
            time.sleep(0.1)
    monitor.settimeout(5)
    stream = monitor.makefile('rwb', buffering=0)
    stream.readline()

    def command(name, **arguments):
        request = {'execute': name}
        if arguments:
            request['arguments'] = arguments
        stream.write((json.dumps(request) + '\n').encode())
        while True:
            reply = json.loads(stream.readline())
            if 'error' in reply:
                raise RuntimeError(reply['error'])
            if 'return' in reply:
                return reply['return']

    def screen():
        result = command('human-monitor-command', **{'command-line': 'xp /2000hx 0xb8000'})
        return ''.join(chr(int(v, 16) & 255) for v in re.findall(r'0x([0-9a-fA-F]{4})', result))

    def key(value):
        command('send-key', keys=[{'type': 'qcode', 'data': value}], **{'hold-time': 40})
        time.sleep(0.12)

    command('qmp_capabilities')
    while time.monotonic() < deadline:
        if 'Drop to boot prompt' in screen():
            key('3')
            break
        time.sleep(0.1)
    else:
        return
    while time.monotonic() < deadline:
        if 'type "?" or "help" for help.' in screen():
            break
        time.sleep(0.1)
    else:
        return
    for ch in 'consdev com0\n':
        key({' ': 'spc', '\n': 'ret'}.get(ch, ch))
    time.sleep(1)
    os.write(write_fd, b'boot -a\r' if os.environ.get('POUF_BOOT_NETBSD_ASK_ROOT') == '1' else b'boot\r')


def main():
    qemu = os.environ['POUF_BOOT_REAL_QEMU']
    args = sys.argv[1:]
    if '-serial' not in args or '-qmp' not in args:
        os.execv(qemu, [qemu] + args)
    read_fd, write_fd = os.pipe()
    if os.fork() == 0:
        os.close(read_fd)
        # Do not keep the runner's stdout/stderr pipes open after QEMU exits.
        os.close(1)
        os.close(2)
        try:
            bootstrap(write_fd)
            # Relay the runner's serial input after the menu bootstrap.
            while True:
                data = os.read(0, 4096)
                if not data:
                    break
                os.write(write_fd, data)
        finally:
            os._exit(0)
    os.close(write_fd)
    os.dup2(read_fd, 0)
    os.close(read_fd)
    os.execv(qemu, [qemu] + args + ['-device', 'VGA', '-qmp', 'unix:netbsd-bootstrap.sock,server=on,wait=off'])


if __name__ == '__main__':
    main()
