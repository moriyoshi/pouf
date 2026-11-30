#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Extract and verify one pinned MSVM firmware file from its release archive."""

import hashlib
import os
from pathlib import Path
import shutil
import sys
import tarfile

FIRMWARE_SHA256 = "8f5ec953388c3c28c7192f0e62b4bb833033805317e16cb5399dabfde7ebffe3"
FIRMWARE_SIZE = 8 * 1024 * 1024
X64_FIRMWARE_SHA256 = "63574d1e703976d2ca6c8c3395e25db7c1af41b440a4550bd3819e958072192c"
X64_FIRMWARE_SIZE = 6 * 1024 * 1024
MEMBER_NAMES = {"FV/MSVM.fd", "./FV/MSVM.fd"}


def extract(archive, output, notice, license_output, arch="arm64"):
    if arch == "arm64":
        expected_size, expected_hash = FIRMWARE_SIZE, FIRMWARE_SHA256
    elif arch == "x64":
        expected_size, expected_hash = X64_FIRMWARE_SIZE, X64_FIRMWARE_SHA256
    else:
        raise ValueError("unknown firmware architecture")
    with tarfile.open(archive, mode="r:gz") as tar:
        matches = [member for member in tar if member.name in MEMBER_NAMES]
        if len(matches) != 1 or not matches[0].isfile() or matches[0].size != expected_size:
            raise ValueError("release archive must contain one regular FV/MSVM.fd of the expected size")
        with tar.extractfile(matches[0]) as firmware:
            data = firmware.read(expected_size + 1)
    if len(data) != expected_size or hashlib.sha256(data).hexdigest() != expected_hash:
        raise ValueError("firmware digest or size does not match the pinned release")
    # Only the verified member is written; archive paths, links and other files
    # are never extracted into the workspace.
    Path(output).write_bytes(data)
    shutil.copyfile(notice, license_output)
    os.chmod(output, 0o644)
    os.chmod(license_output, 0o644)


def main():
    if len(sys.argv) not in (5, 6):
        raise SystemExit("usage: extract_firmware.py ARCHIVE OUTPUT NOTICE LICENSE_OUTPUT [arm64|x64]")
    try:
        extract(*sys.argv[1:])
    except (OSError, ValueError, tarfile.TarError) as error:
        raise SystemExit(f"MSVM firmware extraction failed: {error}")


if __name__ == "__main__":
    main()
