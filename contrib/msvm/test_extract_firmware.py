# SPDX-License-Identifier: MIT OR Apache-2.0

"""Verify the release extractor accepts exactly the pinned regular file."""

import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
import unittest

import extract_firmware as firmware


class FirmwareArchiveTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.payload = bytes(range(256)) * 16
        self.old_size, self.old_hash = firmware.FIRMWARE_SIZE, firmware.FIRMWARE_SHA256
        firmware.FIRMWARE_SIZE = len(self.payload)
        firmware.FIRMWARE_SHA256 = hashlib.sha256(self.payload).hexdigest()
        self.addCleanup(self.restore_constants)
        self.notice = self.root / "notice"
        self.notice.write_text("license notice\n")

    def restore_constants(self):
        firmware.FIRMWARE_SIZE = self.old_size
        firmware.FIRMWARE_SHA256 = self.old_hash

    def archive(self, entries):
        path = self.root / "release.tar.gz"
        with tarfile.open(path, "w:gz") as tar:
            for name, contents in entries:
                info = tarfile.TarInfo(name)
                if contents is None:
                    info.type = tarfile.SYMTYPE
                    info.linkname = "/etc/passwd"
                    tar.addfile(info)
                else:
                    info.size = len(contents)
                    tar.addfile(info, io.BytesIO(contents))
        return path

    def test_extracts_only_verified_member_and_notice(self):
        archive = self.archive([("ignored/guest", b"outside"), ("./FV/MSVM.fd", self.payload)])
        output, notice = self.root / "firmware.fd", self.root / "LICENSE"
        firmware.extract(archive, output, self.notice, notice)
        self.assertEqual(output.read_bytes(), self.payload)
        self.assertEqual(notice.read_bytes(), self.notice.read_bytes())
        self.assertFalse((self.root / "ignored").exists())

    def test_rejects_wrong_missing_duplicate_and_link_members(self):
        cases = [
            [],
            [("FV/MSVM.fd", b"short")],
            [("FV/MSVM.fd", bytes(len(self.payload)))],
            [("FV/MSVM.fd", None)],
            [("FV/MSVM.fd", self.payload), ("./FV/MSVM.fd", self.payload)],
        ]
        for entries in cases:
            with self.subTest(entries=len(entries)):
                archive = self.archive(entries)
                output, notice = self.root / "bad.fd", self.root / "bad-license"
                with self.assertRaises(ValueError):
                    firmware.extract(archive, output, self.notice, notice)
                self.assertFalse(output.exists())
                self.assertFalse(notice.exists())

    def test_x64_profile_uses_its_own_digest_and_size(self):
        archive = self.archive([("FV/MSVM.fd", self.payload)])
        output, notice = self.root / "firmware.fd", self.root / "LICENSE"
        with self.assertRaises(ValueError):
            firmware.extract(archive, output, self.notice, notice, "x64")
        old_size, old_hash = firmware.X64_FIRMWARE_SIZE, firmware.X64_FIRMWARE_SHA256
        self.addCleanup(setattr, firmware, "X64_FIRMWARE_SIZE", old_size)
        self.addCleanup(setattr, firmware, "X64_FIRMWARE_SHA256", old_hash)
        firmware.X64_FIRMWARE_SIZE = len(self.payload)
        firmware.X64_FIRMWARE_SHA256 = hashlib.sha256(self.payload).hexdigest()
        firmware.extract(archive, output, self.notice, notice, "x64")
        self.assertEqual(output.read_bytes(), self.payload)
        self.assertEqual(notice.read_bytes(), self.notice.read_bytes())
        with self.assertRaises(ValueError):
            firmware.extract(archive, output, self.notice, notice, "other")


if __name__ == "__main__":
    unittest.main()
