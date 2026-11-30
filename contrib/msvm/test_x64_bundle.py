# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise Azure x64 bundle composition without building QEMU."""
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

HERE = Path(__file__).parent
BUILDER = HERE / "package_x64_bundle.py"
# The repository root (or the Bazel runfiles root, which carries the files).
REPOSITORY = HERE.parent.parent
QEMU_LICENSES = {"COPYING": b"gpl fixture\n", "COPYING.LIB": b"lgpl fixture\n", "LICENSE": b"license fixture\n"}


def write_source(path, members, symlink=None):
    with tarfile.open(path, "w:xz") as archive:
        for name, data in members.items():
            info = tarfile.TarInfo("qemu-11.1.3/" + name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        if symlink:
            info = tarfile.TarInfo("qemu-11.1.3/" + symlink)
            info.type = tarfile.SYMTYPE
            info.linkname = "README.rst"
            archive.addfile(info)


class BundleTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = self.root = Path(self.tmp.name)
        qemu = self.qemu = root / "input"
        (qemu / "bin").mkdir(parents=True)
        (qemu / "share/qemu").mkdir(parents=True)
        self.binary = qemu / "bin/qemu-system-x86_64"
        self.binary.write_bytes(b"qemu fixture")
        self.binary.chmod(0o755)
        (qemu / "share/qemu/data").write_bytes(b"data")
        # The QEMU build copies the source's license files beside bin/.
        (qemu / "COPYING").write_bytes(QEMU_LICENSES["COPYING"])
        self.metadata = {"guest_arch": "x86_64", "qemu_version": "11.1.3", "plugins": True}
        (qemu / "build-manifest.json").write_text(json.dumps(self.metadata))
        self.source = root / "qemu-11.1.3.tar.xz"
        write_source(self.source, QEMU_LICENSES)
        self.license_mit = REPOSITORY / "LICENSE-MIT"
        self.license_apache = REPOSITORY / "LICENSE-APACHE"
        self.paths = []
        for name in ("plugin", "firmware", "notice"):
            p = root / name
            p.write_text(name)
            self.paths.append(p)

    def tearDown(self):
        self.tmp.cleanup()

    def package(self, output, source=None):
        args = [sys.executable, BUILDER, self.qemu, *self.paths, source or self.source,
                self.license_mit, self.license_apache, output]
        return subprocess.run(args, capture_output=True)

    def test_bundle_and_reject_wrong_architecture(self):
        output = self.root / "output"
        output.mkdir()  # Bazel pre-creates declared directory outputs.
        result = self.package(output)
        self.assertEqual(result.returncode, 0, result.stderr)
        manifest = json.loads((output / "manifest.json").read_text())
        self.assertEqual(manifest["kind"], "azure-x64-tcg")
        self.assertEqual(manifest["qemu_sha256"], hashlib.sha256(self.binary.read_bytes()).hexdigest())
        self.assertEqual(manifest["plugin_sha256"], hashlib.sha256(b"plugin").hexdigest())
        self.assertEqual((output / "MSVM-LICENSE").read_text(), "notice")
        self.assertEqual((output / "qemu/share/qemu/data").read_bytes(), b"data")
        result = self.package(output)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((output / "MSVM-LICENSE").read_text(), "notice")
        self.metadata["guest_arch"] = "aarch64"
        (self.qemu / "build-manifest.json").write_text(json.dumps(self.metadata))
        bad = self.root / "bad"
        result = self.package(bad)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(bad.exists())

    def test_bundle_carries_license_texts(self):
        output = self.root / "output"
        result = self.package(output)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertGreater(self.license_mit.stat().st_size, 0)
        self.assertGreater(self.license_apache.stat().st_size, 0)
        self.assertEqual((output / "LICENSE-MIT").read_bytes(), self.license_mit.read_bytes())
        self.assertEqual((output / "LICENSE-APACHE").read_bytes(), self.license_apache.read_bytes())
        for member, data in QEMU_LICENSES.items():
            self.assertEqual((output / ("QEMU-" + member)).read_bytes(), data)
        notice = (output / "NOTICE").read_text()
        self.assertIn("QEMU 11.1.3", notice)
        self.assertIn("https://download.qemu.org/qemu-11.1.3.tar.xz", notice)
        self.assertIn(hashlib.sha256(self.source.read_bytes()).hexdigest(), notice)
        self.assertIn("GPL-2.0", notice)
        self.assertIn("MIT OR Apache-2.0", notice)
        self.assertIn("BSD-2-Clause-Patent", notice)
        for name in ("LICENSE-MIT", "LICENSE-APACHE", "QEMU-COPYING", "QEMU-LICENSE", "MSVM-LICENSE"):
            self.assertIn(name, notice)

    def test_reject_mismatched_or_incomplete_qemu_source(self):
        cases = {
            "missing LICENSE": {k: v for k, v in QEMU_LICENSES.items() if k != "LICENSE"},
            "other version": None,
        }
        for name, members in cases.items():
            with self.subTest(name):
                source = self.root / (name.replace(" ", "-") + ".tar.xz")
                if members is None:
                    with tarfile.open(source, "w:xz") as archive:
                        for member, data in QEMU_LICENSES.items():
                            info = tarfile.TarInfo("qemu-11.1.2/" + member)
                            info.size = len(data)
                            archive.addfile(info, io.BytesIO(data))
                else:
                    write_source(source, members)
                output = self.root / name.replace(" ", "-")
                result = self.package(output, source)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(output.exists())
        with self.subTest("symlinked license"):
            source = self.root / "symlink.tar.xz"
            write_source(source, {k: v for k, v in QEMU_LICENSES.items() if k != "LICENSE"}, symlink="LICENSE")
            output = self.root / "symlink"
            self.assertNotEqual(self.package(output, source).returncode, 0)
            self.assertFalse(output.exists())
        with self.subTest("build from another source"):
            (self.qemu / "COPYING").write_bytes(b"different\n")
            output = self.root / "different"
            result = self.package(output)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"differs", result.stderr)
            self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
