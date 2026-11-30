# SPDX-License-Identifier: MIT OR Apache-2.0

"""Exercise Azure x64 bundle composition without building QEMU."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class BundleTest(unittest.TestCase):
    def test_bundle_and_reject_wrong_architecture(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            qemu = root / "input"
            (qemu / "bin").mkdir(parents=True)
            (qemu / "share/qemu").mkdir(parents=True)
            binary = qemu / "bin/qemu-system-x86_64"
            binary.write_bytes(b"qemu fixture")
            binary.chmod(0o755)
            (qemu / "share/qemu/data").write_bytes(b"data")
            metadata = {"guest_arch": "x86_64", "qemu_version": "11.1.3", "plugins": True}
            (qemu / "build-manifest.json").write_text(json.dumps(metadata))
            paths = []
            for name in ("plugin", "firmware", "notice"):
                p = root / name
                p.write_text(name)
                paths.append(p)
            builder = Path(__file__).with_name("package_x64_bundle.py")
            output = root / "output"
            output.mkdir()  # Bazel pre-creates declared directory outputs.
            subprocess.run([sys.executable, builder, qemu, *paths, output], check=True)
            manifest = json.loads((output / "manifest.json").read_text())
            self.assertEqual(manifest["kind"], "azure-x64-tcg")
            self.assertEqual(manifest["qemu_sha256"], hashlib.sha256(binary.read_bytes()).hexdigest())
            self.assertEqual(manifest["plugin_sha256"], hashlib.sha256(b"plugin").hexdigest())
            self.assertEqual((output / "MSVM-LICENSE").read_text(), "notice")
            self.assertEqual((output / "qemu/share/qemu/data").read_bytes(), b"data")
            result = subprocess.run([sys.executable, builder, qemu, *paths, output], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual((output / "MSVM-LICENSE").read_text(), "notice")
            metadata["guest_arch"] = "aarch64"
            (qemu / "build-manifest.json").write_text(json.dumps(metadata))
            bad = root / "bad"
            result = subprocess.run([sys.executable, builder, qemu, *paths, bad], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(bad.exists())


if __name__ == "__main__":
    unittest.main()
