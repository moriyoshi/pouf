# SPDX-License-Identifier: MIT OR Apache-2.0

"""Checks for source extraction and the packaged executable acceptance gate."""
import importlib.util
import subprocess
import sys
from types import SimpleNamespace
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from tcg.test_bootstrap import TCGTests

spec = importlib.util.spec_from_file_location("qemu_builder", Path(__file__).with_name("build.py"))
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)
check_spec = importlib.util.spec_from_file_location(
    "qemu_api_checker", Path(__file__).with_name("check-build.py"))
checker = importlib.util.module_from_spec(check_spec)
check_spec.loader.exec_module(checker)
plugin_spec = importlib.util.spec_from_file_location(
    "qemu_plugin_builder", Path(__file__).with_name("plugin_build.py"))
plugin_builder = importlib.util.module_from_spec(plugin_spec)
plugin_spec.loader.exec_module(plugin_builder)


class BuildTests(unittest.TestCase):
    def test_plugin_vfio_capability_requires_exact_device_name(self):
        self.assertTrue(plugin_builder.has_vfio_user_pci(
            'name "other", bus PCI\nname "vfio-user-pci", bus PCI\n'))
        self.assertFalse(plugin_builder.has_vfio_user_pci(
            'name "vfio-user-pci-extra", bus PCI\n'))
        self.assertFalse(plugin_builder.has_vfio_user_pci(''))

    def test_compile_flags_preserve_target_configuration(self):
        arguments = [
            "cc", "-Ipath with spaces", "-DCONFIG_TARGET=\\\"x86_64\\\"",
            "-O2", "-MD", "-MQ", "old target", "-MF", "old.d",
            "-o", "old.o", "-c", "old.c",
        ]
        self.assertEqual(checker.compile_flags({"arguments": arguments}), [
            "cc", "-Ipath with spaces", '-DCONFIG_TARGET="x86_64"', "-O2",
        ])
        self.assertEqual(checker.compile_flags({
            "command": "cc '-Ipath with spaces' -O2 -MMD -o old.o -c old.c",
        }), ["cc", "-Ipath with spaces", "-O2"])

    def test_api_manifest_cannot_claim_native_devices(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inputs = {}
            for name in ("archive", "archive_header", "heartbeat", "storage", "abi_header"):
                inputs[name] = root / name
                inputs[name].write_text("input-" + name)
            args = SimpleNamespace(acceleration="tcg", api_check=True, **inputs)
            with patch.object(builder.subprocess, "check_output", side_effect=[
                "compiler version\n", "1.3.2\n", "1.11.1\n",
            ]):
                manifest = builder.build_manifest(args, "cc", "ninja", "api_check")
            self.assertEqual(manifest["build_kind"], "api_check")
            self.assertFalse(manifest["vmbus_devices"])
            self.assertEqual(manifest["guest_acceptance"], "not_run")
            self.assertEqual(manifest["go_archive_sha256"], builder.sha256(inputs["archive"]))
            self.assertEqual(manifest["archive_header_sha256"],
                             builder.sha256(inputs["archive_header"]))

    def test_api_check_requires_bridge_inputs(self):
        result = subprocess.run(
            [sys.executable, str(Path(__file__).with_name("build.py")),
             "--source", "/missing/source", "--output", "/unused",
             "--acceleration", "tcg", "--api-check"],
            text=True, capture_output=True, timeout=10,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("requires all bridge/archive inputs", result.stderr)

    def test_arm64_requires_provider_devices(self):
        result = subprocess.run(
            [sys.executable, str(Path(__file__).with_name("build.py")),
             "--source", "/missing/source", "--output", "/unused",
             "--acceleration", "tcg", "--arm64"],
            text=True, capture_output=True, timeout=10,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("requires standalone TCG and Nitro devices", result.stderr)

    def test_safe_extraction(self):
        with tempfile.TemporaryDirectory() as destination:
            member = tarfile.TarInfo("qemu-8.2.2/configure")
            member.mode = 0o755
            self.assertIsNotNone(builder.source_filter(member, destination))
            link = tarfile.TarInfo(
                "qemu-8.2.2/roms/edk2/EmulatorPkg/Unix/Host/X11IncludeHack")
            link.type = tarfile.SYMTYPE
            link.linkname = "/opt/X11/include"
            self.assertIsNone(builder.source_filter(link, destination))
            link.linkname = "/unexpected"
            with self.assertRaises(tarfile.AbsoluteLinkError):
                builder.source_filter(link, destination)
            traversal = tarfile.TarInfo("../escape")
            with self.assertRaises(tarfile.OutsideDestinationError):
                builder.source_filter(traversal, destination)

    def test_missing_native_devices_fails(self):
        with patch.object(builder.subprocess, "check_output", side_effect=[
            "QEMU emulator version 8.2.2\n", 'name "vmbus-bridge"\n', "tcg\nkvm\n",
        ]), self.assertRaisesRegex(RuntimeError, "missing a Pouf VMBus device"):
            builder.smoke_test(Path("/unused"), "kvm")

    def test_missing_accelerator_fails(self):
        with patch.object(builder.subprocess, "check_output", side_effect=[
            "QEMU emulator version 8.2.2\n", "", "tcg\n",
        ]), self.assertRaisesRegex(RuntimeError, "lacks kvm"):
            builder.smoke_test(Path("/unused"), "kvm")


if __name__ == "__main__":
    unittest.main()
