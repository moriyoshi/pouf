# SPDX-License-Identifier: MIT OR Apache-2.0

"""Failure-path checks for the CPU bootstrap installer and guest probe."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


probe = load("pouf_tcg_probe", "probe.py")


class TCGTests(unittest.TestCase):
    def test_modified_source_is_rejected_before_writing(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory)
            (source / "VERSION").write_text("8.2.2\n")
            cpu = source / "target/i386/cpu.c"
            cpu.parent.mkdir(parents=True)
            cpu.write_text("modified source")
            implementation = source / "implementation.c"
            header = source / "header.h"
            implementation.write_text("implementation")
            header.write_text("header")
            result = subprocess.run([
                sys.executable, str(Path(__file__).with_name("apply.py")), str(source),
                "--implementation", str(implementation), "--header", str(header),
            ], text=True, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 2)
            self.assertIn("not pristine pinned QEMU 8.2.2", result.stderr)
            self.assertEqual(cpu.read_text(), "modified source")
            self.assertFalse((source / "target/i386/pouf-hyperv.h").exists())

    def test_guest_probe_needs_both_marker_and_exit_status(self):
        for code, output in [
            (0, "POUF_HV_TCG_CPU_PASS"),
            (35, "POUF_HV_TCG_CPU_PASS"),
            (33, "POUF_HV_TCG_CPU_FAIL"),
        ]:
            with self.subTest(code=code, output=output):
                completed = subprocess.CompletedProcess([], code, output, "")
                with patch.object(probe.subprocess, "run", return_value=completed):
                    with self.assertRaisesRegex(RuntimeError, "TCG CPU probe"):
                        probe.run_probe(Path("/qemu"), Path("/image"), True)

    def test_cpu_only_evidence_cannot_pass_synic_probe(self):
        completed = subprocess.CompletedProcess([], 33, "POUF_HV_TCG_CPU_PASS", "")
        with patch.object(probe.subprocess, "run", return_value=completed):
            with self.assertRaisesRegex(RuntimeError, "did not exercise the SynIC"):
                probe.run_probe(Path("/qemu"), Path("/image"), True)

    def test_failed_probe_removes_previous_success_report(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            report = root / "tcg-cpu-probe.json"
            report.write_text('{"synic": true}')
            with patch.object(sys, "argv", [
                "probe.py", "--qemu", "/unused", "--source", "/unused",
                "--output", str(root),
            ]), patch.object(probe, "build_image", side_effect=RuntimeError("injected")):
                with self.assertRaisesRegex(RuntimeError, "injected"):
                    probe.main()
            self.assertFalse(report.exists())

    def test_feature_off_cannot_reuse_positive_evidence(self):
        completed = subprocess.CompletedProcess([], 33, "POUF_HV_TCG_CPU_PASS", "")
        with patch.object(probe.subprocess, "run", return_value=completed):
            with self.assertRaisesRegex(RuntimeError, "enabled=False"):
                probe.run_probe(Path("/qemu"), Path("/image"), False)

    def test_reset_rejects_stale_log_before_start(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            image = root / "probe.img"
            image.write_bytes(bytes(4096))
            debug = root / "tcg-cpu-reset.log"
            debug.write_text("POUF_HV_TCG_CPU_RESET_READY\n" * 2)

            def start(*args, **kwargs):
                self.assertFalse(debug.exists())
                raise OSError("injected launch failure")

            with patch.object(probe.subprocess, "Popen", side_effect=start):
                with self.assertRaisesRegex(OSError, "injected launch failure"):
                    probe.validate_reset(Path("/qemu"), image, root)
