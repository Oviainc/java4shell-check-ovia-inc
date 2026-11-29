#!/usr/bin/env python3
"""
Offline unit tests for java4shell_check.py.

Standard library only, no network, no Java runtime required.
Run from the folder holding both files:

    python3 -m unittest test_java4shell_check -v
"""

import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import java4shell_check as check

ALL_FLAGS = ["avx512f", "avx512bw", "avx512vbmi", "bmi2"]
NO_VBMI_FLAGS = ["avx512f", "avx512bw", "bmi2"]


class VerdictTests(unittest.TestCase):
    def test_vulnerable_version_with_vbmi_cpu_is_exposed(self):
        result = check.evaluate(
            "17.0.10", arch="x86_64", cpu_flags=ALL_FLAGS,
            cpu_flags_known=True,
        )
        self.assertEqual(result["verdict"], check.VERDICT_EXPOSED)

    def test_oracle_affected_build_with_vbmi_cpu_is_exposed(self):
        result = check.evaluate(
            "21.0.13.0.3", arch="x86_64", cpu_flags=ALL_FLAGS,
            cpu_flags_known=True,
        )
        self.assertEqual(result["verdict"], check.VERDICT_EXPOSED)

    def test_java8_perf_build_with_vbmi_cpu_is_exposed(self):
        result = check.evaluate(
            "8u511b33-perf", arch="x86_64", cpu_flags=ALL_FLAGS,
            cpu_flags_known=True,
        )
        self.assertEqual(result["verdict"], check.VERDICT_EXPOSED)

    def test_patched_dot1_build_is_patched(self):
        result = check.evaluate(
            "17.0.21.1", arch="x86_64", cpu_flags=ALL_FLAGS,
            cpu_flags_known=True,
        )
        self.assertEqual(result["verdict"], check.VERDICT_PATCHED)

    def test_patched_8u513_build_is_patched(self):
        result = check.evaluate(
            "8u513", arch="x86_64", cpu_flags=ALL_FLAGS,
            cpu_flags_known=True,
        )
        self.assertEqual(result["verdict"], check.VERDICT_PATCHED)

    def test_vulnerable_version_without_vbmi_is_not_exposed(self):
        result = check.evaluate(
            "17.0.10", arch="x86_64", cpu_flags=NO_VBMI_FLAGS,
            cpu_flags_known=True,
        )
        self.assertEqual(result["verdict"], check.VERDICT_NOT_EXPOSED)

    def test_arm64_is_not_exposed(self):
        result = check.evaluate(
            "17.0.10", arch="aarch64", cpu_flags=ALL_FLAGS,
            cpu_flags_known=True,
        )
        self.assertEqual(result["verdict"], check.VERDICT_NOT_EXPOSED)

    def test_unknown_version_is_unknown(self):
        result = check.evaluate(
            "not-a-version", arch="x86_64", cpu_flags=ALL_FLAGS,
            cpu_flags_known=True,
        )
        self.assertEqual(result["verdict"], check.VERDICT_UNKNOWN)

    def test_affected_version_with_unmeasured_cpu_is_unknown(self):
        result = check.evaluate(
            "17.0.10", arch="x86_64", cpu_flags=None,
            cpu_flags_known=False,
        )
        self.assertEqual(result["verdict"], check.VERDICT_UNKNOWN)

    def test_pre_affected_17_line_is_not_exposed(self):
        result = check.evaluate(
            "17.0.5", arch="x86_64", cpu_flags=ALL_FLAGS,
            cpu_flags_known=True,
        )
        self.assertEqual(result["verdict"], check.VERDICT_NOT_EXPOSED)

    def test_every_verdict_carries_remediation(self):
        cases = [
            ("17.0.10", "x86_64", ALL_FLAGS, True),
            ("17.0.21.1", "x86_64", ALL_FLAGS, True),
            ("17.0.10", "x86_64", NO_VBMI_FLAGS, True),
            ("17.0.10", "arm64", ALL_FLAGS, True),
            ("not-a-version", "x86_64", ALL_FLAGS, True),
        ]
        for version, arch, flags, known in cases:
            result = check.evaluate(
                version, arch=arch, cpu_flags=flags, cpu_flags_known=known
            )
            self.assertTrue(result["remediation"].strip())

    def test_exposed_remediation_names_workaround(self):
        result = check.evaluate(
            "17.0.10", arch="x86_64", cpu_flags=ALL_FLAGS,
            cpu_flags_known=True,
        )
        self.assertIn("-XX:-UseBASE64Intrinsics", result["remediation"])


class ParsingTests(unittest.TestCase):
    def test_java_version_output_openjdk(self):
        output = 'openjdk version "17.0.10" 2026-01-20\n'
        self.assertEqual(check.parse_java_version_output(output), "17.0.10")

    def test_java_version_output_oracle(self):
        output = 'java version "21.0.13.0.3" 2026-11-17\n'
        self.assertEqual(
            check.parse_java_version_output(output), "21.0.13.0.3"
        )

    def test_flag_normalization_handles_underscore_form(self):
        flags = check.normalize_flag_set("avx512f avx512bw avx512_vbmi bmi2")
        self.assertEqual(check.missing_required_flags(flags), [])

    def test_input_value_key_pairs(self):
        parsed = check.parse_input_value(
            "version=17.0.21.0.3; arch=x86_64; "
            "flags=avx512f,avx512bw,avx512vbmi,bmi2"
        )
        self.assertEqual(parsed["version"], "17.0.21.0.3")
        self.assertEqual(parsed["arch"], "x86_64")
        self.assertIsNotNone(parsed["flags"])

    def test_input_value_plain_version(self):
        parsed = check.parse_input_value("17.0.10")
        self.assertEqual(parsed["version"], "17.0.10")


class CliTests(unittest.TestCase):
    def run_cli(self, *extra):
        script = HERE / "java4shell_check.py"
        return subprocess.run(
            [sys.executable, str(script), *extra],
            capture_output=True, text=True, timeout=30,
        )

    def test_cli_input_mode_exposed(self):
        proc = self.run_cli(
            "--input",
            "version=17.0.10; arch=x86_64; "
            "flags=avx512f,avx512bw,avx512vbmi,bmi2",
        )
        self.assertIn("EXPOSED", proc.stdout)
        self.assertEqual(proc.returncode, 1)

    def test_cli_input_mode_patched_json(self):
        proc = self.run_cli(
            "--input", "17.0.21.1", "--arch", "x86_64",
            "--cpu-flags", "avx512f avx512bw avx512vbmi bmi2", "--json",
        )
        self.assertIn("PATCHED", proc.stdout)
        self.assertEqual(proc.returncode, 0)


if __name__ == "__main__":
    unittest.main()
