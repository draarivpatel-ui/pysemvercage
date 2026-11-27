"""Shared test helpers."""
from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"


def run_cli(args, input_bytes=None, timeout=10):
    env = os.environ.copy()
    env["PYTHONPATH"] = str(SRC)
    command = [sys.executable, "-m", "pysemvercage"] + list(args)
    return subprocess.run(
        command,
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=str(ROOT),
        env=env,
        timeout=timeout,
    )


def codes(result):
    return [finding.code for finding in result.findings]


def severities(result):
    return [finding.severity for finding in result.findings]


def strong_hash(character="a"):
    return "sha256:" + (character * 64)


def add_case(cls, name, function, *args):
    def test_method(self):
        function(self, *args)

    test_method.__name__ = "test_" + name
    setattr(cls, "test_" + name, test_method)


class PySemverCageTestCase(unittest.TestCase):
    maxDiff = 1000

    def assertFinding(self, result, code):
        self.assertIn(code, codes(result), codes(result))

    def assertNoFinding(self, result, code):
        self.assertNotIn(code, codes(result), codes(result))
