"""CLI behavior, exit-code, JSON, and hostile-input tests."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from helpers import PySemverCageTestCase, add_case, run_cli, strong_hash


class CliBehaviorTests(PySemverCageTestCase):
    def test_version(self):
        result = run_cli(["--version"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"pysemvercage 1.0.0", result.stdout)

    def test_parse_semver_text(self):
        result = run_cli(["parse", "1.2.3", "--kind", "semver"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"kind=semver", result.stdout)
        self.assertIn(b"canonical=1.2.3", result.stdout)

    def test_parse_semver_json(self):
        result = run_cli(["parse", "1.2.3-alpha.1+build", "--kind", "semver", "--json"])
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout.decode("utf-8"))
        self.assertTrue(payload["allowed"])
        self.assertEqual(payload["kind"], "semver")
        self.assertEqual(payload["version"]["canonical"], "1.2.3-alpha.1+build")

    def test_parse_pep440_json(self):
        result = run_cli(["parse", "1!2.0rc1+local", "--kind", "pep440", "--json"])
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout.decode("utf-8"))
        self.assertEqual(payload["kind"], "pep440")
        self.assertEqual(payload["version"]["canonical"], "1!2.0rc1+local")

    def test_parse_auto_semver(self):
        result = run_cli(["parse", "1.2.3"])
        self.assertEqual(result.returncode, 0)
        self.assertIn(b"kind=semver", result.stdout)

    def test_parse_auto_pep440(self):
        result = run_cli(["parse", "1.2"])
        self.assertEqual(result.returncode, 0)
        self.assertIn(b"kind=pep440", result.stdout)

    def test_parse_invalid_exit_two(self):
        result = run_cli(["parse", "01.2.3", "--kind", "semver"])
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"error", result.stderr)
        self.assertNotIn(b"Traceback", result.stderr)

    def test_satisfies_semver_true(self):
        result = run_cli(["satisfies", "1.2.3", "^1.0.0"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"allow", result.stdout)

    def test_satisfies_semver_false(self):
        result = run_cli(["satisfies", "2.0.0", "^1.0.0"])
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"block", result.stdout)

    def test_satisfies_pep440_true(self):
        result = run_cli(["satisfies", "1.5", ">=1.0,<2.0"])
        self.assertEqual(result.returncode, 0)

    def test_satisfies_pep440_false(self):
        result = run_cli(["satisfies", "2.5", ">=1.0,<2.0"])
        self.assertEqual(result.returncode, 1)

    def test_satisfies_json(self):
        result = run_cli(["satisfies", "1.5", ">=1.0,<2.0", "--json"])
        self.assertEqual(result.returncode, 0)
        payload = json.loads(result.stdout.decode("utf-8"))
        self.assertTrue(payload["satisfies"])
        self.assertEqual(payload["kind"], "pep440")

    def test_satisfies_invalid_exit_two(self):
        result = run_cli(["satisfies", "1.0", "not-a-spec", "--kind", "pep440"])
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(b"Traceback", result.stderr)

    def test_prerelease_default_blocked(self):
        result = run_cli(["satisfies", "2.0a1", ">=1.0"])
        self.assertEqual(result.returncode, 1)

    def test_prerelease_allowed_by_flag(self):
        result = run_cli(["satisfies", "2.0a1", ">=1.0", "--allow-prereleases"])
        self.assertEqual(result.returncode, 0)

    def test_audit_req_blocked_text(self):
        result = run_cli(["audit-req", "requests>=2.0"])
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"PYSEMVERCAGE_BROAD_SPECIFIER", result.stdout)

    def test_audit_req_allowed_text(self):
        result = run_cli(["audit-req", "requests==2.32.5"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"allow", result.stdout)

    def test_audit_req_json(self):
        result = run_cli(["audit-req", "requests>=2.0", "--json"])
        self.assertEqual(result.returncode, 1)
        payload = json.loads(result.stdout.decode("utf-8"))
        self.assertFalse(payload["allowed"])
        self.assertEqual(payload["findings"][0]["code"], "PYSEMVERCAGE_BROAD_SPECIFIER")

    def test_audit_req_strict_missing_hash(self):
        result = run_cli(["audit-req", "requests==2.32.5", "--strict", "--json"])
        self.assertEqual(result.returncode, 1)
        payload = json.loads(result.stdout.decode("utf-8"))
        codes = [finding["code"] for finding in payload["findings"]]
        self.assertIn("PYSEMVERCAGE_MISSING_HASH", codes)

    def test_audit_req_strict_hash_allowed(self):
        line = "requests==2.32.5 --hash=" + strong_hash("a")
        result = run_cli(["audit-req", line, "--strict"])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_audit_requirements_stdin(self):
        result = run_cli(["audit-requirements", "-", "--json"], input_bytes=b"requests>=2.0\n")
        self.assertEqual(result.returncode, 1)
        payload = json.loads(result.stdout.decode("utf-8"))
        self.assertFalse(payload["allowed"])

    def test_audit_requirements_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "requirements.txt"
            path.write_text("requests==2.32.5\n", encoding="utf-8")
            result = run_cli(["audit-requirements", str(path)])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_audit_requirements_missing_file(self):
        result = run_cli(["audit-requirements", "definitely-missing-requirements.txt"])
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(b"Traceback", result.stderr)

    def test_audit_upgrade_allowed(self):
        result = run_cli(["audit-upgrade", "1.2.3", "1.2.4"])
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_audit_upgrade_blocked(self):
        result = run_cli(["audit-upgrade", "2.0.0", "1.0.0"])
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"PYSEMVERCAGE_DOWNGRADE_ATTACK", result.stdout)

    def test_audit_upgrade_json(self):
        result = run_cli(["audit-upgrade", "2.0.0", "1.0.0", "--json"])
        self.assertEqual(result.returncode, 1)
        payload = json.loads(result.stdout.decode("utf-8"))
        self.assertFalse(payload["allowed"])
        self.assertEqual(payload["highest_severity"], "critical")

    def test_unknown_command_argparse_error(self):
        result = run_cli(["unknown"])
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(b"Traceback", result.stderr)

    def test_invalid_policy_argparse_error(self):
        result = run_cli(["audit-req", "requests", "--policy", "invalid"])
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(b"Traceback", result.stderr)


class CliHostileInputTests(PySemverCageTestCase):
    def check_no_traceback(self, args):
        result = run_cli(list(args))
        self.assertNotIn(b"Traceback", result.stderr, (args, result.stderr))
        self.assertIn(result.returncode, (0, 1, 2), args)


_hostile_cases = [
    ("parse", "1.2.3\x01"),
    ("parse", "1.2.3\u202e"),
    ("parse", "1" * 500),
    ("satisfies", "1.2.3", ">=\x01"),
    ("satisfies", "1.2.3", ">>>>>"),
    ("audit-req", "pkg==1.0\x01"),
    ("audit-req", "pkg @ https://user:pass@example.invalid/x.whl"),
    ("audit-req", "--extra-index-url https://evil.invalid/simple"),
    ("audit-upgrade", "bad version", "worse version"),
    ("audit-upgrade", "1.0.0\x01", "1.0.1"),
]
for index, args in enumerate(_hostile_cases):
    add_case(CliHostileInputTests, "hostile_{:02d}".format(index), CliHostileInputTests.check_no_traceback, args)


if __name__ == "__main__":
    unittest.main()
