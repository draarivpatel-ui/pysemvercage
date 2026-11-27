"""Repository hygiene, packaging metadata, immutability, and policy tests."""
from __future__ import annotations

import ast
import os
import re
import subprocess
import unittest
from pathlib import Path

from helpers import PySemverCageTestCase, ROOT
from pysemvercage import BALANCED_POLICY, CI_POLICY, STRICT_POLICY, SemverFinding, SemverPolicy, get_policy, policy_names
from pysemvercage.errors import SemverPolicyError

EM_DASH = b"\xe2\x80\x94"
EN_DASH = b"\xe2\x80\x93"
POSIX_HOME_PATTERN = re.compile(rb"/" + rb"Users" + rb"/[A-Za-z0-9._-]+")
WINDOWS_HOME_PATTERN = re.compile(rb"[A-Za-z]:\\\\" + rb"Users" + rb"\\\\[A-Za-z0-9._-]+")
EMAIL_PATTERN = re.compile(rb"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
VENDOR_KEY_PREFIXES = tuple("".join(parts).encode("ascii") for parts in (("ts", "key-"), ("s", "k-"), ("gh", "p_"), ("github", "_pat_"), ("AK", "IA"), ("xo", "x"), ("gs", "k_"), ("nv", "api-"), ("tv", "ly-"), ("AI", "za")))


def tracked_files():
    try:
        root_probe = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=str(ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5,
        )
        if root_probe.returncode == 0 and Path(root_probe.stdout.decode().strip()) == ROOT:
            output = subprocess.check_output(["git", "ls-files", "-z"], cwd=str(ROOT), timeout=5)
            names = [name for name in output.split(b"\x00") if name]
            if names:
                return [ROOT / name.decode("utf-8") for name in names]
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
        pass
    output = []
    for folder, dirnames, filenames in os.walk(str(ROOT)):
        dirnames[:] = [name for name in dirnames if name not in (".git", "__pycache__", "build", "dist") and not name.endswith(".egg-info")]
        for filename in filenames:
            if filename.endswith((".pyc", ".pyo")):
                continue
            output.append(Path(folder) / filename)
    return output


class RepositoryHygieneTests(PySemverCageTestCase):
    def test_file_inventory_exists(self):
        files = tracked_files()
        self.assertGreater(len(files), 10)
        self.assertIn(ROOT / "src" / "pysemvercage" / "__init__.py", files)

    def test_no_unicode_dashes_in_repository_files(self):
        offenders = []
        for path in tracked_files():
            data = path.read_bytes()
            if EM_DASH in data or EN_DASH in data:
                offenders.append(str(path.relative_to(ROOT)))
        self.assertEqual(offenders, [])

    def test_no_local_user_paths_in_repository_files(self):
        offenders = []
        for path in tracked_files():
            data = path.read_bytes()
            if POSIX_HOME_PATTERN.search(data) or WINDOWS_HOME_PATTERN.search(data):
                offenders.append(str(path.relative_to(ROOT)))
        self.assertEqual(offenders, [])

    def test_no_email_addresses_in_repository_files(self):
        offenders = []
        for path in tracked_files():
            data = path.read_bytes()
            for match in EMAIL_PATTERN.finditer(data):
                value = match.group(0).lower()
                allowed_example = value.endswith((b"example.invalid", b"example.com", b"example.org", b"example.net", b"pypi.org"))
                if not value.endswith(b"users.noreply.github.com") and not allowed_example:
                    offenders.append(str(path.relative_to(ROOT)))
                    break
        self.assertEqual(offenders, [])

    def test_no_vendor_key_prefixes_in_repository_files(self):
        offenders = []
        for path in tracked_files():
            data = path.read_bytes()
            if any(prefix in data for prefix in VENDOR_KEY_PREFIXES):
                offenders.append(str(path.relative_to(ROOT)))
        self.assertEqual(offenders, [])

    def test_no_bytecode_or_build_output_in_inventory(self):
        offenders = []
        for path in tracked_files():
            normalized = str(path.relative_to(ROOT)).replace("\\", "/")
            if "__pycache__" in normalized or normalized.endswith((".pyc", ".pyo")) or normalized.startswith(("build/", "dist/")):
                offenders.append(normalized)
        self.assertEqual(offenders, [])

    def test_required_files_exist(self):
        required = [
            "pyproject.toml",
            "README.md",
            "LICENSE",
            "SECURITY.md",
            "CONTRIBUTING.md",
            "CHANGELOG.md",
            ".gitignore",
            "MANIFEST.in",
            "src/pysemvercage/py.typed",
            "scripts/check_dist.py",
            "examples/basic_versions.py",
            "examples/requirements_audit.py",
            "examples/upgrade_gate.py",
            ".github/workflows/ci.yml",
            ".github/workflows/publish.yml",
        ]
        missing = [name for name in required if not (ROOT / name).is_file()]
        self.assertEqual(missing, [])

    def test_python_files_parse_as_python(self):
        errors = []
        for path in tracked_files():
            if path.suffix != ".py":
                continue
            try:
                ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            except (SyntaxError, UnicodeDecodeError) as error:
                errors.append(str(path.relative_to(ROOT)) + ": " + str(error))
        self.assertEqual(errors, [])

    def test_git_history_hygiene_when_initialized(self):
        probe = subprocess.run(["git", "rev-parse", "--is-inside-work-tree"], cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if probe.returncode != 0:
            self.skipTest("git repository is initialized after tests in the first local build")
        root_probe = subprocess.check_output(["git", "rev-parse", "--show-toplevel"], cwd=str(ROOT)).decode().strip()
        if Path(root_probe) != ROOT:
            self.skipTest("nested before repository initialization")
        log = subprocess.check_output(["git", "log", "--format=%B%x00"], cwd=str(ROOT))
        self.assertNotIn(b"Co-Authored-By", log)
        self.assertNotIn(EM_DASH, log)
        self.assertNotIn(EN_DASH, log)


class PackagingMetadataTests(PySemverCageTestCase):
    def test_pyproject_metadata(self):
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('name = "pysemvercage"', text)
        self.assertIn('version = "1.0.0"', text)
        self.assertIn('requires-python = ">=3.9"', text)
        self.assertIn('build-backend = "setuptools.build_meta"', text)
        self.assertIn('pysemvercage = "pysemvercage.cli:main"', text)
        self.assertIn('https://github.com/draarivpatel-ui/pysemvercage', text)

    def test_pyproject_declares_zero_runtime_dependencies(self):
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn("dependencies = []", text)

    def test_ci_matrix(self):
        text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        for version in ("3.9", "3.10", "3.11", "3.12", "3.13"):
            self.assertIn('"' + version + '"', text)
        self.assertIn("ubuntu-24.04", text)
        self.assertIn("python3 -m unittest discover -s tests -v", text)
        self.assertIn("scripts/check_dist.py dist", text)

    def test_publish_workflow_hardening(self):
        text = (ROOT / ".github" / "workflows" / "publish.yml").read_text(encoding="utf-8")
        self.assertIn("types: [published]", text)
        self.assertIn("id-token: write", text)
        self.assertIn("environment:", text)
        self.assertIn("name: pypi", text)
        self.assertIn("pypa/gh-action-pypi-publish@7245906fb61fa33a13554f9d5fb856fe61758086", text)
        self.assertNotIn("password:", text)
        self.assertNotIn("PYPI_TOKEN", text)


class PolicyAndModelTests(PySemverCageTestCase):
    def test_policy_names(self):
        self.assertEqual(policy_names(), ("balanced", "ci", "strict"))

    def test_get_policy_default(self):
        self.assertIs(get_policy(None), BALANCED_POLICY)

    def test_get_policy_by_name(self):
        self.assertIs(get_policy("strict"), STRICT_POLICY)
        self.assertIs(get_policy("ci"), CI_POLICY)
        self.assertIs(get_policy("balanced"), BALANCED_POLICY)

    def test_get_policy_unknown_rejected(self):
        with self.assertRaises(SemverPolicyError):
            get_policy("missing")

    def test_strict_requires_hashes_and_exact_pins(self):
        self.assertTrue(STRICT_POLICY.require_hashes)
        self.assertTrue(STRICT_POLICY.require_exact_pins)
        self.assertIn("medium", STRICT_POLICY.block_severities)

    def test_balanced_does_not_require_hashes(self):
        self.assertFalse(BALANCED_POLICY.require_hashes)
        self.assertFalse(BALANCED_POLICY.require_exact_pins)

    def test_policy_replace_creates_valid_copy(self):
        policy = BALANCED_POLICY.replace(max_major_jump=0)
        self.assertEqual(policy.max_major_jump, 0)
        self.assertEqual(BALANCED_POLICY.max_major_jump, 1)

    def test_policy_rejects_weak_hash_algorithm(self):
        with self.assertRaises(SemverPolicyError):
            SemverPolicy(allowed_hash_algorithms=("sha256", "md5"))

    def test_policy_rejects_bad_integer(self):
        with self.assertRaises(SemverPolicyError):
            SemverPolicy(max_version_bytes=1)

    def test_policy_rejects_bad_severity(self):
        with self.assertRaises(SemverPolicyError):
            SemverPolicy(block_severities=("fatal",))

    def test_policy_rejects_mutable_string_field_type(self):
        with self.assertRaises(SemverPolicyError):
            SemverPolicy(trusted_index_hosts=(42,))

    def test_finding_details_are_immutable(self):
        details = {"nested": {"value": 1}, "items": [1, 2]}
        finding = SemverFinding("PYSEMVERCAGE_TEST", "message", details=details)
        details["nested"]["value"] = 99
        self.assertEqual(finding.details["nested"]["value"], 1)
        self.assertEqual(finding.details["items"], (1, 2))
        with self.assertRaises(TypeError):
            finding.details["new"] = 1

    def test_finding_rejects_unknown_severity(self):
        with self.assertRaises(ValueError):
            SemverFinding("PYSEMVERCAGE_TEST", "message", severity="fatal")


if __name__ == "__main__":
    unittest.main()
