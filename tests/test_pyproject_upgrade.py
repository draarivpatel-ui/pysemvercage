"""pyproject.toml auditing, bounded TOML parsing, and upgrade gate tests."""
from __future__ import annotations

import unittest

from helpers import PySemverCageTestCase, add_case, codes
from pysemvercage import TomlParseError, audit_pyproject, audit_upgrade
from pysemvercage.audit import AUDIT_CODES
from pysemvercage.errors import PYSEMVERCAGE_ERROR_CODES as ERROR
from pysemvercage.tomlmini import loads as toml_loads


class TomlValidTests(PySemverCageTestCase):
    def test_basic_strings(self):
        document = toml_loads('name = "demo"\npath = "a\\nb"\nquote = "a\\"b"\n')
        self.assertEqual(document["name"], "demo")
        self.assertEqual(document["path"], "a\nb")
        self.assertEqual(document["quote"], 'a"b')

    def test_literal_strings(self):
        document = toml_loads("path = 'a\\nb'\n")
        self.assertEqual(document["path"], "a\\nb")

    def test_multiline_basic_string(self):
        document = toml_loads('text = """\nfirst\nsecond\n"""\n')
        self.assertEqual(document["text"], "first\nsecond\n")

    def test_multiline_literal_string(self):
        document = toml_loads("text = '''\nfirst\\nsecond\n'''\n")
        self.assertEqual(document["text"], "first\\nsecond\n")

    def test_unicode_escape(self):
        document = toml_loads('text = "\\u0041\\U00000042"\n')
        self.assertEqual(document["text"], "AB")

    def test_numbers(self):
        document = toml_loads("a = 1\nb = -2\nc = 0x10\nd = 0o10\ne = 0b10\nf = 1.5\ng = 1e3\nh = 1_000\n")
        self.assertEqual(document["a"], 1)
        self.assertEqual(document["b"], -2)
        self.assertEqual(document["c"], 16)
        self.assertEqual(document["d"], 8)
        self.assertEqual(document["e"], 2)
        self.assertEqual(document["f"], 1.5)
        self.assertEqual(document["g"], 1000.0)
        self.assertEqual(document["h"], 1000)

    def test_booleans(self):
        document = toml_loads("yes = true\nno = false\n")
        self.assertEqual(document["yes"], True)
        self.assertEqual(document["no"], False)

    def test_arrays_and_comments(self):
        document = toml_loads('values = [\n  "a", # first\n  "b",\n]\n')
        self.assertEqual(document["values"], ["a", "b"])

    def test_inline_table(self):
        document = toml_loads('point = {x = 1, y = 2}\n')
        self.assertEqual(document["point"], {"x": 1, "y": 2})

    def test_dotted_key(self):
        document = toml_loads('project.name = "demo"\n')
        self.assertEqual(document["project"]["name"], "demo")

    def test_table_header(self):
        document = toml_loads('[project]\nname = "demo"\n')
        self.assertEqual(document["project"]["name"], "demo")

    def test_nested_table_header(self):
        document = toml_loads('[project.optional-dependencies]\ntest = ["pytest"]\n')
        self.assertEqual(document["project"]["optional-dependencies"]["test"], ["pytest"])

    def test_array_table(self):
        document = toml_loads('[[items]]\nname = "a"\n[[items]]\nname = "b"\n')
        self.assertEqual(document["items"], [{"name": "a"}, {"name": "b"}])

    def test_quoted_key(self):
        document = toml_loads('"quoted key" = 1\n')
        self.assertEqual(document["quoted key"], 1)

    def test_crlf(self):
        document = toml_loads('[project]\r\nname = "demo"\r\n')
        self.assertEqual(document["project"]["name"], "demo")


class TomlInvalidTests(PySemverCageTestCase):
    def check_invalid(self, text):
        with self.assertRaises(TomlParseError):
            toml_loads(text)


class PyprojectAuditTests(PySemverCageTestCase):
    def check_pyproject_code(self, document, code, policy="balanced"):
        result = audit_pyproject(document, policy)
        self.assertIn(code, codes(result), (document, codes(result)))


class PyprojectBehaviorTests(PySemverCageTestCase):
    def test_clean_pyproject_balanced_allowed(self):
        document = """
[build-system]
requires = ["setuptools==80.9.0"]
build-backend = "setuptools.build_meta"

[project]
name = "demo"
version = "1.0.0"
dependencies = ["requests==2.32.5"]

[project.optional-dependencies]
test = ["pytest==8.4.2"]
"""
        result = audit_pyproject(document, "balanced")
        self.assertTrue(result.allowed, [(finding.code, finding.severity, finding.source) for finding in result.findings])
        self.assertEqual(result.stats["requirements"], 3)

    def test_dict_input_matches_text_input(self):
        text = '[project]\ndependencies = ["requests>=2.0"]\n'
        from_text = audit_pyproject(text)
        from_dict = audit_pyproject({"project": {"dependencies": ["requests>=2.0"]}})
        self.assertEqual(codes(from_text), codes(from_dict))

    def test_invalid_toml_is_blocked_not_raised(self):
        result = audit_pyproject('[project\ndependencies = ["x"]\n')
        self.assertFalse(result.allowed)
        self.assertIn(ERROR["MALFORMED_PYPROJECT"], codes(result))

    def test_invalid_input_type_is_blocked_not_raised(self):
        result = audit_pyproject(42)
        self.assertFalse(result.allowed)
        self.assertIn(ERROR["MALFORMED_PYPROJECT"], codes(result))

    def test_invalid_mapping_shape_blocked(self):
        result = audit_pyproject({"project": {"dependencies": "requests"}})
        self.assertFalse(result.allowed)
        self.assertIn(AUDIT_CODES["INVALID_PYPROJECT_SHAPE"], codes(result))

    def test_sources_are_attributed(self):
        result = audit_pyproject('[project]\ndependencies = ["requests>=2.0"]\n')
        sources = [finding.source for finding in result.findings]
        self.assertIn("project.dependencies[0]", sources)

    def test_duplicate_collision_across_sections(self):
        text = '[build-system]\nrequires=["my_pkg==1.0"]\n[project]\ndependencies=["my-pkg==1.0"]\n'
        result = audit_pyproject(text)
        self.assertIn(AUDIT_CODES["NAME_NORMALIZATION_COLLISION"], codes(result))


class UpgradeFindingTests(PySemverCageTestCase):
    def check_upgrade_code(self, from_version, to_version, code, policy="balanced"):
        result = audit_upgrade(from_version, to_version, policy)
        self.assertIn(code, codes(result), (from_version, to_version, codes(result)))


class UpgradeBehaviorTests(PySemverCageTestCase):
    def test_normal_patch_upgrade_allowed(self):
        result = audit_upgrade("1.2.3", "1.2.4", "balanced")
        self.assertTrue(result.allowed, [(finding.code, finding.severity) for finding in result.findings])
        self.assertEqual(result.stats["version_system"], "semver")

    def test_normal_minor_upgrade_allowed(self):
        result = audit_upgrade("1.2.3", "1.3.0", "balanced")
        self.assertTrue(result.allowed)

    def test_one_major_upgrade_allowed_in_balanced(self):
        result = audit_upgrade("1.2.3", "2.0.0", "balanced")
        self.assertTrue(result.allowed)

    def test_one_major_upgrade_blocked_in_strict(self):
        result = audit_upgrade("1.2.3", "2.0.0", "strict")
        self.assertFalse(result.allowed)
        self.assertIn(AUDIT_CODES["MAJOR_VERSION_JUMP"], codes(result))

    def test_equal_version_allowed(self):
        result = audit_upgrade("1.2.3", "1.2.3")
        self.assertTrue(result.allowed)

    def test_pep440_post_upgrade_allowed(self):
        result = audit_upgrade("1.0", "1.0.post1")
        self.assertTrue(result.allowed)
        self.assertEqual(result.stats["version_system"], "pep440")

    def test_invalid_versions_blocked_not_raised(self):
        result = audit_upgrade("not a version", "also not a version")
        self.assertFalse(result.allowed)
        self.assertIn(AUDIT_CODES["INVALID_UPGRADE_INPUT"], codes(result))

    def test_prerelease_to_stable_is_transition_free(self):
        result = audit_upgrade("1.2.0rc1", "1.2.0")
        self.assertTrue(result.allowed, [(finding.code, finding.severity) for finding in result.findings])

    def test_result_shape(self):
        result = audit_upgrade("2.0.0", "1.0.0")
        output = result.to_dict()
        self.assertFalse(output["allowed"])
        self.assertEqual(output["highest_severity"], "critical")
        self.assertIn("comparison", output["stats"])


_toml_invalid_cases = [
    "[project\nname='x'\n",
    "name = 'unterminated\n",
    'name = "unterminated\n',
    "name = [\n",
    "name = {x = 1\n",
    "name = truex\n",
    "name = 01__2\n",
    "name = _1\n",
    "name = 1_\n",
    "name = 0xzz\n",
    "name = @@@\n",
    "name = 1 extra\n",
    "a = 1\na = 2\n",
    "[a]\n[a]\n",
    "a = {b = 1, b = 2}\n",
    'a = "\\ud800"\n',
    "a = \x01\n",
    "a = [\x01]\n",
    "= 1\n",
    "a 1\n",
]
for index, text in enumerate(_toml_invalid_cases):
    add_case(TomlInvalidTests, "invalid_{:02d}".format(index), TomlInvalidTests.check_invalid, text)

_pyproject_cases = [
    ('[project]\ndependencies=["requests"]\n', AUDIT_CODES["UNPINNED_DEPENDENCY"]),
    ('[project]\ndependencies=["requests>=2.0"]\n', AUDIT_CODES["BROAD_SPECIFIER"]),
    ('[project]\ndependencies=["requests==2.*"]\n', AUDIT_CODES["WILDCARD_SPECIFIER"]),
    ('[project]\ndependencies=["requests!=2.0"]\n', AUDIT_CODES["NEGATIVE_ONLY_SPECIFIER"]),
    ('[project]\ndependencies=["requests==2.0a1"]\n', AUDIT_CODES["PRERELEASE_SPECIFIER"]),
    ('[project]\ndependencies=["pkg @ git+https://example.invalid/repo.git"]\n', AUDIT_CODES["VCS_URL_REFERENCE"]),
    ('[project]\ndependencies=["pkg @ https://user:pass@example.invalid/pkg.whl"]\n', AUDIT_CODES["CREDENTIALS_IN_URL"]),
    ('[project.optional-dependencies]\ntest=["pytest"]\n', AUDIT_CODES["UNPINNED_DEPENDENCY"]),
    ('[build-system]\nrequires=["setuptools>=61"]\n', AUDIT_CODES["BROAD_SPECIFIER"]),
    ('[build-system]\nrequires=["setuptools"]\n', AUDIT_CODES["UNPINNED_DEPENDENCY"]),
    ('[project]\ndependencies=["internal-tool==1.0"]\n', AUDIT_CODES["PRIVATE_PACKAGE_NAME"]),
    ('[project]\ndependencies=["pkg @ file:///tmp/pkg.whl"]\n', AUDIT_CODES["LOCAL_PATH_REFERENCE"]),
]
for index, case in enumerate(_pyproject_cases):
    add_case(PyprojectAuditTests, "pyproject_{:02d}".format(index), PyprojectAuditTests.check_pyproject_code, *case)

_upgrade_cases = [
    ("2.0.0", "1.0.0", AUDIT_CODES["DOWNGRADE_ATTACK"], "balanced"),
    ("1.0.0", "1.0.0-rc.1", AUDIT_CODES["PRERELEASE_TRANSITION"], "balanced"),
    ("1.0.0-rc.1", "1.0.0-rc.2", AUDIT_CODES["PRERELEASE_TRANSITION"], "balanced"),
    ("1.0.0+build1", "1.0.0+build2", AUDIT_CODES["BUILD_METADATA_CHANGE"], "balanced"),
    ("1.0.0+build1", "1.0.1+build2", AUDIT_CODES["BUILD_METADATA_CHANGE"], "balanced"),
    ("1.0.0", "3.0.0", AUDIT_CODES["MAJOR_VERSION_JUMP"], "balanced"),
    ("1.0", "2!1.0", AUDIT_CODES["EPOCH_CHANGE"], "balanced"),
    ("1.0+local", "1.0+other", AUDIT_CODES["LOCAL_VERSION_CHANGE"], "balanced"),
    ("1.0+local", "1.0.1+other", AUDIT_CODES["LOCAL_VERSION_CHANGE"], "balanced"),
    ("1.0", "2.0a1", AUDIT_CODES["PRERELEASE_TRANSITION"], "balanced"),
    ("1.0", "1.0.dev1", AUDIT_CODES["DOWNGRADE_ATTACK"], "balanced"),
]
for index, case in enumerate(_upgrade_cases):
    add_case(UpgradeFindingTests, "upgrade_{:02d}".format(index), UpgradeFindingTests.check_upgrade_code, *case)


if __name__ == "__main__":
    unittest.main()
