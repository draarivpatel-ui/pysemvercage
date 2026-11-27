"""PEP 508 and requirements.txt supply-chain audit tests."""
from __future__ import annotations

import unittest

from helpers import PySemverCageTestCase, add_case, codes, strong_hash
from pysemvercage import audit_requirement, audit_requirements_txt
from pysemvercage.audit import AUDIT_CODES
from pysemvercage.errors import PYSEMVERCAGE_ERROR_CODES as ERROR


class RequirementFindingTests(PySemverCageTestCase):
    def check_requirement_code(self, line, code, policy="balanced"):
        result = audit_requirement(line, policy)
        self.assertIn(code, codes(result), (line, codes(result)))

    def check_requirement_absent(self, line, code, policy="balanced"):
        result = audit_requirement(line, policy)
        self.assertNotIn(code, codes(result), (line, codes(result)))


class RequirementAllowTests(PySemverCageTestCase):
    def check_allowed(self, line, policy="balanced"):
        result = audit_requirement(line, policy)
        self.assertTrue(result.allowed, (line, [(finding.code, finding.severity) for finding in result.findings]))

    def check_blocked(self, line, policy="balanced"):
        result = audit_requirement(line, policy)
        self.assertFalse(result.allowed, (line, [(finding.code, finding.severity) for finding in result.findings]))


class RequirementsFileFindingTests(PySemverCageTestCase):
    def check_file_code(self, text, code, policy="balanced"):
        result = audit_requirements_txt(text, policy)
        self.assertIn(code, codes(result), (text, codes(result)))

    def check_file_allowed(self, text, policy="balanced"):
        result = audit_requirements_txt(text, policy)
        self.assertTrue(result.allowed, (text, [(finding.code, finding.severity) for finding in result.findings]))

    def check_file_blocked(self, text, policy="balanced"):
        result = audit_requirements_txt(text, policy)
        self.assertFalse(result.allowed, (text, [(finding.code, finding.severity) for finding in result.findings]))


class RequirementsBehaviorTests(PySemverCageTestCase):
    def test_strict_pinned_sha256_allowed(self):
        line = "requests==2.32.5 --hash=" + strong_hash("a")
        result = audit_requirement(line, "strict")
        self.assertTrue(result.allowed, [(finding.code, finding.severity) for finding in result.findings])

    def test_strict_pinned_sha384_allowed(self):
        line = "requests==2.32.5 --hash=sha384:" + "a" * 96
        result = audit_requirement(line, "strict")
        self.assertTrue(result.allowed, [(finding.code, finding.severity) for finding in result.findings])

    def test_strict_pinned_sha512_allowed(self):
        line = "requests==2.32.5 --hash=sha512:" + "a" * 128
        result = audit_requirement(line, "strict")
        self.assertTrue(result.allowed, [(finding.code, finding.severity) for finding in result.findings])

    def test_balanced_bounded_range_allowed(self):
        result = audit_requirement("requests>=2.0,<3.0", "balanced")
        self.assertTrue(result.allowed, [(finding.code, finding.severity) for finding in result.findings])

    def test_balanced_compatible_range_allowed(self):
        result = audit_requirement("requests~=2.32", "balanced")
        self.assertTrue(result.allowed, [(finding.code, finding.severity) for finding in result.findings])

    def test_exact_pin_without_hash_allowed_in_balanced(self):
        result = audit_requirement("requests==2.32.5", "balanced")
        self.assertTrue(result.allowed, [(finding.code, finding.severity) for finding in result.findings])

    def test_marker_is_info_and_does_not_block(self):
        result = audit_requirement('requests==2.32.5; python_version >= "3.9"', "balanced")
        self.assertTrue(result.allowed)
        self.assertIn(AUDIT_CODES["ENVIRONMENT_MARKER_PRESENT"], codes(result))

    def test_extras_parse_and_can_be_clean(self):
        result = audit_requirement("requests[socks,security]==2.32.5", "balanced")
        self.assertTrue(result.allowed, [(finding.code, finding.severity) for finding in result.findings])

    def test_bytes_input_accepted(self):
        result = audit_requirement(b"requests==2.32.5")
        self.assertTrue(result.allowed)

    def test_invalid_input_type_blocked(self):
        result = audit_requirement(None)
        self.assertFalse(result.allowed)
        self.assertIn(ERROR["INVALID_INPUT"], codes(result))

    def test_result_shape_and_counts(self):
        result = audit_requirement("requests>=2.0")
        output = result.to_dict()
        self.assertFalse(output["allowed"])
        self.assertTrue(output["blocked"])
        self.assertEqual(output["highest_severity"], "high")
        self.assertEqual(output["severity_counts"]["high"], 1)
        self.assertIn("findings", output)
        self.assertIn("stats", output)

    def test_requirements_stats(self):
        result = audit_requirements_txt("requests==1.0\nurllib3==2.0\n")
        self.assertEqual(result.stats["requirements"], 2)
        self.assertEqual(result.stats["unique_normalized_names"], 2)

    def test_empty_requirements_file_allowed(self):
        result = audit_requirements_txt("\n# comment\n   \n")
        self.assertTrue(result.allowed)
        self.assertEqual(result.stats["requirements"], 0)

    def test_inline_comment_stripped(self):
        result = audit_requirement("requests==2.32.5  # pinned release")
        self.assertTrue(result.allowed)

    def test_url_fragment_not_stripped_as_comment(self):
        result = audit_requirement("pkg @ https://example.invalid/pkg.whl#sha256=abc")
        self.assertIn(AUDIT_CODES["DIRECT_URL_REFERENCE"], codes(result))

    def test_line_continuation_joined(self):
        text = "requests>=2.0, \\\n    <3.0\n"
        result = audit_requirements_txt(text)
        self.assertTrue(result.allowed, [(finding.code, finding.severity) for finding in result.findings])

    def test_crlf_file_endings_allowed(self):
        result = audit_requirements_txt("requests==2.32.5\r\nurllib3==2.5.0\r\n")
        self.assertTrue(result.allowed, [(finding.code, finding.severity) for finding in result.findings])
        self.assertNotIn(AUDIT_CODES["CRLF_INJECTION"], codes(result))

    def test_bare_carriage_return_flagged(self):
        result = audit_requirements_txt("requests==2.32.5\rurllib3==2.5.0")
        self.assertIn(AUDIT_CODES["CRLF_INJECTION"], codes(result))

    def test_unicode_line_separator_flagged(self):
        result = audit_requirements_txt("requests==2.32.5\u2028urllib3==2.5.0")
        self.assertIn(AUDIT_CODES["LINE_SEPARATOR_INJECTION"], codes(result))

    def test_audit_result_frozen(self):
        result = audit_requirement("requests")
        with self.assertRaises(Exception):
            result.allowed = True

    def test_max_lines_bound(self):
        text = "".join("pkg{:04d}==1.0\n".format(index) for index in range(2100))
        result = audit_requirements_txt(text)
        self.assertFalse(result.allowed)
        self.assertIn(ERROR["TOO_MANY_REQUIREMENTS"], codes(result))


_specifier_cases = [
    ("requests", AUDIT_CODES["UNPINNED_DEPENDENCY"]),
    ("requests>=2.0", AUDIT_CODES["BROAD_SPECIFIER"]),
    ("requests>2.0", AUDIT_CODES["BROAD_SPECIFIER"]),
    ("requests>=0.0.0", AUDIT_CODES["BROAD_SPECIFIER"]),
    ("requests!=1.0", AUDIT_CODES["NEGATIVE_ONLY_SPECIFIER"]),
    ("requests!=1.0,!=1.1", AUDIT_CODES["NEGATIVE_ONLY_SPECIFIER"]),
    ("requests==*", AUDIT_CODES["WILDCARD_SPECIFIER"]),
    ("requests==1.*", AUDIT_CODES["WILDCARD_SPECIFIER"]),
    ("requests!=1.*", AUDIT_CODES["WILDCARD_SPECIFIER"]),
    ("requests==2.32.0a1", AUDIT_CODES["PRERELEASE_SPECIFIER"]),
    ("requests>=2.0a1,<3.0", AUDIT_CODES["PRERELEASE_SPECIFIER"]),
    ("requests==2.32.0.dev1", AUDIT_CODES["PRERELEASE_SPECIFIER"]),
    ("requests===raw-version", AUDIT_CODES["ARBITRARY_EQUALITY"]),
    ("requests><1.0", ERROR["MALFORMED_PEP440_SPECIFIER"]),
    ("requests==", ERROR["MALFORMED_PEP440_SPECIFIER"]),
]
for index, case in enumerate(_specifier_cases):
    add_case(RequirementFindingTests, "specifier_{:02d}".format(index), RequirementFindingTests.check_requirement_code, *case)

_strict_pin_cases = [
    "requests",
    "requests>=2.0,<3.0",
    "requests~=2.32",
    "requests!=1.0",
    "requests==2.*",
]
for index, line in enumerate(_strict_pin_cases):
    add_case(RequirementFindingTests, "strict_pin_required_{:02d}".format(index), RequirementFindingTests.check_requirement_code, line, AUDIT_CODES["PINNING_REQUIRED"], "strict")

_absent_broad_cases = [
    "requests>=2.0,<3.0",
    "requests~=2.32",
    "requests==2.32.5",
    "requests<=2.32.5",
]
for index, line in enumerate(_absent_broad_cases):
    add_case(RequirementFindingTests, "broad_absent_{:02d}".format(index), RequirementFindingTests.check_requirement_absent, line, AUDIT_CODES["BROAD_SPECIFIER"])

_direct_cases = [
    ("pkg @ https://example.invalid/pkg.whl", AUDIT_CODES["DIRECT_URL_REFERENCE"]),
    ("pkg @ http://example.invalid/pkg.whl", AUDIT_CODES["INSECURE_HTTP_URL"]),
    ("pkg @ https://user:pass@example.invalid/pkg.whl", AUDIT_CODES["CREDENTIALS_IN_URL"]),
    ("pkg @ https://user@example.invalid/pkg.whl", AUDIT_CODES["CREDENTIALS_IN_URL"]),
    ("pkg @ git+https://example.invalid/repo.git", AUDIT_CODES["VCS_URL_REFERENCE"]),
    ("pkg @ git+https://example.invalid/repo.git", AUDIT_CODES["MUTABLE_VCS_REFERENCE"]),
    ("pkg @ git+https://example.invalid/repo.git@v1.0", AUDIT_CODES["MUTABLE_VCS_REFERENCE"]),
    ("pkg @ hg+https://example.invalid/repo", AUDIT_CODES["VCS_URL_REFERENCE"]),
    ("pkg @ svn+https://example.invalid/repo", AUDIT_CODES["VCS_URL_REFERENCE"]),
    ("pkg @ bzr+https://example.invalid/repo", AUDIT_CODES["VCS_URL_REFERENCE"]),
    ("pkg @ file:///tmp/pkg.whl", AUDIT_CODES["LOCAL_PATH_REFERENCE"]),
    ("pkg @ ../pkg", AUDIT_CODES["LOCAL_PATH_REFERENCE"]),
    ("pkg @ ./pkg", AUDIT_CODES["LOCAL_PATH_REFERENCE"]),
    ("pkg @ /opt/pkg", AUDIT_CODES["LOCAL_PATH_REFERENCE"]),
    ("pkg @ ~/pkg", AUDIT_CODES["LOCAL_PATH_REFERENCE"]),
    ("pkg @ https://example.invalid/pkg.whl?x=1&y=2", AUDIT_CODES["SHELL_METACHARACTER"]),
    ("pkg @ https://example.invalid/pkg.whl;rm", AUDIT_CODES["SHELL_METACHARACTER"]),
]
for index, case in enumerate(_direct_cases):
    add_case(RequirementFindingTests, "direct_{:02d}".format(index), RequirementFindingTests.check_requirement_code, *case)


class DirectReferenceBehaviorTests(PySemverCageTestCase):
    def test_full_commit_vcs_has_no_mutable_revision_finding(self):
        commit = "0123456789abcdef0123456789abcdef01234567"
        result = audit_requirement("pkg @ git+https://example.invalid/repo.git@" + commit)
        self.assertIn(AUDIT_CODES["VCS_URL_REFERENCE"], codes(result))
        self.assertNotIn(AUDIT_CODES["MUTABLE_VCS_REFERENCE"], codes(result))

    def test_tag_vcs_has_mutable_revision_finding(self):
        result = audit_requirement("pkg @ git+https://example.invalid/repo.git@v1.2.3")
        self.assertIn(AUDIT_CODES["MUTABLE_VCS_REFERENCE"], codes(result))

    def test_editable_vcs_flagged(self):
        result = audit_requirement("-e git+https://example.invalid/repo.git#egg=pkg")
        self.assertIn(AUDIT_CODES["DIRECT_URL_REFERENCE"], codes(result))
        self.assertIn(AUDIT_CODES["VCS_URL_REFERENCE"], codes(result))

    def test_bare_archive_url_flagged(self):
        result = audit_requirement("https://example.invalid/pkg-1.0-py3-none-any.whl")
        self.assertIn(AUDIT_CODES["DIRECT_URL_REFERENCE"], codes(result))

    def test_bare_local_archive_flagged(self):
        result = audit_requirement("./pkg-1.0.tar.gz")
        self.assertIn(AUDIT_CODES["LOCAL_PATH_REFERENCE"], codes(result))


_hash_cases = [
    ("pkg==1.0 --hash=md5:" + "a" * 32, AUDIT_CODES["WEAK_HASH"]),
    ("pkg==1.0 --hash=sha1:" + "a" * 40, AUDIT_CODES["WEAK_HASH"]),
    ("pkg==1.0 --hash=sha224:" + "a" * 56, AUDIT_CODES["UNSUPPORTED_HASH_ALGORITHM"]),
    ("pkg==1.0 --hash=sha256:" + "a" * 63, AUDIT_CODES["INVALID_HASH"]),
    ("pkg==1.0 --hash=sha256:" + "z" * 64, AUDIT_CODES["INVALID_HASH"]),
    ("pkg==1.0 --hash=sha256", AUDIT_CODES["UNSUPPORTED_HASH_ALGORITHM"]),
    ("pkg==1.0 --hash=sha256:" + "a" * 64 + " extra", AUDIT_CODES["INVALID_HASH"]),
]
for index, case in enumerate(_hash_cases):
    add_case(RequirementFindingTests, "hash_{:02d}".format(index), RequirementFindingTests.check_requirement_code, *case)


class HashBehaviorTests(PySemverCageTestCase):
    def test_strict_missing_hash(self):
        result = audit_requirement("pkg==1.0", "strict")
        self.assertIn(AUDIT_CODES["MISSING_HASH"], codes(result))

    def test_balanced_missing_hash_not_required(self):
        result = audit_requirement("pkg==1.0", "balanced")
        self.assertNotIn(AUDIT_CODES["MISSING_HASH"], codes(result))

    def test_strong_hash_counts(self):
        digest = "a" * 64
        result = audit_requirements_txt("pkg==1.0 --hash=sha256:" + digest + "\nother==2.0 --hash=sha256:" + digest + "\n")
        self.assertEqual(result.stats["strong_hashes"], 2)

    def test_multiple_hashes_accepted_when_one_strong(self):
        digest = "a" * 64
        result = audit_requirement("pkg==1.0 --hash=sha256:" + digest + " --hash=sha512:" + digest * 2, "strict")
        self.assertTrue(result.allowed, [(finding.code, finding.severity) for finding in result.findings])

    def test_weak_hash_blocks_even_with_strong_hash(self):
        result = audit_requirement("pkg==1.0 --hash=sha256:" + "a" * 64 + " --hash=md5:" + "b" * 32, "balanced")
        self.assertFalse(result.allowed)
        self.assertIn(AUDIT_CODES["WEAK_HASH"], codes(result))


_option_cases = [
    ("--extra-index-url https://extra.invalid/simple\n", AUDIT_CODES["EXTRA_INDEX_URL"]),
    ("--extra-index-url=https://extra.invalid/simple\n", AUDIT_CODES["EXTRA_INDEX_URL"]),
    ("--index-url https://untrusted.invalid/simple\n", AUDIT_CODES["UNTRUSTED_INDEX_HOST"]),
    ("--index-url http://pypi.org/simple\n", AUDIT_CODES["INSECURE_HTTP_URL"]),
    ("--index-url https://user:pass@pypi.org/simple\n", AUDIT_CODES["CREDENTIALS_IN_URL"]),
    ("--trusted-host pypi.org\n", AUDIT_CODES["TRUSTED_HOST"]),
    ("--trusted-host=internal.invalid\n", AUDIT_CODES["TRUSTED_HOST"]),
    ("--no-verify\n", AUDIT_CODES["NO_VERIFY"]),
    ("--pre\n", AUDIT_CODES["PRERELEASE_ENABLEMENT"]),
    ("--find-links https://artifacts.invalid/packages\n", AUDIT_CODES["FIND_LINKS"]),
    ("-f https://artifacts.invalid/packages\n", AUDIT_CODES["FIND_LINKS"]),
    ("--find-links ./packages\n", AUDIT_CODES["FIND_LINKS"]),
    ("-r ../requirements.txt\n", AUDIT_CODES["REQUIREMENT_TRAVERSAL"]),
    ("-r ../../requirements.txt\n", AUDIT_CODES["REQUIREMENT_TRAVERSAL"]),
    ("--requirement /etc/requirements.txt\n", AUDIT_CODES["REQUIREMENT_TRAVERSAL"]),
    ("-c ../constraints.txt\n", AUDIT_CODES["REQUIREMENT_TRAVERSAL"]),
    ("--constraint https://example.invalid/constraints.txt\n", AUDIT_CODES["REQUIREMENT_TRAVERSAL"]),
    ("--definitely-unknown-option\n", AUDIT_CODES["UNKNOWN_PIP_OPTION"]),
]
for index, case in enumerate(_option_cases):
    add_case(RequirementsFileFindingTests, "option_{:02d}".format(index), RequirementsFileFindingTests.check_file_code, *case)


class OptionBehaviorTests(PySemverCageTestCase):
    def test_trusted_pypi_index_allowed(self):
        result = audit_requirements_txt("--index-url https://pypi.org/simple\nrequests==2.32.5\n")
        self.assertTrue(result.allowed, [(finding.code, finding.severity) for finding in result.findings])

    def test_extra_index_always_blocks_balanced(self):
        result = audit_requirements_txt("--extra-index-url https://pypi.org/simple\nrequests==2.32.5\n")
        self.assertFalse(result.allowed)

    def test_require_hashes_line_info_only(self):
        result = audit_requirements_txt("--require-hashes\n")
        self.assertTrue(result.allowed)
        self.assertIn(AUDIT_CODES["MISSING_HASH"], codes(result))

    def test_relative_include_low_severity(self):
        result = audit_requirements_txt("-r more-requirements.txt\n")
        findings = [finding for finding in result.findings if finding.code == AUDIT_CODES["REQUIREMENT_TRAVERSAL"]]
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "low")
        self.assertTrue(result.allowed)

    def test_benign_option_ignored(self):
        result = audit_requirements_txt("--no-deps\nrequests==1.0\n")
        self.assertTrue(result.allowed, [(finding.code, finding.severity) for finding in result.findings])

    def test_missing_option_value_flagged(self):
        result = audit_requirements_txt("--index-url\n")
        self.assertIn(ERROR["MALFORMED_REQUIREMENT"], codes(result))


_name_file_cases = [
    ("my_pkg==1.0\nmy-pkg==1.0\n", AUDIT_CODES["NAME_NORMALIZATION_COLLISION"]),
    ("my.pkg==1.0\nmy-pkg==1.0\n", AUDIT_CODES["NAME_NORMALIZATION_COLLISION"]),
    ("My_Pkg==1.0\nmy-pkg==1.0\n", AUDIT_CODES["NAME_NORMALIZATION_COLLISION"]),
    ("my-pkg==1.0\nmy-pkg==1.0\n", AUDIT_CODES["DUPLICATE_REQUIREMENT"]),
    ("my-pkg==1.0\nmy-pkg==2.0\n", AUDIT_CODES["DUPLICATE_CONFLICTING_ENTRY"]),
]
for index, case in enumerate(_name_file_cases):
    add_case(RequirementsFileFindingTests, "name_file_{:02d}".format(index), RequirementsFileFindingTests.check_file_code, *case)

_name_line_cases = [
    ("internal-tool==1.0", AUDIT_CODES["PRIVATE_PACKAGE_NAME"]),
    ("corp-service==1.0", AUDIT_CODES["PRIVATE_PACKAGE_NAME"]),
    ("private-client==1.0", AUDIT_CODES["PRIVATE_PACKAGE_NAME"]),
    ("company-api==1.0", AUDIT_CODES["PRIVATE_PACKAGE_NAME"]),
    ("r\u0435quests==1.0", AUDIT_CODES["NON_ASCII_PACKAGE_NAME"]),
    ("r\u0435quests==1.0", AUDIT_CODES["HOMOGLYPH_PACKAGE_NAME"]),
    ("pkg\u202ename==1.0", AUDIT_CODES["BIDI_PACKAGE_NAME"]),
    ("\uff50kg==1.0", AUDIT_CODES["HOMOGLYPH_PACKAGE_NAME"]),
]
for index, case in enumerate(_name_line_cases):
    add_case(RequirementFindingTests, "name_line_{:02d}".format(index), RequirementFindingTests.check_requirement_code, *case)

_injection_cases = [
    ("pkg==1.0\x00", ERROR["NUL_BYTE"]),
    ("pkg==1.0\x01", ERROR["CONTROL_CHARACTER"]),
    ("pkg==1.0\x7f", ERROR["CONTROL_CHARACTER"]),
    ("pkg==1.0\u202e", ERROR["FORMAT_CHARACTER"]),
    ("pkg==1.0\u200b", ERROR["FORMAT_CHARACTER"]),
    ("pkg==1.0\nother==2.0", AUDIT_CODES["CRLF_INJECTION"]),
    ("pkg==1.0\rother==2.0", AUDIT_CODES["CRLF_INJECTION"]),
]
for index, case in enumerate(_injection_cases):
    add_case(RequirementFindingTests, "injection_{:02d}".format(index), RequirementFindingTests.check_requirement_code, *case)


class RequirementsPipCompatibilityRegressionTests(PySemverCageTestCase):
    def test_concatenated_continuation_cannot_hide_extra_index(self):
        result = audit_requirements_txt("--extra-index-\\\nurl https://evil.invalid/simple\n")
        self.assertIn(AUDIT_CODES["EXTRA_INDEX_URL"], codes(result))
        self.assertFalse(result.allowed)

    def test_unambiguous_long_option_abbreviations_are_audited(self):
        cases = [
            ("--extra-index https://evil.invalid/simple\n", AUDIT_CODES["EXTRA_INDEX_URL"]),
            ("--index https://evil.invalid/simple\n", AUDIT_CODES["UNTRUSTED_INDEX_HOST"]),
            ("--trusted evil.invalid\n", AUDIT_CODES["TRUSTED_HOST"]),
        ]
        for text, code in cases:
            with self.subTest(text=text):
                self.assertIn(code, codes(audit_requirements_txt(text)))

    def test_every_option_on_an_option_line_is_audited(self):
        result = audit_requirements_txt("--pre --extra-index-url https://evil.invalid/simple\n")
        self.assertIn(AUDIT_CODES["PRERELEASE_ENABLEMENT"], codes(result))
        self.assertIn(AUDIT_CODES["EXTRA_INDEX_URL"], codes(result))

    def test_attached_short_option_values_are_audited(self):
        cases = [
            ("-r../x\n", AUDIT_CODES["REQUIREMENT_TRAVERSAL"]),
            ("-c../x\n", AUDIT_CODES["REQUIREMENT_TRAVERSAL"]),
            ("-ihttps://evil.invalid/simple\n", AUDIT_CODES["UNTRUSTED_INDEX_HOST"]),
            ("-fhttps://evil.invalid/links\n", AUDIT_CODES["FIND_LINKS"]),
        ]
        for text, code in cases:
            with self.subTest(text=text):
                self.assertIn(code, codes(audit_requirements_txt(text)))

    def test_attached_editable_vcs_target_is_audited_as_direct_reference(self):
        result = audit_requirements_txt("-egit+https://evil.invalid/repo.git\n")
        self.assertIn(AUDIT_CODES["MUTABLE_VCS_REFERENCE"], codes(result))
        self.assertNotIn(AUDIT_CODES["UNPINNED_DEPENDENCY"], codes(result))

    def test_value_taking_option_consumes_dash_prefixed_value(self):
        result = audit_requirements_txt("--index-url --pre\n")
        self.assertNotIn(AUDIT_CODES["PRERELEASE_ENABLEMENT"], codes(result))
        self.assertIn(ERROR["MALFORMED_REQUIREMENT"], codes(result))

    def test_findings_cap_fails_closed_instead_of_hiding_later_critical_findings(self):
        from pysemvercage import SemverPolicy

        policy = SemverPolicy(max_findings=5)
        text = "--unknown-a\n--unknown-b\n--unknown-c\n--unknown-d\n--unknown-e\n--extra-index-url https://evil.invalid/simple\n"
        result = audit_requirements_txt(text, policy)
        self.assertFalse(result.allowed)
        self.assertIn(AUDIT_CODES["MAX_FINDINGS"], codes(result))

    def test_local_find_links_is_blocked_in_balanced_policy(self):
        result = audit_requirements_txt("--find-links ./packages\n", "balanced")
        self.assertFalse(result.allowed)
        self.assertIn(AUDIT_CODES["FIND_LINKS"], codes(result))


if __name__ == "__main__":
    unittest.main()
