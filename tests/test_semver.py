"""Strict SemVer parser, comparator, specifier, and resource-bound tests."""
from __future__ import annotations

import dataclasses
import time
import unittest

from helpers import PySemverCageTestCase, add_case
from pysemvercage import SemVer, SemverParseError, SemverSpecifierError, compare_semver, parse_semver, satisfies_semver


class SemverValidParseTests(PySemverCageTestCase):
    def check_valid(self, text, major, minor, patch, prerelease=(), build=()):
        parsed = parse_semver(text)
        self.assertEqual(parsed.major, major)
        self.assertEqual(parsed.minor, minor)
        self.assertEqual(parsed.patch, patch)
        self.assertEqual(parsed.prerelease, tuple(prerelease))
        self.assertEqual(parsed.build, tuple(build))
        self.assertEqual(parsed.canonical(), text)
        self.assertEqual(str(parsed), text)
        again = parse_semver(parsed)
        self.assertIs(again, parsed)


class SemverInvalidParseTests(PySemverCageTestCase):
    def check_invalid(self, text):
        with self.assertRaises(SemverParseError):
            parse_semver(text)


class SemverComparisonTests(PySemverCageTestCase):
    def check_compare(self, left, right, expected):
        self.assertEqual(compare_semver(left, right), expected, (left, right))
        self.assertEqual(compare_semver(right, left), -expected, (right, left))


class SemverSpecifierTests(PySemverCageTestCase):
    def check_specifier(self, version, specifier, expected):
        self.assertEqual(satisfies_semver(version, specifier), expected, (version, specifier))


class SemverInvalidSpecifierTests(PySemverCageTestCase):
    def check_invalid_specifier(self, specifier):
        with self.assertRaises(SemverSpecifierError):
            satisfies_semver("1.2.3", specifier)


class SemverModelTests(PySemverCageTestCase):
    def test_frozen_instance_rejects_assignment(self):
        parsed = parse_semver("1.2.3")
        with self.assertRaises(dataclasses.FrozenInstanceError):
            parsed.major = 4

    def test_frozen_instance_rejects_object_setattr(self):
        parsed = parse_semver("1.2.3")
        with self.assertRaises(dataclasses.FrozenInstanceError):
            object.__setattr__(parsed, "major", 4)

    def test_frozen_instance_rejects_reinitialization(self):
        parsed = parse_semver("1.2.3")
        with self.assertRaises(dataclasses.FrozenInstanceError):
            parsed.__init__(4, 5, 6)

    def test_to_dict_shape(self):
        parsed = parse_semver("1.2.3-alpha.1+build.5")
        output = parsed.to_dict()
        self.assertEqual(output["major"], 1)
        self.assertEqual(output["prerelease"], ["alpha", "1"])
        self.assertEqual(output["build"], ["build", "5"])
        self.assertTrue(output["is_prerelease"])

    def test_manual_model_tuple_copy(self):
        parsed = SemVer(1, 2, 3, ["alpha"], ["build"])
        self.assertEqual(parsed.prerelease, ("alpha",))
        self.assertEqual(parsed.build, ("build",))

    def test_zero_is_valid_numeric_identifier(self):
        parsed = parse_semver("1.0.0-0")
        self.assertEqual(parsed.prerelease, ("0",))

    def test_build_numeric_leading_zero_is_allowed(self):
        parsed = parse_semver("1.0.0+001")
        self.assertEqual(parsed.build, ("001",))

    def test_prerelease_alphanumeric_leading_zero_is_allowed(self):
        parsed = parse_semver("1.0.0-01a")
        self.assertEqual(parsed.prerelease, ("01a",))

    def test_type_error_is_typed_parse_error(self):
        with self.assertRaises(SemverParseError):
            parse_semver(None)

    def test_bytes_are_not_accepted_as_text(self):
        with self.assertRaises(SemverParseError):
            parse_semver(b"1.2.3")

    def test_scanner_is_linear_for_repeated_prerelease_dots(self):
        hostile = "1.0.0-" + ".".join("a" for _ in range(31))
        start = time.perf_counter()
        parse_semver(hostile)
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, 0.05)

    def test_scanner_rejects_many_identifiers_by_bound(self):
        hostile = "1.0.0-" + ".".join("a" for _ in range(33))
        with self.assertRaises(SemverParseError):
            parse_semver(hostile)

    def test_scanner_is_fast_for_long_valid_identifier(self):
        hostile = "1.0.0-" + ("a" * 64)
        start = time.perf_counter()
        parse_semver(hostile)
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, 0.05)

    def test_oversized_numeric_component_rejected(self):
        with self.assertRaises(SemverParseError):
            parse_semver("2147483648.0.0")

    def test_maximum_numeric_component_accepted(self):
        parsed = parse_semver("2147483647.0.0")
        self.assertEqual(parsed.major, 2147483647)

    def test_empty_specifier_matches_stable(self):
        self.assertTrue(satisfies_semver("1.2.3", ""))

    def test_empty_specifier_does_not_match_prerelease(self):
        self.assertFalse(satisfies_semver("1.2.3-alpha", ""))


_valid_core_cases = []
for major, minor, patch in (
    (0, 0, 0),
    (0, 0, 1),
    (0, 1, 0),
    (1, 0, 0),
    (1, 2, 3),
    (2, 10, 30),
    (10, 0, 0),
    (100, 200, 300),
    (2147483647, 0, 0),
    (0, 2147483647, 0),
    (0, 0, 2147483647),
):
    _valid_core_cases.append(("core_{}_{}_{}".format(major, minor, patch), "{}.{}.{}".format(major, minor, patch), major, minor, patch, (), ()))
for _index, _case in enumerate(_valid_core_cases):
    add_case(SemverValidParseTests, "valid_" + _case[0], SemverValidParseTests.check_valid, *_case[1:])

_valid_prereleases = [
    "alpha",
    "alpha.1",
    "alpha.beta",
    "0",
    "0.1",
    "x-y-z",
    "A-Z.a-9",
    "a" * 64,
    "alpha." + ("b" * 64),
    "alpha-01",
    "01a",
    "a.b.c.d.e",
    "alpha.0.beta",
    "-",
    "a.-",
    "alpha..beta".replace("..", ".0."),
]
for index, prerelease in enumerate(_valid_prereleases):
    text = "1.2.3-" + prerelease
    add_case(
        SemverValidParseTests,
        "valid_prerelease_{:02d}".format(index),
        SemverValidParseTests.check_valid,
        text,
        1,
        2,
        3,
        tuple(prerelease.split(".")),
        (),
    )

_valid_builds = [
    "build",
    "001",
    "build.001",
    "a-b-c",
    "0.1.2",
    "A-Z.a-9",
    "b" * 64,
    "build." + ("c" * 64),
    "x.y.z.w",
    "-",
    "a.-",
]
for index, build in enumerate(_valid_builds):
    text = "1.2.3+" + build
    add_case(
        SemverValidParseTests,
        "valid_build_{:02d}".format(index),
        SemverValidParseTests.check_valid,
        text,
        1,
        2,
        3,
        (),
        tuple(build.split(".")),
    )

_valid_combined = [
    ("0.0.0-alpha+build", 0, 0, 0, ("alpha",), ("build",)),
    ("1.2.3-alpha.1+001", 1, 2, 3, ("alpha", "1"), ("001",)),
    ("10.20.30-x-y-z.01a+a-b-c.001", 10, 20, 30, ("x-y-z", "01a"), ("a-b-c", "001")),
]
for index, case in enumerate(_valid_combined):
    add_case(SemverValidParseTests, "valid_combined_{:02d}".format(index), SemverValidParseTests.check_valid, *case)

_invalid_versions = [
    "",
    "1",
    "1.2",
    "1.2.3.4",
    "1..3",
    ".1.2",
    "1.2.",
    "a.b.c",
    "1.2.x",
    "-1.2.3",
    "+1.2.3",
    "01.2.3",
    "00.2.3",
    "1.02.3",
    "1.2.03",
    "1.2.3-01",
    "1.2.3-alpha.01",
    "1.2.3-",
    "1.2.3+",
    "1.2.3-+build",
    "1.2.3-alpha+",
    "1.2.3-alpha+build+extra",
    "1.2.3+build+extra",
    "1.2.3 alpha",
    "1.2.3\talpha",
    "1.2.3\nalpha",
    "1.2.3\ralpha",
    " 1.2.3",
    "1.2.3 ",
    "v1.2.3",
    "1.2.3-alpha beta",
    "1.2.3-alpha_beta",
    "1.2.3-alpha/beta",
    "1.2.3-alpha\\beta",
    "1.2.3-alpha+beta_gamma",
    "1.2.3-alpha..beta",
    "1.2.3+.beta",
    "1.2.3+alpha.",
    "1.2.3-alphaé",
    "1.2.3+é",
    "é.2.3",
    "1.2.3\x00alpha",
    "1.2.3\x01alpha",
    "1.2.3\x7falpha",
    "1.2.3-\ud800",
    "1.2.3-alpha" + ("a" * 65),
    "1.2.3+" + ("a" * 65),
    "2147483648.0.0",
    "0.2147483648.0",
    "0.0.2147483648",
    "1.2.3-2147483648",
]
for index, text in enumerate(_invalid_versions):
    add_case(SemverInvalidParseTests, "invalid_{:02d}".format(index), SemverInvalidParseTests.check_invalid, text)

for character_name, character in (
    ("space", " "),
    ("tab", "\t"),
    ("newline", "\n"),
    ("carriage_return", "\r"),
    ("nul", "\x00"),
    ("unit_separator", "\x1f"),
    ("delete", "\x7f"),
    ("bidi_override", "\u202e"),
    ("zero_width", "\u200b"),
):
    add_case(
        SemverInvalidParseTests,
        "invalid_injected_" + character_name,
        SemverInvalidParseTests.check_invalid,
        "1.2.3-" + character + "alpha",
    )

_spec_order = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0"]
for left_index, left in enumerate(_spec_order):
    for right_index, right in enumerate(_spec_order):
        expected = (left_index > right_index) - (left_index < right_index)
        add_case(
            SemverComparisonTests,
            "precedence_{}_{}".format(left_index, right_index),
            SemverComparisonTests.check_compare,
            left,
            right,
            expected,
        )

_comparison_cases = [
    ("1.0.0", "2.0.0", -1),
    ("2.0.0", "1.0.0", 1),
    ("1.1.0", "1.2.0", -1),
    ("1.0.1", "1.0.2", -1),
    ("1.0.0+build1", "1.0.0+build2", 0),
    ("1.0.0-alpha+zz", "1.0.0-alpha+aa", 0),
    ("1.0.0-1", "1.0.0-alpha", -1),
    ("1.0.0-alpha", "1.0.0-1", 1),
    ("1.0.0-a", "1.0.0-b", -1),
    ("1.0.0-a.b", "1.0.0-a", 1),
    ("1.0.0-a.1", "1.0.0-a.2", -1),
    ("1.0.0-2", "1.0.0-10", -1),
]
for index, case in enumerate(_comparison_cases):
    add_case(SemverComparisonTests, "compare_extra_{:02d}".format(index), SemverComparisonTests.check_compare, *case)

_specifier_cases = [
    ("1.2.3", "1.2.3", True),
    ("1.2.3+build", "1.2.3", True),
    ("1.2.4", "1.2.3", False),
    ("1.2.3", "=1.2.3", True),
    ("1.2.3", "==1.2.3", True),
    ("1.2.4", "!=1.2.3", True),
    ("1.2.3", "!=1.2.3", False),
    ("1.2.3", ">1.2.2", True),
    ("1.2.2", ">1.2.2", False),
    ("1.2.3", ">=1.2.3", True),
    ("1.2.2", ">=1.2.3", False),
    ("1.2.3", "<1.2.4", True),
    ("1.2.4", "<1.2.4", False),
    ("1.2.3", "<=1.2.3", True),
    ("1.2.4", "<=1.2.3", False),
    ("1.2.3", ">=1.0.0 <2.0.0", True),
    ("2.0.0", ">=1.0.0 <2.0.0", False),
    ("1.2.3", ">=1.0.0,<2.0.0", True),
    ("0.9.9", ">=1.0.0,<2.0.0", False),
    ("1.2.3", "*", True),
    ("1.2.3", "x", True),
    ("1.2.3", "1.x", True),
    ("2.0.0", "1.x", False),
    ("1.2.3", "1.2.x", True),
    ("1.3.0", "1.2.x", False),
    ("1.2.3", "1.*.*", True),
    ("1.2.3", "1", True),
    ("1.9.9", "1", True),
    ("2.0.0", "1", False),
    ("1.2.3", "1.2", True),
    ("1.2.9", "1.2", True),
    ("1.3.0", "1.2", False),
    ("1.2.3", "^1.2.0", True),
    ("1.9.9", "^1.2.0", True),
    ("2.0.0", "^1.2.0", False),
    ("0.2.3", "^0.2.0", True),
    ("0.3.0", "^0.2.0", False),
    ("0.0.3", "^0.0.3", True),
    ("0.0.4", "^0.0.3", False),
    ("1.2.3", "~1.2.0", True),
    ("1.2.9", "~1.2.0", True),
    ("1.3.0", "~1.2.0", False),
    ("1.9.9", "~1", True),
    ("2.0.0", "~1", False),
    ("1.2.9", "~1.2", True),
    ("1.3.0", "~1.2", False),
    ("1.5.0", "1.2.3 - 2.0.0", True),
    ("2.0.0", "1.2.3 - 2.0.0", True),
    ("2.0.1", "1.2.3 - 2.0.0", False),
    ("1.2.2", "1.2.3 - 2.0.0", False),
    ("0.9.0", "1.x || >=2.0.0", False),
    ("1.2.3", "^1.x", True),
    ("1.5.0", "1.x || >=2.0.0", True),
    ("2.1.0", "1.x || >=2.0.0", True),
    ("1.5.0", "<1.0.0 || >2.0.0", False),
    ("0.5.0", "<1.0.0 || >2.0.0", True),
    ("2.5.0", "<1.0.0 || >2.0.0", True),
    ("1.2.3-alpha", "1.2.3-alpha", True),
    ("1.2.3-alpha", ">=1.2.3-alpha", True),
    ("1.2.3-beta", ">=1.2.3-alpha", True),
    ("1.2.4-alpha", ">=1.2.3-alpha", False),
    ("1.2.3-alpha", ">=1.0.0", False),
    ("1.2.3", ">=1.2.3-alpha", True),
    ("1.2.3-alpha", "<1.2.3", False),
    ("1.2.3-alpha", "1.2.x", False),
    ("1.2.3-alpha", "1.2.3-alpha || 1.2.3-beta", True),
    ("1.2.3-beta", "1.2.3-alpha || 1.2.3-beta", True),
]
for index, case in enumerate(_specifier_cases):
    add_case(SemverSpecifierTests, "spec_{:03d}".format(index), SemverSpecifierTests.check_specifier, *case)

_invalid_specifiers = [
    "1.2.3.4",
    "=>1.2.3",
    "><1.2.3",
    ">= ",
    "^",
    "~",
    "== ",
    "1.2.3 ||",
    "|| 1.2.3",
    "1.2.3 - ",
    " - 2.0.0",
    "1.2 - 2.0.0",
    "1.2.3 - 2.0",
    "2.x.x.x",
    "x.1.2",
    "1.x.2",
    "01.2.3",
    "1.02.3",
    "1.2.03",
    ">01.2.3",
    "1.2.3-01",
    "1.2.3é",
    "1.2.3\x00",
    "1.2.3\u202e",
    "~1.x.2",
    "<1.x",
]
for index, specifier in enumerate(_invalid_specifiers):
    add_case(SemverInvalidSpecifierTests, "invalid_spec_{:02d}".format(index), SemverInvalidSpecifierTests.check_invalid_specifier, specifier)


class SemverModelInvariantRegressionTests(PySemverCageTestCase):
    def test_manual_model_rejects_out_of_range_core_integer(self):
        with self.assertRaises(SemverParseError):
            SemVer(major=2147483648, minor=0, patch=0)

    def test_manual_model_rejects_oversized_numeric_prerelease_identifier(self):
        with self.assertRaises(SemverParseError):
            SemVer(major=1, minor=0, patch=0, prerelease=("0" * 200 + "1",))

    def test_manual_model_rejects_invalid_identifier_character(self):
        with self.assertRaises(SemverParseError):
            SemVer(major=1, minor=0, patch=0, build=("badé",))

    def test_manual_model_rejects_non_sequence_prerelease(self):
        with self.assertRaises(SemverParseError):
            SemVer(major=1, minor=0, patch=0, prerelease="alpha")


if __name__ == "__main__":
    unittest.main()
