"""PEP 440 parser, comparator, specifier, and normalization tests."""
from __future__ import annotations

import dataclasses
import time
import unittest

from helpers import PySemverCageTestCase, add_case
from pysemvercage import Pep440ParseError, Pep440SpecifierError, Pep440Version, compare_pep440, parse_pep440, parse_pep440_specifier, satisfies_pep440


class Pep440ValidParseTests(PySemverCageTestCase):
    def check_valid(self, text, canonical, epoch=0, release=None, pre=None, post=None, dev=None, local=()):
        parsed = parse_pep440(text)
        self.assertEqual(parsed.canonical(), canonical)
        self.assertEqual(parsed.epoch, epoch)
        self.assertEqual(parsed.release, tuple(release if release is not None else []))
        self.assertEqual(parsed.pre, tuple(pre) if pre is not None else None)
        self.assertEqual(parsed.post, post)
        self.assertEqual(parsed.dev, dev)
        self.assertEqual(parsed.local, tuple(local))
        self.assertIs(parse_pep440(parsed), parsed)


class Pep440InvalidParseTests(PySemverCageTestCase):
    def check_invalid(self, text):
        with self.assertRaises(Pep440ParseError):
            parse_pep440(text)


class Pep440ComparisonTests(PySemverCageTestCase):
    def check_compare(self, left, right, expected):
        self.assertEqual(compare_pep440(left, right), expected, (left, right))
        self.assertEqual(compare_pep440(right, left), -expected, (right, left))


class Pep440SpecifierTests(PySemverCageTestCase):
    def check_specifier(self, version, specifier, expected, allow_prereleases=None):
        self.assertEqual(
            satisfies_pep440(version, specifier, allow_prereleases=allow_prereleases),
            expected,
            (version, specifier, allow_prereleases),
        )


class Pep440InvalidSpecifierTests(PySemverCageTestCase):
    def check_invalid_specifier(self, specifier):
        with self.assertRaises(Pep440SpecifierError):
            parse_pep440_specifier(specifier)


class Pep440ModelTests(PySemverCageTestCase):
    def test_frozen_instance_rejects_assignment(self):
        parsed = parse_pep440("1.0")
        with self.assertRaises(dataclasses.FrozenInstanceError):
            parsed.epoch = 2

    def test_frozen_instance_rejects_object_setattr(self):
        parsed = parse_pep440("1.0")
        with self.assertRaises(dataclasses.FrozenInstanceError):
            object.__setattr__(parsed, "epoch", 2)

    def test_public_removes_local(self):
        parsed = parse_pep440("1.0+abc.1")
        public = parsed.public()
        self.assertEqual(public.canonical(), "1.0")
        self.assertIs(public.public(), public)

    def test_public_returns_self_without_local(self):
        parsed = parse_pep440("1.0")
        self.assertIs(parsed.public(), parsed)

    def test_to_dict_shape(self):
        parsed = parse_pep440("1!2.0rc1.post2.dev3+local.1")
        output = parsed.to_dict()
        self.assertEqual(output["epoch"], 1)
        self.assertEqual(output["release"], [2, 0])
        self.assertEqual(output["pre"], ["rc", 1])
        self.assertEqual(output["post"], 2)
        self.assertEqual(output["dev"], 3)
        self.assertEqual(output["local"], ["local", "1"])
        self.assertTrue(output["is_prerelease"])
        self.assertTrue(output["is_devrelease"])
        self.assertTrue(output["is_postrelease"])

    def test_manual_model_tuple_copy(self):
        parsed = Pep440Version(0, [1, 0], local=["abc"])
        self.assertEqual(parsed.release, (1, 0))
        self.assertEqual(parsed.local, ("abc",))

    def test_long_single_release_component_bound(self):
        with self.assertRaises(Pep440ParseError):
            parse_pep440("2147483648")

    def test_release_part_count_bound(self):
        text = ".".join("1" for _ in range(17))
        with self.assertRaises(Pep440ParseError):
            parse_pep440(text)

    def test_long_local_identifier_bound(self):
        with self.assertRaises(Pep440ParseError):
            parse_pep440("1.0+" + "a" * 65)

    def test_scanner_is_fast_for_repeated_release_parts(self):
        text = ".".join("1" for _ in range(16))
        start = time.perf_counter()
        parse_pep440(text)
        self.assertLess(time.perf_counter() - start, 0.05)

    def test_scanner_rejects_whitespace_without_backtracking(self):
        with self.assertRaises(Pep440ParseError):
            parse_pep440("1.0" + (" " * 100))

    def test_empty_specifier_matches_stable(self):
        self.assertTrue(satisfies_pep440("1.0", ""))

    def test_empty_specifier_rejects_prerelease_by_default(self):
        self.assertFalse(satisfies_pep440("1.0a1", ""))

    def test_empty_specifier_prerelease_can_be_allowed(self):
        self.assertTrue(satisfies_pep440("1.0a1", "", allow_prereleases=True))

    def test_specifier_object_shape(self):
        clauses = parse_pep440_specifier(">=1.0,!=1.2")
        self.assertEqual(len(clauses), 2)
        self.assertEqual(clauses[0].operator, ">=")
        self.assertEqual(clauses[0].version.canonical(), "1.0")
        self.assertEqual(clauses[0].to_dict()["version"], "1.0")


_valid_cases = [
    ("parse_zero", "0", "0", 0, (0,), None, None, None, ()),
    ("parse_one", "1", "1", 0, (1,), None, None, None, ()),
    ("parse_one_zero", "1.0", "1.0", 0, (1, 0), None, None, None, ()),
    ("parse_many_parts", "1.2.3.4", "1.2.3.4", 0, (1, 2, 3, 4), None, None, None, ()),
    ("parse_v_prefix", "v1.2", "1.2", 0, (1, 2), None, None, None, ()),
    ("parse_upper_v_prefix", "V1.2", "1.2", 0, (1, 2), None, None, None, ()),
    ("parse_leading_zeroes", "01.02.003", "1.2.3", 0, (1, 2, 3), None, None, None, ()),
    ("parse_epoch", "1!2.0", "1!2.0", 1, (2, 0), None, None, None, ()),
    ("parse_large_epoch", "20!1.0", "20!1.0", 20, (1, 0), None, None, None, ()),
    ("parse_alpha", "1.0a1", "1.0a1", 0, (1, 0), ("a", 1), None, None, ()),
    ("parse_alpha_alias", "1.0alpha2", "1.0a2", 0, (1, 0), ("a", 2), None, None, ()),
    ("parse_beta", "1.0b3", "1.0b3", 0, (1, 0), ("b", 3), None, None, ()),
    ("parse_beta_alias", "1.0beta4", "1.0b4", 0, (1, 0), ("b", 4), None, None, ()),
    ("parse_rc", "1.0rc1", "1.0rc1", 0, (1, 0), ("rc", 1), None, None, ()),
    ("parse_c_alias", "1.0c2", "1.0rc2", 0, (1, 0), ("rc", 2), None, None, ()),
    ("parse_pre_alias", "1.0pre3", "1.0rc3", 0, (1, 0), ("rc", 3), None, None, ()),
    ("parse_preview_alias", "1.0preview4", "1.0rc4", 0, (1, 0), ("rc", 4), None, None, ()),
    ("parse_implicit_pre_number", "1.0a", "1.0a0", 0, (1, 0), ("a", 0), None, None, ()),
    ("parse_pre_separator", "1.0-a1", "1.0a1", 0, (1, 0), ("a", 1), None, None, ()),
    ("parse_pre_dot_separator", "1.0.a1", "1.0a1", 0, (1, 0), ("a", 1), None, None, ()),
    ("parse_pre_underscore_separator", "1.0_a1", "1.0a1", 0, (1, 0), ("a", 1), None, None, ()),
    ("parse_post", "1.0.post1", "1.0.post1", 0, (1, 0), None, 1, None, ()),
    ("parse_post_no_dot", "1.0post2", "1.0.post2", 0, (1, 0), None, 2, None, ()),
    ("parse_post_implicit_number", "1.0post", "1.0.post0", 0, (1, 0), None, 0, None, ()),
    ("parse_post_dash_number", "1.0-3", "1.0.post3", 0, (1, 0), None, 3, None, ()),
    ("parse_post_rev_alias", "1.0rev4", "1.0.post4", 0, (1, 0), None, 4, None, ()),
    ("parse_post_r_alias", "1.0r5", "1.0.post5", 0, (1, 0), None, 5, None, ()),
    ("parse_dev", "1.0.dev1", "1.0.dev1", 0, (1, 0), None, None, 1, ()),
    ("parse_dev_no_dot", "1.0dev2", "1.0.dev2", 0, (1, 0), None, None, 2, ()),
    ("parse_dev_implicit_number", "1.0dev", "1.0.dev0", 0, (1, 0), None, None, 0, ()),
    ("parse_pre_dev", "1.0a1.dev2", "1.0a1.dev2", 0, (1, 0), ("a", 1), None, 2, ()),
    ("parse_pre_post", "1.0a1.post2", "1.0a1.post2", 0, (1, 0), ("a", 1), 2, None, ()),
    ("parse_pre_post_dev", "1.0a1.post2.dev3", "1.0a1.post2.dev3", 0, (1, 0), ("a", 1), 2, 3, ()),
    ("parse_local", "1.0+abc", "1.0+abc", 0, (1, 0), None, None, None, ("abc",)),
    ("parse_local_numeric", "1.0+001", "1.0+1", 0, (1, 0), None, None, None, ("1",)),
    ("parse_local_hyphen_normalization", "1.0+abc-def", "1.0+abc.def", 0, (1, 0), None, None, None, ("abc", "def")),
    ("parse_local_underscore_normalization", "1.0+abc_def", "1.0+abc.def", 0, (1, 0), None, None, None, ("abc", "def")),
    ("parse_complex", "1!2.0rc1.post2.dev3+local.1", "1!2.0rc1.post2.dev3+local.1", 1, (2, 0), ("rc", 1), 2, 3, ("local", "1")),
    ("parse_implicit_alpha_post", "1.0apost1", "1.0a0.post1", 0, (1, 0), ("a", 0), 1, None, ()),
    ("parse_implicit_alpha_dev", "1.0adev1", "1.0a0.dev1", 0, (1, 0), ("a", 0), None, 1, ()),
    ("parse_implicit_beta_dev", "1.0betadev", "1.0b0.dev0", 0, (1, 0), ("b", 0), None, 0, ()),
    ("parse_implicit_rc_post", "1.0rcpost1", "1.0rc0.post1", 0, (1, 0), ("rc", 0), 1, None, ()),
    ("parse_implicit_post_dev", "1.0postdev1", "1.0.post0.dev1", 0, (1, 0), None, 0, 1, ()),
]
for _case in _valid_cases:
    add_case(Pep440ValidParseTests, _case[0], Pep440ValidParseTests.check_valid, *_case[1:])

_invalid_cases = [
    "",
    " ",
    "1.0 ",
    " 1.0",
    "v",
    "!1.0",
    "1!",
    "1!!1.0",
    "a.0",
    "x1.0",
    "1..0",
    "1.",
    ".1",
    "1.0+",
    "1.0+..",
    "1.0+a..b",
    "1.0+a b",
    "1.0+a_b_",
    "1.0+a+b",
    "1.0++a",
    "1.0a1x",
    "1.0alphaX",
    "1.0arc",
    "1.0postx",
    "1.0devx",
    "1.0a1x.post2",
    "1.0a1.postx",
    "1.0a1.devx",
    "1.0.post1.post2",
    "1.0.dev1.dev2",
    "1.0a1a2",
    "1.0a1.post1post2",
    "1.0dev1post1",
    "1.0\x00",
    "1.0\x01",
    "1.0\x7f",
    "1.0\ta1",
    "1.0\na1",
    "1.0\ra1",
    "1.0é",
    "é",
    "1.0+é",
    "1.0-\ud800",
    "1.0\u202e",
    "1.0\u200b",
    "2147483648",
    "1!2147483648.0",
    "1.0a2147483648",
    "1.0.post2147483648",
    "1.0.dev2147483648",
    "1.0+" + "a" * 65,
]
for index, text in enumerate(_invalid_cases):
    add_case(Pep440InvalidParseTests, "invalid_{:02d}".format(index), Pep440InvalidParseTests.check_invalid, text)

_order = [
    "1.0.dev1",
    "1.0a1.dev1",
    "1.0a1",
    "1.0a1.post1.dev1",
    "1.0a1.post1",
    "1.0b1",
    "1.0rc1",
    "1.0",
    "1.0.post1.dev1",
    "1.0.post1",
]
for left_index, left in enumerate(_order):
    for right_index, right in enumerate(_order):
        expected = (left_index > right_index) - (left_index < right_index)
        add_case(
            Pep440ComparisonTests,
            "ordering_{}_{}".format(left_index, right_index),
            Pep440ComparisonTests.check_compare,
            left,
            right,
            expected,
        )

_compare_cases = [
    ("1.0", "1.0.0", 0),
    ("1", "1.0.0", 0),
    ("1.1", "1.0.1", 1),
    ("1!1.0", "2.0", 1),
    ("0!2.0", "1!1.0", -1),
    ("1.0+abc", "1.0", 1),
    ("1.0", "1.0+abc", -1),
    ("1.0+abc.1", "1.0+abc", 1),
    ("1.0+1", "1.0+abc", 1),
    ("1.0+abc", "1.0+1", -1),
    ("1.0+2", "1.0+10", -1),
    ("1.0+a", "1.0+b", -1),
    ("1.0+001", "1.0+1", 0),
]
for index, case in enumerate(_compare_cases):
    add_case(Pep440ComparisonTests, "compare_extra_{:02d}".format(index), Pep440ComparisonTests.check_compare, *case)

_specifier_cases = [
    ("1.0", "==1.0", True, None),
    ("1.0.0", "==1.0", True, None),
    ("1.0+abc", "==1.0", True, None),
    ("1.0+abc", "==1.0+abc", True, None),
    ("1.0+def", "==1.0+abc", False, None),
    ("1.1", "==1.0", False, None),
    ("1.1", "!=1.0", True, None),
    ("1.0+abc", "!=1.0", False, None),
    ("1.0", "===1.0", True, None),
    ("1.0+abc", "===1.0", False, None),
    ("1.0", ">=1.0", True, None),
    ("0.9", ">=1.0", False, None),
    ("1.1", ">1.0", True, None),
    ("1.0", ">1.0", False, None),
    ("0.9", "<1.0", True, None),
    ("1.0", "<1.0", False, None),
    ("1.0", "<=1.0", True, None),
    ("1.1", "<=1.0", False, None),
    ("1.5", ">=1.0,<2.0", True, None),
    ("2.0", ">=1.0,<2.0", False, None),
    ("0.9", ">=1.0,<2.0", False, None),
    ("1.5", "~=1.0", True, None),
    ("2.0", "~=1.0", False, None),
    ("1.0.5", "~=1.0.0", True, None),
    ("1.1.0", "~=1.0.0", False, None),
    ("1.0", "~=1.0.0", True, None),
    ("1.2", "==1.*", True, None),
    ("1.0", "==1.*", True, None),
    ("2.0", "==1.*", False, None),
    ("1.2.3", "==1.2.*", True, None),
    ("1.3.0", "==1.2.*", False, None),
    ("2.0", "!=1.*", True, None),
    ("1.2", "!=1.*", False, None),
    ("1.0a1", "==1.0a1", True, None),
    ("1.0a1", ">=1.0", False, None),
    ("1.0a1", ">=1.0", False, True),
    ("2.0a1", ">=1.0", True, True),
    ("2.0a1", ">=1.0,<3.0", False, None),
    ("2.0a1", ">=2.0a1", True, None),
    ("1.0.dev1", "==1.0.dev1", True, None),
    ("1.0.post1", ">1.0", True, None),
    ("1.0.post1", "==1.0", False, None),
    ("1!1.2", "==1.*", False, True),
    ("1!1.2", "!=1.*", True, True),
    ("1!1.2", "==1!1.*", True, True),
    ("0!1.2", "==1.*", True, True),
    ("1.0+abc", "===1.0+ABC", True, True),
    ("1.0", "===v1.0", False, True),
]
for index, case in enumerate(_specifier_cases):
    add_case(Pep440SpecifierTests, "spec_{:03d}".format(index), Pep440SpecifierTests.check_specifier, *case)

_invalid_specifiers = [
    "1.0",
    "=1.0",
    "=>1.0",
    "==",
    "===",
    ">= ",
    "== ",
    "==1.0,",
    ",==1.0",
    "==1.0,,<=2.0",
    "~=1",
    "<1.*",
    ">=1.*",
    "~=1.*",
    "==x.*",
    "==1.x.*",
    "==1.0 extra",
    "==1.0a1x",
    "==2147483648",
    "==1.0+",
    ">=1.0+abc",
    "<=1.0+abc",
    "~=1.0+abc",
    "==1.0a1.*",
    "==1.0+local.*",
    "><1.0",
    "==  ",
    "==1.0\x00",
    "==1.0\u202e",
    "===\x00",
]
for index, specifier in enumerate(_invalid_specifiers):
    add_case(Pep440InvalidSpecifierTests, "invalid_spec_{:02d}".format(index), Pep440InvalidSpecifierTests.check_invalid_specifier, specifier)


class Pep440ModelInvariantRegressionTests(PySemverCageTestCase):
    def test_manual_model_rejects_unknown_prerelease_phase(self):
        with self.assertRaises(Pep440ParseError):
            Pep440Version(epoch=0, release=(1, 0), pre=("x", 1))

    def test_manual_model_rejects_out_of_range_epoch(self):
        with self.assertRaises(Pep440ParseError):
            Pep440Version(epoch=2147483648, release=(1, 0))

    def test_manual_model_rejects_oversized_numeric_local_identifier(self):
        with self.assertRaises(Pep440ParseError):
            Pep440Version(epoch=0, release=(1, 0), local=("0" * 200 + "1",))

    def test_manual_model_rejects_invalid_local_shape(self):
        with self.assertRaises(Pep440ParseError):
            Pep440Version(epoch=0, release=(1, 0), local="abc")


if __name__ == "__main__":
    unittest.main()
