"""Resource-exhaustion, ReDoS-resistance, deterministic fuzz, and API robustness tests."""
from __future__ import annotations

import random
import time
import unittest

from helpers import PySemverCageTestCase, add_case, codes
from pysemvercage import (
    Pep440ParseError,
    Pep440SpecifierError,
    SemverCageError,
    SemverParseError,
    SemverSpecifierError,
    audit_pyproject,
    audit_requirement,
    audit_requirements_txt,
    parse_pep440,
    parse_pep440_specifier,
    parse_semver,
    satisfies_pep440,
    satisfies_semver,
)


class TimingTests(PySemverCageTestCase):
    def assert_fast(self, function, argument, threshold=0.15):
        start = time.perf_counter()
        try:
            function(argument)
        except (SemverCageError, ValueError, TypeError):
            pass
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, threshold, argument[:60])

    def check_semver_timing(self, text):
        self.assert_fast(parse_semver, text)

    def check_pep440_timing(self, text):
        self.assert_fast(parse_pep440, text)

    def check_specifier_timing(self, text):
        self.assert_fast(parse_pep440_specifier, text)

    def check_requirement_timing(self, text):
        start = time.perf_counter()
        result = audit_requirement(text)
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, 0.2)
        self.assertIsNotNone(result.allowed)


class FuzzTests(PySemverCageTestCase):
    def test_deterministic_semver_fuzz_never_raises_untyped(self):
        rng = random.Random(440440)
        alphabet = "0123456789abcdefxyz.+-_ \t\x00\x01"
        for _index in range(150):
            text = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 80)))
            try:
                parse_semver(text)
            except SemverParseError:
                pass
            except Exception as error:
                self.fail("untyped semver exception {} for {!r}".format(type(error).__name__, text))

    def test_deterministic_pep440_fuzz_never_raises_untyped(self):
        rng = random.Random(440441)
        alphabet = "0123456789abcdefxyz.+-_! \t\x00\x01"
        for _index in range(150):
            text = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 80)))
            try:
                parse_pep440(text)
            except Pep440ParseError:
                pass
            except Exception as error:
                self.fail("untyped pep440 exception {} for {!r}".format(type(error).__name__, text))

    def test_deterministic_specifier_fuzz_never_raises_untyped(self):
        rng = random.Random(440442)
        alphabet = "0123456789<>=!~.,*xabc+- \t\x00"
        for _index in range(150):
            text = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 100)))
            try:
                satisfies_pep440("1.2.3", text)
            except Pep440SpecifierError:
                pass
            except Pep440ParseError:
                pass
            except Exception as error:
                self.fail("untyped pep440 specifier exception {} for {!r}".format(type(error).__name__, text))

    def test_deterministic_semver_specifier_fuzz_never_raises_untyped(self):
        rng = random.Random(440443)
        alphabet = "0123456789<>=!~^.,*xabc+-| \t\x00"
        for _index in range(150):
            text = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 100)))
            try:
                satisfies_semver("1.2.3", text)
            except (SemverSpecifierError, SemverParseError):
                pass
            except Exception as error:
                self.fail("untyped semver specifier exception {} for {!r}".format(type(error).__name__, text))

    def test_deterministic_requirement_fuzz_never_raises(self):
        rng = random.Random(440444)
        alphabet = "abcdefghijklmnopqrstuvwxyz0123456789._-@:/+?=&#;[]()<>=!~, \t\x00\x01"
        for index in range(150):
            text = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 160)))
            try:
                result = audit_requirement(text)
            except Exception as error:
                self.fail("audit_requirement raised {} at case {} for {!r}".format(type(error).__name__, index, text))
            self.assertIsInstance(result.allowed, bool)

    def test_deterministic_requirements_file_fuzz_never_raises(self):
        rng = random.Random(440445)
        atoms = ["pkg==1.0", "--extra-index-url https://x", "--hash=sha256:" + "a" * 64, "-r ../x", "pkg @ https://x/y", "# comment"]
        for index in range(60):
            lines = [rng.choice(atoms) for _ in range(rng.randrange(0, 12))]
            text = "\n".join(lines) + ("\n" if index % 2 else "")
            try:
                result = audit_requirements_txt(text)
            except Exception as error:
                self.fail("audit_requirements_txt raised {} at case {}".format(type(error).__name__, index))
            self.assertIsInstance(result.allowed, bool)

    def test_deterministic_pyproject_fuzz_never_raises(self):
        rng = random.Random(440446)
        atoms = ['[project]', 'dependencies=["a==1.0"]', '[build-system]', 'requires=["a"]', 'x = "unterminated', '[broken']
        for index in range(80):
            text = "\n".join(rng.choice(atoms) for _ in range(rng.randrange(1, 8)))
            try:
                result = audit_pyproject(text)
            except Exception as error:
                self.fail("audit_pyproject raised {} at case {}".format(type(error).__name__, index))
            self.assertIsInstance(result.allowed, bool)

    def test_surrogate_fuzz_inputs_are_typed(self):
        for text in ("\ud800", "1.0\ud800", "pkg\ud800==1.0"):
            with self.assertRaises(SemverParseError):
                parse_semver(text)
            with self.assertRaises(Pep440ParseError):
                parse_pep440(text)
            result = audit_requirement(text)
            self.assertFalse(result.allowed)


_semver_bombs = [
    "1.2.3-" + "a." * 1000,
    "1.2.3+" + "a." * 1000,
    "1.2.3" + " " * 2000,
    "0" * 300 + ".0.0",
    "1.2.3-" + "0" * 300,
    "1.2.3-" + "-" * 1000,
    "1.2.3+" + "-" * 1000,
]
for index, text in enumerate(_semver_bombs):
    add_case(TimingTests, "semver_bomb_{:02d}".format(index), TimingTests.check_semver_timing, text)

_pep440_bombs = [
    "1." * 500 + "0",
    "1.0" + "a" * 1000,
    "1.0+" + "a." * 500,
    "1!" * 200 + "1.0",
    "1.0" + "-" * 1000,
    "1.0" + "." * 1000,
    "1.0" + " " * 2000,
]
for index, text in enumerate(_pep440_bombs):
    add_case(TimingTests, "pep440_bomb_{:02d}".format(index), TimingTests.check_pep440_timing, text)

_specifier_bombs = [
    ">=" + "1." * 300 + "0",
    "==1." * 200 + "*",
    ",".join(">=1.0" for _ in range(200)),
    ">=" + " " * 1000 + "1.0",
    "==" + "x" * 1000,
]
for index, text in enumerate(_specifier_bombs):
    add_case(TimingTests, "specifier_bomb_{:02d}".format(index), TimingTests.check_specifier_timing, text)

_requirement_bombs = [
    "pkg" + "a" * 4000 + "==1.0",
    "pkg==" + "1." * 500 + "0",
    "pkg @ https://example.invalid/" + "a" * 3000,
    "pkg==1.0 " + "--hash=sha256:" + "a" * 64 + " " * 1000,
    "pkg==1.0; " + "python_version >= '3.9' and " * 100 + "extra == 'x'",
]
for index, text in enumerate(_requirement_bombs):
    add_case(TimingTests, "requirement_bomb_{:02d}".format(index), TimingTests.check_requirement_timing, text)


if __name__ == "__main__":
    unittest.main()
