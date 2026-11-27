"""Typed exceptions and stable machine readable error codes."""
from __future__ import annotations

from typing import Dict, Optional

PYSEMVERCAGE_ERROR_CODES: Dict[str, str] = {
    "INTERNAL_ERROR": "PYSEMVERCAGE_INTERNAL_ERROR",
    "INVALID_INPUT": "PYSEMVERCAGE_INVALID_INPUT",
    "INVALID_POLICY": "PYSEMVERCAGE_INVALID_POLICY",
    "INVALID_UTF8": "PYSEMVERCAGE_INVALID_UTF8",
    "UNPAIRED_SURROGATE": "PYSEMVERCAGE_UNPAIRED_SURROGATE",
    "INPUT_TOO_LARGE": "PYSEMVERCAGE_INPUT_TOO_LARGE",
    "VERSION_TOO_LARGE": "PYSEMVERCAGE_VERSION_TOO_LARGE",
    "IDENTIFIER_TOO_LONG": "PYSEMVERCAGE_IDENTIFIER_TOO_LONG",
    "TOO_MANY_IDENTIFIERS": "PYSEMVERCAGE_TOO_MANY_IDENTIFIERS",
    "NUMERIC_COMPONENT_TOO_LARGE": "PYSEMVERCAGE_NUMERIC_COMPONENT_TOO_LARGE",
    "CONTROL_CHARACTER": "PYSEMVERCAGE_CONTROL_CHARACTER",
    "FORMAT_CHARACTER": "PYSEMVERCAGE_FORMAT_CHARACTER",
    "NON_ASCII": "PYSEMVERCAGE_NON_ASCII",
    "NUL_BYTE": "PYSEMVERCAGE_NUL_BYTE",
    "EMPTY_VERSION": "PYSEMVERCAGE_EMPTY_VERSION",
    "MALFORMED_SEMVER": "PYSEMVERCAGE_MALFORMED_SEMVER",
    "SEMVER_LEADING_ZERO": "PYSEMVERCAGE_SEMVER_LEADING_ZERO",
    "MALFORMED_SEMVER_SPECIFIER": "PYSEMVERCAGE_MALFORMED_SEMVER_SPECIFIER",
    "UNSUPPORTED_SEMVER_SPECIFIER": "PYSEMVERCAGE_UNSUPPORTED_SEMVER_SPECIFIER",
    "MALFORMED_PEP440": "PYSEMVERCAGE_MALFORMED_PEP440",
    "MALFORMED_PEP440_SPECIFIER": "PYSEMVERCAGE_MALFORMED_PEP440_SPECIFIER",
    "UNSUPPORTED_PEP440_SPECIFIER": "PYSEMVERCAGE_UNSUPPORTED_PEP440_SPECIFIER",
    "MALFORMED_REQUIREMENT": "PYSEMVERCAGE_MALFORMED_REQUIREMENT",
    "REQUIREMENT_TOO_LARGE": "PYSEMVERCAGE_REQUIREMENT_TOO_LARGE",
    "TOO_MANY_REQUIREMENTS": "PYSEMVERCAGE_TOO_MANY_REQUIREMENTS",
    "MALFORMED_MARKER": "PYSEMVERCAGE_MALFORMED_MARKER",
    "MALFORMED_PYPROJECT": "PYSEMVERCAGE_MALFORMED_PYPROJECT",
    "INVALID_PYPROJECT_SHAPE": "PYSEMVERCAGE_INVALID_PYPROJECT_SHAPE",
    "TOML_TOO_LARGE": "PYSEMVERCAGE_TOML_TOO_LARGE",
    "TOML_TOO_DEEP": "PYSEMVERCAGE_TOML_TOO_DEEP",
    "TOML_MALFORMED": "PYSEMVERCAGE_TOML_MALFORMED",
    "TOML_UNSUPPORTED": "PYSEMVERCAGE_TOML_UNSUPPORTED",
}

ERROR_CODES = PYSEMVERCAGE_ERROR_CODES
CODE = PYSEMVERCAGE_ERROR_CODES


class SemverCageError(Exception):
    """Base class for typed pysemvercage failures."""

    def __init__(self, code: str, detail: str, offset: Optional[int] = None) -> None:
        self.code = code
        self.detail = detail
        self.offset = offset
        if offset is None:
            message = code + ": " + detail
        else:
            message = code + " at offset " + str(offset) + ": " + detail
        super().__init__(message)

    def __repr__(self) -> str:
        return "{}({!r}, {!r}, {!r})".format(type(self).__name__, self.code, self.detail, self.offset)

    def to_dict(self) -> Dict[str, object]:
        output: Dict[str, object] = {"code": self.code, "detail": self.detail}
        if self.offset is not None:
            output["offset"] = self.offset
        return output


class SemverInputError(SemverCageError):
    """Invalid text, bytes, type, or resource input."""


class SemverPolicyError(SemverCageError):
    """Invalid security policy configuration."""


class SemverParseError(SemverCageError):
    """Invalid SemVer 2.0.0 input."""


class SemverSpecifierError(SemverCageError):
    """Invalid SemVer specifier input."""


class Pep440ParseError(SemverCageError):
    """Invalid PEP 440 version input."""


class Pep440SpecifierError(SemverCageError):
    """Invalid PEP 440 specifier input."""


class RequirementParseError(SemverCageError):
    """Invalid PEP 508 or requirements.txt input."""


class TomlParseError(SemverCageError):
    """Invalid or unsupported bounded TOML input."""


class PyprojectParseError(SemverCageError):
    """Invalid pyproject.toml input."""
