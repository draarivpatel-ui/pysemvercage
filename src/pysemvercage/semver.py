"""Strict bounded SemVer 2.0.0 parsing, comparison, and safe range matching."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from ._immutable import harden_frozen_dataclass
from ._text import semver_identifier_character, validate_text
from .errors import PYSEMVERCAGE_ERROR_CODES as ERROR
from .errors import SemverCageError, SemverInputError, SemverParseError, SemverSpecifierError
from .policy import SemverPolicy, get_policy

SemverLike = Union[str, "SemVer"]
_MODEL_MAX_NUMERIC_VALUE = 2147483647
_MODEL_MAX_IDENTIFIERS = 256
_MODEL_MAX_IDENTIFIER_BYTES = 512


def _validate_model_integer(value: int, field_name: str) -> None:
    if type(value) is not int or value < 0 or value > _MODEL_MAX_NUMERIC_VALUE:
        raise SemverParseError(ERROR["MALFORMED_SEMVER"], field_name + " must be a non-negative integer within the supported numeric bound")


def _validate_model_identifiers(values: Tuple[str, ...], field_name: str, numeric_zero_rules: bool) -> None:
    if len(values) > _MODEL_MAX_IDENTIFIERS:
        raise SemverParseError(ERROR["MALFORMED_SEMVER"], field_name + " contains too many identifiers")
    for identifier in values:
        if type(identifier) is not str or not identifier:
            raise SemverParseError(ERROR["MALFORMED_SEMVER"], field_name + " identifiers must be non-empty strings")
        try:
            identifier_size = len(identifier.encode("ascii"))
        except UnicodeEncodeError as error:
            raise SemverParseError(ERROR["MALFORMED_SEMVER"], field_name + " identifiers must contain only ASCII letters, digits, and hyphens") from error
        if identifier_size > _MODEL_MAX_IDENTIFIER_BYTES:
            raise SemverParseError(ERROR["MALFORMED_SEMVER"], field_name + " identifier exceeds the supported byte bound")
        if not all(semver_identifier_character(character) for character in identifier):
            raise SemverParseError(ERROR["MALFORMED_SEMVER"], field_name + " identifiers must contain only ASCII letters, digits, and hyphens")
        if numeric_zero_rules and all("0" <= character <= "9" for character in identifier):
            if len(identifier) > 19:
                raise SemverParseError(ERROR["MALFORMED_SEMVER"], field_name + " numeric identifier exceeds the supported numeric bound")
            if len(identifier) > 1 and identifier.startswith("0"):
                raise SemverParseError(ERROR["MALFORMED_SEMVER"], field_name + " numeric identifiers must not contain leading zeros")
            if int(identifier, 10) > _MODEL_MAX_NUMERIC_VALUE:
                raise SemverParseError(ERROR["MALFORMED_SEMVER"], field_name + " numeric identifier exceeds the supported numeric bound")


@harden_frozen_dataclass
@dataclass(frozen=True)
class SemVer:
    """A strict SemVer 2.0.0 version.

    Build metadata is preserved for audit output but ignored for precedence, as
    required by the SemVer specification.
    """

    major: int
    minor: int
    patch: int
    prerelease: Tuple[str, ...] = field(default_factory=tuple)
    build: Tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        _validate_model_integer(self.major, "major version")
        _validate_model_integer(self.minor, "minor version")
        _validate_model_integer(self.patch, "patch version")
        if not isinstance(self.prerelease, (list, tuple)) or not isinstance(self.build, (list, tuple)):
            raise SemverParseError(ERROR["MALFORMED_SEMVER"], "prerelease and build metadata must be lists or tuples of identifiers")
        prerelease = tuple(self.prerelease)
        build = tuple(self.build)
        _validate_model_identifiers(prerelease, "prerelease", True)
        _validate_model_identifiers(build, "build metadata", False)
        object.__setattr__(self, "prerelease", prerelease)
        object.__setattr__(self, "build", build)

    @property
    def is_prerelease(self) -> bool:
        return bool(self.prerelease)

    def core(self) -> Tuple[int, int, int]:
        return (self.major, self.minor, self.patch)

    def canonical(self) -> str:
        output = str(self.major) + "." + str(self.minor) + "." + str(self.patch)
        if self.prerelease:
            output += "-" + ".".join(self.prerelease)
        if self.build:
            output += "+" + ".".join(self.build)
        return output

    def __str__(self) -> str:
        return self.canonical()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "major": self.major,
            "minor": self.minor,
            "patch": self.patch,
            "prerelease": list(self.prerelease),
            "build": list(self.build),
            "canonical": self.canonical(),
            "is_prerelease": self.is_prerelease,
        }


def _semver_error(code: str, detail: str, offset: Optional[int] = None) -> SemverParseError:
    return SemverParseError(code, detail, offset)


def _spec_error(code: str, detail: str, offset: Optional[int] = None) -> SemverSpecifierError:
    return SemverSpecifierError(code, detail, offset)


def _numeric_component(text: str, field_name: str, policy: SemverPolicy, offset: int) -> int:
    if not text:
        raise _semver_error(ERROR["MALFORMED_SEMVER"], field_name + " must not be empty", offset)
    if not all("0" <= character <= "9" for character in text):
        raise _semver_error(ERROR["MALFORMED_SEMVER"], field_name + " must contain only ASCII digits", offset)
    if len(text) > 1 and text.startswith("0"):
        raise _semver_error(ERROR["SEMVER_LEADING_ZERO"], field_name + " must not contain a leading zero", offset)
    value = int(text, 10)
    if value > policy.max_numeric_value:
        raise _semver_error(ERROR["NUMERIC_COMPONENT_TOO_LARGE"], field_name + " exceeds the configured numeric bound", offset)
    return value


def _validate_identifier(identifier: str, field_name: str, policy: SemverPolicy, offset: int, numeric_zero_rules: bool) -> str:
    if not identifier:
        raise _semver_error(ERROR["MALFORMED_SEMVER"], field_name + " identifier must not be empty", offset)
    if len(identifier.encode("ascii")) > policy.max_identifier_bytes:
        raise _semver_error(ERROR["IDENTIFIER_TOO_LONG"], field_name + " identifier exceeds the configured byte bound", offset)
    for index, character in enumerate(identifier):
        if not semver_identifier_character(character):
            raise _semver_error(
                ERROR["MALFORMED_SEMVER"],
                field_name + " identifiers may contain only ASCII letters, digits, and hyphens",
                offset + index,
            )
    if numeric_zero_rules and all("0" <= character <= "9" for character in identifier):
        _numeric_component(identifier, field_name, policy, offset)
    return identifier


def parse_semver(value: SemverLike, policy: Optional[Union[str, SemverPolicy]] = None) -> SemVer:
    """Parse a strict SemVer 2.0.0 version with explicit resource bounds.

    The parser is a deterministic character scanner. It does not use regular
    expressions, so whitespace-heavy or identifier-heavy inputs cannot trigger
    catastrophic backtracking.
    """

    if isinstance(value, SemVer):
        return value
    active_policy = get_policy(policy)
    try:
        text = validate_text(value, "semver", active_policy.max_version_bytes, ascii_only=True)
    except SemverInputError as error:
        raise SemverParseError(error.code, error.detail, error.offset) from error
    if any(character.isspace() for character in text):
        offset = next(index for index, character in enumerate(text) if character.isspace())
        raise _semver_error(ERROR["MALFORMED_SEMVER"], "whitespace is not part of a strict SemVer version", offset)
    if text.count("+") > 1:
        raise _semver_error(ERROR["MALFORMED_SEMVER"], "at most one build metadata separator is allowed", text.index("+", text.index("+") + 1))
    if "+" in text:
        version_part, build_part = text.split("+", 1)
        build_offset = text.index("+") + 1
    else:
        version_part, build_part = text, None
        build_offset = len(text)
    if "-" in version_part:
        core_part, prerelease_part = version_part.split("-", 1)
        prerelease_offset = version_part.index("-") + 1
    else:
        core_part, prerelease_part = version_part, None
        prerelease_offset = len(version_part)
    core = core_part.split(".")
    if len(core) != 3:
        raise _semver_error(ERROR["MALFORMED_SEMVER"], "the version core must contain exactly three numeric components", 0)
    major = _numeric_component(core[0], "major version", active_policy, 0)
    minor_offset = len(core[0]) + 1
    minor = _numeric_component(core[1], "minor version", active_policy, minor_offset)
    patch_offset = minor_offset + len(core[1]) + 1
    patch = _numeric_component(core[2], "patch version", active_policy, patch_offset)

    prerelease: Tuple[str, ...] = ()
    if prerelease_part is not None:
        pieces = prerelease_part.split(".")
        if len(pieces) > active_policy.max_identifiers:
            raise _semver_error(ERROR["TOO_MANY_IDENTIFIERS"], "too many prerelease identifiers", prerelease_offset)
        checked = []
        position = prerelease_offset
        for piece in pieces:
            checked.append(_validate_identifier(piece, "prerelease", active_policy, position, True))
            position += len(piece) + 1
        prerelease = tuple(checked)

    build: Tuple[str, ...] = ()
    if build_part is not None:
        pieces = build_part.split(".")
        if len(pieces) > active_policy.max_identifiers:
            raise _semver_error(ERROR["TOO_MANY_IDENTIFIERS"], "too many build metadata identifiers", build_offset)
        checked = []
        position = build_offset
        for piece in pieces:
            checked.append(_validate_identifier(piece, "build metadata", active_policy, position, False))
            position += len(piece) + 1
        build = tuple(checked)
    return SemVer(major, minor, patch, prerelease, build)


def _coerce_semver(value: SemverLike) -> SemVer:
    return value if isinstance(value, SemVer) else parse_semver(value)


def _compare_identifier(left: str, right: str) -> int:
    left_numeric = left.isdigit()
    right_numeric = right.isdigit()
    if left_numeric and right_numeric:
        left_value = int(left, 10)
        right_value = int(right, 10)
        return (left_value > right_value) - (left_value < right_value)
    if left_numeric:
        return -1
    if right_numeric:
        return 1
    return (left > right) - (left < right)


def compare_semver(left: SemverLike, right: SemverLike) -> int:
    """Compare two SemVer versions by precedence, ignoring build metadata."""

    first = _coerce_semver(left)
    second = _coerce_semver(right)
    if first.core() != second.core():
        return (first.core() > second.core()) - (first.core() < second.core())
    if not first.prerelease and not second.prerelease:
        return 0
    if not first.prerelease:
        return 1
    if not second.prerelease:
        return -1
    shared = min(len(first.prerelease), len(second.prerelease))
    for index in range(shared):
        result = _compare_identifier(first.prerelease[index], second.prerelease[index])
        if result:
            return result
    return (len(first.prerelease) > len(second.prerelease)) - (len(first.prerelease) < len(second.prerelease))


def _cmp_result(operator: str, comparison: int) -> bool:
    if operator in ("=", "=="):
        return comparison == 0
    if operator == "!=":
        return comparison != 0
    if operator == "<":
        return comparison < 0
    if operator == "<=":
        return comparison <= 0
    if operator == ">":
        return comparison > 0
    if operator == ">=":
        return comparison >= 0
    raise AssertionError("unknown comparator operator")


def _version_bound(major: int, minor: int, patch: int) -> SemVer:
    return SemVer(major, minor, patch)


def _parse_numeric_part(text: str, offset: int) -> int:
    if not text or not text.isdigit():
        raise _spec_error(ERROR["MALFORMED_SEMVER_SPECIFIER"], "expected a numeric version component", offset)
    if len(text) > 1 and text.startswith("0"):
        raise _spec_error(ERROR["SEMVER_LEADING_ZERO"], "specifier components must not have leading zeros", offset)
    value = int(text, 10)
    if value > 2147483647:
        raise _spec_error(ERROR["NUMERIC_COMPONENT_TOO_LARGE"], "specifier component exceeds the numeric bound", offset)
    return value


def _parse_partial(token: str) -> Tuple[Tuple[Optional[int], Optional[int], Optional[int]], int]:
    """Return numeric components and the number of explicitly numeric leading components."""

    if token.lower() in ("*", "x"):
        return ((None, None, None), 0)
    pieces = token.split(".")
    if len(pieces) > 3:
        raise _spec_error(ERROR["MALFORMED_SEMVER_SPECIFIER"], "partial versions may contain at most three components")
    output: List[Optional[int]] = []
    numeric_prefix = 0
    wildcard_seen = False
    for index, piece in enumerate(pieces):
        lowered = piece.lower()
        if lowered in ("x", "*"):
            wildcard_seen = True
            output.append(None)
            continue
        if wildcard_seen:
            raise _spec_error(ERROR["MALFORMED_SEMVER_SPECIFIER"], "numeric components cannot follow a wildcard")
        if not piece.isdigit():
            raise _spec_error(ERROR["MALFORMED_SEMVER_SPECIFIER"], "wildcard or partial components must be numeric, x, or *")
        output.append(_parse_numeric_part(piece, index))
        numeric_prefix += 1
    while len(output) < 3:
        output.append(None)
    return (tuple(output), numeric_prefix)  # type: ignore[return-value]


def _expand_partial(operator: str, token: str) -> Tuple[Tuple[str, Optional[SemVer]], ...]:
    components, numeric_prefix = _parse_partial(token)
    major, minor, patch = components
    if numeric_prefix == 0:
        return tuple()
    base_major = major if major is not None else 0
    base_minor = minor if minor is not None else 0
    base_patch = patch if patch is not None else 0
    if operator in ("^", "~"):
        lower = _version_bound(base_major, base_minor, base_patch)
        if operator == "^":
            if base_major > 0:
                upper = _version_bound(base_major + 1, 0, 0)
            elif numeric_prefix >= 2 and base_minor > 0:
                upper = _version_bound(0, base_minor + 1, 0)
            elif numeric_prefix == 1:
                upper = _version_bound(1, 0, 0)
            elif numeric_prefix == 2:
                upper = _version_bound(0, 1, 0)
            else:
                upper = _version_bound(0, 0, base_patch + 1)
        else:
            if numeric_prefix == 1:
                upper = _version_bound(base_major + 1, 0, 0)
            else:
                upper = _version_bound(base_major, base_minor + 1, 0)
        return ((">=", lower), ("<", upper))
    if numeric_prefix == 3 and minor is not None and patch is not None:
        exact = _version_bound(base_major, base_minor, base_patch)
        if operator in ("", "=", "=="):
            return (("=", exact),)
        if operator in ("!=", "<", "<=", ">", ">="):
            return ((operator, exact),)
        raise _spec_error(ERROR["UNSUPPORTED_SEMVER_SPECIFIER"], "unsupported comparator operator " + repr(operator))
    if numeric_prefix == 1:
        lower = _version_bound(base_major, 0, 0)
        upper = _version_bound(base_major + 1, 0, 0)
    elif numeric_prefix == 2:
        lower = _version_bound(base_major, base_minor, 0)
        upper = _version_bound(base_major, base_minor + 1, 0)
    else:
        return tuple()
    if operator in ("", "=", "=="):
        return ((">=", lower), ("<", upper))
    if operator == "!=":
        return (("<", lower), (">=", upper))
    raise _spec_error(ERROR["UNSUPPORTED_SEMVER_SPECIFIER"], "wildcards and partial versions support only equality or inequality")


def _expand_token(operator: str, token: str) -> Tuple[Tuple[str, Optional[SemVer]], ...]:
    if not token:
        raise _spec_error(ERROR["MALFORMED_SEMVER_SPECIFIER"], "missing version after comparator")
    wildcardish = any(piece.lower() in ("x", "*") for piece in token.split(".")) or "-" not in token and "+" not in token and len(token.split(".")) < 3
    if wildcardish:
        return _expand_partial(operator, token)
    try:
        version = parse_semver(token)
    except SemverCageError as error:
        raise _spec_error(ERROR["MALFORMED_SEMVER_SPECIFIER"], "invalid comparator version: " + error.detail) from error
    if operator in ("^", "~"):
        components, _precision = _parse_partial(token.split("-", 1)[0].split("+", 1)[0])
        major = version.major
        minor = version.minor
        patch = version.patch
        if operator == "^":
            if major > 0:
                upper = _version_bound(major + 1, 0, 0)
            elif minor > 0:
                upper = _version_bound(0, minor + 1, 0)
            else:
                upper = _version_bound(0, 0, patch + 1)
        else:
            upper = _version_bound(major, minor + 1, 0)
        return ((">=", version), ("<", upper))
    if operator in ("", "=", "==", "!=", "<", "<=", ">", ">="):
        normalized = "=" if operator == "" else operator
        return ((normalized, version),)
    raise _spec_error(ERROR["UNSUPPORTED_SEMVER_SPECIFIER"], "unsupported comparator operator " + repr(operator))


def _scan_branch(branch: str) -> Tuple[Tuple[str, Optional[SemVer]], ...]:
    if " - " in branch:
        pieces = branch.split(" - ")
        if len(pieces) != 2 or not pieces[0].strip() or not pieces[1].strip():
            raise _spec_error(ERROR["MALFORMED_SEMVER_SPECIFIER"], "a hyphen range needs exactly one lower and one upper version")
        try:
            lower = parse_semver(pieces[0].strip())
            upper = parse_semver(pieces[1].strip())
        except SemverCageError as error:
            raise _spec_error(ERROR["UNSUPPORTED_SEMVER_SPECIFIER"], "hyphen ranges require full strict SemVer versions") from error
        return ((">=", lower), ("<=", upper))

    text = branch.replace(",", " ")
    output: List[Tuple[str, Optional[SemVer]]] = []
    index = 0
    length = len(text)
    while index < length:
        while index < length and text[index].isspace():
            index += 1
        if index >= length:
            break
        operator = ""
        for candidate in (">=", "<=", "!=", "==", "^", "~", "=", ">", "<"):
            if text.startswith(candidate, index):
                operator = candidate
                index += len(candidate)
                break
        if operator and operator not in ("^", "~"):
            while index < length and text[index].isspace():
                index += 1
        start = index
        while index < length and not text[index].isspace() and text[index] != ",":
            index += 1
        token = text[start:index]
        if not token:
            raise _spec_error(ERROR["MALFORMED_SEMVER_SPECIFIER"], "missing version after comparator", start)
        for comparator in _expand_token(operator, token):
            if comparator not in output:
                output.append(comparator)
    return tuple(output)


def _compile_semver_specifier(specifier: str, policy: Optional[Union[str, SemverPolicy]] = None) -> Tuple[Tuple[Tuple[str, Optional[SemVer]], ...], ...]:
    active_policy = get_policy(policy)
    max_bytes = min(active_policy.max_input_bytes, max(1024, active_policy.max_version_bytes * 8))
    try:
        text = validate_text(specifier, "semver specifier", max_bytes, ascii_only=True, allow_empty=True, allow_tab=True, allow_newline=False)
    except SemverInputError as error:
        raise SemverSpecifierError(error.code, error.detail, error.offset) from error
    if not text.strip():
        return (tuple(),)
    branches = []
    for branch in text.split("||"):
        if not branch.strip():
            raise _spec_error(ERROR["MALFORMED_SEMVER_SPECIFIER"], "empty alternative in semver specifier")
        scanned = _scan_branch(branch.strip())
        if scanned not in branches:
            branches.append(scanned)
    return tuple(branches)


def _prerelease_gate_passes(version: SemVer, comparators: Sequence[Tuple[str, Optional[SemVer]]]) -> bool:
    if not version.prerelease:
        return True
    for _operator, bound in comparators:
        if bound is not None and bound.prerelease and bound.core() == version.core():
            return True
    return False


def satisfies_semver(version: SemverLike, specifier: str, policy: Optional[Union[str, SemverPolicy]] = None) -> bool:
    """Return whether a strict SemVer version satisfies a bounded safe range.

    Supported syntax is comma or whitespace separated comparators, exact
    versions, x or * wildcards, partial versions, caret and tilde ranges,
    full-version hyphen ranges, and double-pipe alternatives. Build metadata is
    ignored for comparison as required by SemVer precedence rules.
    """

    candidate = _coerce_semver(version)
    branches = _compile_semver_specifier(specifier, policy)
    for comparators in branches:
        if not _prerelease_gate_passes(candidate, comparators):
            continue
        matched = True
        for operator, bound in comparators:
            if bound is None:
                continue
            comparison = compare_semver(candidate, bound)
            if not _cmp_result(operator, comparison):
                matched = False
                break
        if matched:
            return True
    return False
