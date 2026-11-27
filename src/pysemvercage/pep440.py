"""Bounded PEP 440 version parsing, comparison, and specifier matching."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from ._immutable import harden_frozen_dataclass
from ._text import ascii_identifier, pep440_local_character, validate_text
from .errors import PYSEMVERCAGE_ERROR_CODES as ERROR
from .errors import Pep440ParseError, Pep440SpecifierError, SemverCageError, SemverInputError
from .policy import SemverPolicy, get_policy

Pep440Like = Union[str, "Pep440Version"]
_PRE_ALIASES = {
    "preview": "rc",
    "alpha": "a",
    "beta": "b",
    "pre": "rc",
    "a": "a",
    "b": "b",
    "rc": "rc",
    "c": "rc",
}
_POST_ALIASES = {"post": "post", "rev": "post", "r": "post"}
_PRE_ORDER = {"a": 0, "b": 1, "rc": 2}
_DEV_SENTINEL = 1 << 62


@harden_frozen_dataclass
@dataclass(frozen=True)
class Pep440Version:
    """A normalized bounded PEP 440 version."""

    epoch: int
    release: Tuple[int, ...]
    pre: Optional[Tuple[str, int]] = None
    post: Optional[int] = None
    dev: Optional[int] = None
    local: Tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        object.__setattr__(self, "release", tuple(self.release))
        object.__setattr__(self, "local", tuple(self.local))
        if self.pre is not None:
            object.__setattr__(self, "pre", (self.pre[0], self.pre[1]))

    @property
    def is_prerelease(self) -> bool:
        return self.pre is not None or self.dev is not None

    @property
    def is_devrelease(self) -> bool:
        return self.dev is not None

    @property
    def is_postrelease(self) -> bool:
        return self.post is not None

    def public(self) -> "Pep440Version":
        if not self.local:
            return self
        return Pep440Version(self.epoch, self.release, self.pre, self.post, self.dev, tuple())

    def canonical(self) -> str:
        output = ""
        if self.epoch:
            output += str(self.epoch) + "!"
        output += ".".join(str(part) for part in self.release)
        if self.pre is not None:
            output += self.pre[0] + str(self.pre[1])
        if self.post is not None:
            output += ".post" + str(self.post)
        if self.dev is not None:
            output += ".dev" + str(self.dev)
        if self.local:
            output += "+" + ".".join(self.local)
        return output

    def __str__(self) -> str:
        return self.canonical()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "epoch": self.epoch,
            "release": list(self.release),
            "pre": list(self.pre) if self.pre is not None else None,
            "post": self.post,
            "dev": self.dev,
            "local": list(self.local),
            "canonical": self.canonical(),
            "is_prerelease": self.is_prerelease,
            "is_devrelease": self.is_devrelease,
            "is_postrelease": self.is_postrelease,
        }


def _pep_error(detail: str, offset: Optional[int] = None, code: str = ERROR["MALFORMED_PEP440"]) -> Pep440ParseError:
    return Pep440ParseError(code, detail, offset)


def _spec_error(detail: str, offset: Optional[int] = None, code: str = ERROR["MALFORMED_PEP440_SPECIFIER"]) -> Pep440SpecifierError:
    return Pep440SpecifierError(code, detail, offset)


def _scan_digits(text: str, position: int) -> Tuple[str, int]:
    start = position
    while position < len(text) and "0" <= text[position] <= "9":
        position += 1
    return text[start:position], position


def _bounded_int(text: str, field_name: str, policy: SemverPolicy, offset: int) -> int:
    if not text:
        raise _pep_error(field_name + " must contain digits", offset)
    value = int(text, 10)
    if value > policy.max_numeric_value:
        raise _pep_error(field_name + " exceeds the configured numeric bound", offset, ERROR["NUMERIC_COMPONENT_TOO_LARGE"])
    return value


def _consume_separator(text: str, position: int) -> Tuple[bool, int]:
    if position < len(text) and text[position] in ".-_":
        return True, position + 1
    return False, position


def _consume_phase_number(text: str, position: int, field_name: str, policy: SemverPolicy) -> Tuple[int, int]:
    _separator, position = _consume_separator(text, position)
    digits, position = _scan_digits(text, position)
    if not digits:
        return 0, position
    return _bounded_int(digits, field_name, policy, position - len(digits)), position


def _match_phase(text: str, position: int, aliases: Dict[str, str]) -> Tuple[Optional[str], int]:
    for spelling in sorted(aliases, key=len, reverse=True):
        if not text.startswith(spelling, position):
            continue
        end = position + len(spelling)
        if end < len(text) and (("a" <= text[end] <= "z") or ("A" <= text[end] <= "Z")):
            continue
        return aliases[spelling], end
    return None, position


def _parse_pre(text: str, position: int, policy: SemverPolicy) -> Tuple[Optional[Tuple[str, int]], int]:
    original = position
    _separator, position = _consume_separator(text, position)
    phase, position = _match_phase(text, position, _PRE_ALIASES)
    if phase is None:
        return None, original
    number, position = _consume_phase_number(text, position, "prerelease number", policy)
    return (phase, number), position


def _parse_post(text: str, position: int, policy: SemverPolicy) -> Tuple[Optional[int], int]:
    original = position
    if position < len(text) and text[position] == "-" and position + 1 < len(text) and text[position + 1].isdigit():
        position += 1
        digits, position = _scan_digits(text, position)
        return _bounded_int(digits, "postrelease number", policy, position - len(digits)), position
    _separator, position = _consume_separator(text, position)
    phase, position = _match_phase(text, position, _POST_ALIASES)
    if phase is None:
        return None, original
    number, position = _consume_phase_number(text, position, "postrelease number", policy)
    return number, position


def _parse_dev(text: str, position: int, policy: SemverPolicy) -> Tuple[Optional[int], int]:
    original = position
    _separator, position = _consume_separator(text, position)
    if not text.startswith("dev", position):
        return None, original
    end = position + 3
    if end < len(text) and (("a" <= text[end] <= "z") or ("A" <= text[end] <= "Z")):
        return None, original
    position = end
    number, position = _consume_phase_number(text, position, "devrelease number", policy)
    return number, position


def _parse_local(local_text: str, policy: SemverPolicy, offset: int) -> Tuple[str, ...]:
    if not local_text:
        raise _pep_error("local version metadata must not be empty", offset)
    if len(local_text.encode("ascii")) > policy.max_version_bytes // 2:
        raise _pep_error("local version metadata exceeds the configured byte bound", offset, ERROR["IDENTIFIER_TOO_LONG"])
    raw_labels = local_text.replace("-", ".").replace("_", ".").split(".")
    if len(raw_labels) > policy.max_identifiers:
        raise _pep_error("too many local version identifiers", offset, ERROR["TOO_MANY_IDENTIFIERS"])
    labels = []
    position = offset
    for label in raw_labels:
        if not label:
            raise _pep_error("local version identifiers must not be empty", position)
        if len(label.encode("ascii")) > policy.max_identifier_bytes:
            raise _pep_error("local version identifier exceeds the configured byte bound", position, ERROR["IDENTIFIER_TOO_LONG"])
        for index, character in enumerate(label):
            if not pep440_local_character(character):
                raise _pep_error("local version identifiers may contain only ASCII letters, digits, hyphens, and underscores", position + index)
        if label.isdigit():
            value = _bounded_int(label, "local version number", policy, position)
            labels.append(str(value))
        else:
            labels.append(label)
        position += len(label) + 1
    return tuple(labels)


def parse_pep440(value: Pep440Like, policy: Optional[Union[str, SemverPolicy]] = None) -> Pep440Version:
    """Parse a bounded PEP 440 version using deterministic character scanning."""

    if isinstance(value, Pep440Version):
        return value
    active_policy = get_policy(policy)
    try:
        original = validate_text(value, "pep440 version", active_policy.max_version_bytes, ascii_only=True)
    except SemverInputError as error:
        raise Pep440ParseError(error.code, error.detail, error.offset) from error
    if any(character.isspace() for character in original):
        offset = next(index for index, character in enumerate(original) if character.isspace())
        raise _pep_error("whitespace is not part of a strict PEP 440 version", offset)
    text = original.lower()
    if text.startswith("v") and len(text) > 1 and text[1].isdigit():
        text = text[1:]
    if text.count("+") > 1:
        raise _pep_error("at most one local version separator is allowed", text.index("+", text.index("+") + 1))
    if "+" in text:
        main_text, local_text = text.split("+", 1)
        local_offset = text.index("+") + 1
    else:
        main_text, local_text = text, None
        local_offset = len(text)
    if not main_text:
        raise _pep_error("the public version must not be empty", 0)
    if main_text.count("!") > 1:
        raise _pep_error("at most one epoch separator is allowed", main_text.index("!", main_text.index("!") + 1))
    epoch = 0
    position = 0
    if "!" in main_text:
        epoch_text, remainder = main_text.split("!", 1)
        if not epoch_text or not epoch_text.isdigit():
            raise _pep_error("the epoch must contain only ASCII digits", 0)
        epoch = _bounded_int(epoch_text, "epoch", active_policy, 0)
        main_text = remainder
        if not main_text:
            raise _pep_error("a release segment is required after the epoch", len(epoch_text) + 1)

    release: List[int] = []
    digits, position = _scan_digits(main_text, 0)
    if not digits:
        raise _pep_error("the release segment must start with ASCII digits", 0)
    release.append(_bounded_int(digits, "release component", active_policy, 0))
    while position < len(main_text) and main_text[position] == "." and position + 1 < len(main_text) and main_text[position + 1].isdigit():
        position += 1
        start = position
        digits, position = _scan_digits(main_text, position)
        release.append(_bounded_int(digits, "release component", active_policy, start))
        if len(release) > active_policy.max_release_parts:
            raise _pep_error("too many release components", start, ERROR["TOO_MANY_IDENTIFIERS"])

    pre, position = _parse_pre(main_text, position, active_policy)
    post, position = _parse_post(main_text, position, active_policy)
    dev, position = _parse_dev(main_text, position, active_policy)
    if position != len(main_text):
        raise _pep_error("unexpected trailing characters in PEP 440 version", position)
    local: Tuple[str, ...] = tuple()
    if local_text is not None:
        local = _parse_local(local_text, active_policy, local_offset)
    return Pep440Version(epoch, tuple(release), pre, post, dev, local)


def _coerce_pep440(value: Pep440Like) -> Pep440Version:
    return value if isinstance(value, Pep440Version) else parse_pep440(value)


def _padded_release(version: Pep440Version, length: int) -> Tuple[int, ...]:
    if len(version.release) >= length:
        return version.release
    return version.release + tuple(0 for _index in range(length - len(version.release)))


def _ordering_values(version: Pep440Version, release_length: int) -> Tuple[int, Tuple[int, ...], int, int, int, int]:
    if version.pre is None:
        if version.dev is not None and version.post is None:
            pre_rank = -1
        else:
            pre_rank = 3
        pre_number = 0
    else:
        pre_rank = _PRE_ORDER[version.pre[0]]
        pre_number = version.pre[1]
    post_value = -1 if version.post is None else version.post
    dev_value = _DEV_SENTINEL if version.dev is None else version.dev
    return (version.epoch, _padded_release(version, release_length), pre_rank, pre_number, post_value, dev_value)


def _compare_local_identifier(left: str, right: str) -> int:
    left_numeric = left.isdigit()
    right_numeric = right.isdigit()
    if left_numeric and right_numeric:
        left_value = int(left, 10)
        right_value = int(right, 10)
        return (left_value > right_value) - (left_value < right_value)
    if left_numeric:
        return 1
    if right_numeric:
        return -1
    return (left > right) - (left < right)


def compare_local(left: Pep440Like, right: Pep440Like) -> int:
    first = _coerce_pep440(left)
    second = _coerce_pep440(right)
    if not first.local and not second.local:
        return 0
    if not first.local:
        return -1
    if not second.local:
        return 1
    shared = min(len(first.local), len(second.local))
    for index in range(shared):
        result = _compare_local_identifier(first.local[index], second.local[index])
        if result:
            return result
    return (len(first.local) > len(second.local)) - (len(first.local) < len(second.local))


def compare_pep440(left: Pep440Like, right: Pep440Like) -> int:
    """Compare two PEP 440 versions, including local labels when needed."""

    first = _coerce_pep440(left)
    second = _coerce_pep440(right)
    release_length = max(len(first.release), len(second.release))
    first_key = _ordering_values(first, release_length)
    second_key = _ordering_values(second, release_length)
    if first_key != second_key:
        return (first_key > second_key) - (first_key < second_key)
    return compare_local(first, second)


@harden_frozen_dataclass
@dataclass(frozen=True)
class Pep440Specifier:
    """One parsed PEP 440 specifier clause."""

    operator: str
    operand: str
    version: Optional[Pep440Version] = None
    wildcard: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "operator": self.operator,
            "operand": self.operand,
            "version": self.version.canonical() if self.version is not None else None,
            "wildcard": self.wildcard,
        }


def _split_specifier_clauses(text: str) -> List[Tuple[str, int]]:
    clauses = []
    start = 0
    for index, character in enumerate(text):
        if character == ",":
            clauses.append((text[start:index], start))
            start = index + 1
    clauses.append((text[start:], start))
    return clauses


def parse_pep440_specifier(specifier: str, policy: Optional[Union[str, SemverPolicy]] = None) -> Tuple[Pep440Specifier, ...]:
    """Parse a comma-separated PEP 440 specifier set."""

    active_policy = get_policy(policy)
    max_bytes = min(active_policy.max_input_bytes, max(1024, active_policy.max_version_bytes * 8))
    try:
        text = validate_text(specifier, "pep440 specifier", max_bytes, ascii_only=True, allow_empty=True, allow_tab=True)
    except SemverInputError as error:
        raise Pep440SpecifierError(error.code, error.detail, error.offset) from error
    if not text.strip():
        return tuple()
    output: List[Pep440Specifier] = []
    operators = ("===", "~=", "==", "!=", "<=", ">=", "<", ">")
    for raw_clause, clause_offset in _split_specifier_clauses(text):
        clause = raw_clause.strip()
        if not clause:
            raise _spec_error("empty clause in specifier set", clause_offset)
        operator = ""
        operand = ""
        for candidate in operators:
            if clause.startswith(candidate):
                operator = candidate
                operand = clause[len(candidate):].strip()
                break
        if not operator:
            raise _spec_error("specifier clause must start with a comparison operator", clause_offset)
        if not operand:
            raise _spec_error("specifier clause is missing its version operand", clause_offset)
        if any(character.isspace() for character in operand):
            raise _spec_error("whitespace inside a version operand is not supported", clause_offset)
        if len(operand.encode("ascii")) > active_policy.max_version_bytes:
            raise _spec_error("specifier operand exceeds the configured byte bound", clause_offset, ERROR["VERSION_TOO_LARGE"])
        if operator == "===":
            output.append(Pep440Specifier(operator, operand, None, False))
            continue
        wildcard = operand.endswith(".*")
        version_text = operand[:-2] if wildcard else operand
        if wildcard and operator not in ("==", "!="):
            raise _spec_error("wildcards are supported only with == and !=", clause_offset, ERROR["UNSUPPORTED_PEP440_SPECIFIER"])
        if wildcard:
            if not version_text or not all(piece.isdigit() for piece in version_text.split(".")):
                raise _spec_error("wildcard prefixes must contain only numeric release components", clause_offset)
        try:
            version = parse_pep440(version_text, active_policy)
        except SemverCageError as error:
            raise _spec_error("invalid specifier version: " + error.detail, clause_offset) from error
        if operator == "~=" and len(version.release) < 2:
            raise _spec_error("compatible release specifiers need at least two release components", clause_offset, ERROR["UNSUPPORTED_PEP440_SPECIFIER"])
        output.append(Pep440Specifier(operator, operand, version, wildcard))
    return tuple(output)


def _cmp_result(operator: str, comparison: int) -> bool:
    if operator == "==":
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
    raise AssertionError("unknown ordered specifier operator")


def _release_prefix_matches(candidate: Pep440Version, boundary: Pep440Version) -> bool:
    length = len(boundary.release)
    padded = _padded_release(candidate, length)
    return padded[:length] == boundary.release


def _compatible_upper_bound(boundary: Pep440Version) -> Pep440Version:
    release = list(boundary.release[:-1])
    release[-1] += 1
    return Pep440Version(boundary.epoch, tuple(release))


def _candidate_for_specifier(candidate: Pep440Version, boundary: Pep440Version) -> Pep440Version:
    if boundary.local:
        return candidate
    return candidate.public()


def _match_one(candidate: Pep440Version, specifier: Pep440Specifier) -> bool:
    if specifier.operator == "===":
        return candidate.canonical() == specifier.operand.strip().lower().lstrip("v")
    boundary = specifier.version
    if boundary is None:
        return False
    if specifier.wildcard:
        matched = _release_prefix_matches(candidate.public(), boundary)
        return matched if specifier.operator == "==" else not matched
    effective = _candidate_for_specifier(candidate, boundary)
    if specifier.operator == "~=":
        upper = _compatible_upper_bound(boundary)
        return compare_pep440(effective, boundary) >= 0 and compare_pep440(effective, upper) < 0
    comparison = compare_pep440(effective, boundary)
    return _cmp_result(specifier.operator, comparison)


def _prereleases_allowed_by_specifiers(specifiers: Sequence[Pep440Specifier]) -> bool:
    for specifier in specifiers:
        if specifier.version is not None and specifier.version.is_prerelease:
            return True
    return False


def satisfies_pep440(
    version: Pep440Like,
    specifier: str,
    policy: Optional[Union[str, SemverPolicy]] = None,
    allow_prereleases: Optional[bool] = None,
) -> bool:
    """Return whether a PEP 440 version satisfies a specifier set.

    Prerelease and development candidates are excluded by default unless the
    caller allows them or the specifier set itself contains a prerelease or
    development boundary. This mirrors the safe conservative behavior expected
    in automated dependency resolution while remaining deterministic.
    """

    active_policy = get_policy(policy)
    candidate = _coerce_pep440(version)
    specifiers = parse_pep440_specifier(specifier, active_policy)
    prerelease_allowed = active_policy.allow_prereleases if allow_prereleases is None else bool(allow_prereleases)
    if candidate.is_prerelease and not prerelease_allowed and not _prereleases_allowed_by_specifiers(specifiers):
        return False
    for clause in specifiers:
        if not _match_one(candidate, clause):
            return False
    return True
