"""Bounded PEP 508 requirement line parsing helpers."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Tuple, Union

from ._immutable import harden_frozen_dataclass
from ._text import ascii_identifier, validate_text
from .errors import PYSEMVERCAGE_ERROR_CODES as ERROR
from .errors import RequirementParseError, SemverInputError
from .policy import SemverPolicy, get_policy

_NAME_EXTRA_CHARACTERS = frozenset("._-")


@harden_frozen_dataclass
@dataclass(frozen=True)
class ParsedRequirement:
    """Structural parse of a requirement line.

    The version specifier text is preserved here and validated by the audit
    layer so diagnostics can distinguish structural syntax hazards from unsafe
    version constraints.
    """

    name: str
    normalized_name: str
    extras: Tuple[str, ...] = field(default_factory=tuple)
    specifier: str = ""
    direct_reference: Optional[str] = None
    marker: Optional[str] = None
    raw: str = ""
    line_number: Optional[int] = None
    editable: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "extras", tuple(self.extras))


def normalize_pep503_name(name: str) -> str:
    """Normalize a Python distribution name using the PEP 503 rule."""

    output = []
    previous_separator = False
    for character in name.lower():
        if character in "-_.":
            if not previous_separator:
                output.append("-")
            previous_separator = True
        else:
            output.append(character)
            previous_separator = False
    return "".join(output)


def _name_character(character: str) -> bool:
    return ascii_identifier(character) or character in _NAME_EXTRA_CHARACTERS


def validate_distribution_name(name: str, offset: int = 0) -> str:
    if not name:
        raise RequirementParseError(ERROR["MALFORMED_REQUIREMENT"], "distribution name must not be empty", offset)
    if not all(_name_character(character) for character in name):
        for index, character in enumerate(name):
            if not _name_character(character):
                raise RequirementParseError(
                    ERROR["MALFORMED_REQUIREMENT"],
                    "distribution names may contain only ASCII letters, digits, dots, underscores, and hyphens",
                    offset + index,
                )
    if not ascii_identifier(name[0]) or not ascii_identifier(name[-1]):
        raise RequirementParseError(
            ERROR["MALFORMED_REQUIREMENT"],
            "distribution names must start and end with an ASCII letter or digit",
            offset,
        )
    return name


def _split_marker(text: str) -> Tuple[str, Optional[str], Optional[int]]:
    bracket_depth = 0
    quote: Optional[str] = None
    escaped = False
    for index, character in enumerate(text):
        if quote is not None:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == quote:
                quote = None
            continue
        if character in ('"', "'"):
            quote = character
            continue
        if character == "[":
            bracket_depth += 1
            continue
        if character == "]" and bracket_depth:
            bracket_depth -= 1
            continue
        if character == ";" and bracket_depth == 0:
            return text[:index], text[index + 1 :], index
    return text, None, None


def _parse_extras(text: str, position: int, policy: SemverPolicy) -> Tuple[Tuple[str, ...], int]:
    if position >= len(text) or text[position] != "[":
        return tuple(), position
    end = text.find("]", position + 1)
    if end < 0:
        raise RequirementParseError(ERROR["MALFORMED_REQUIREMENT"], "extras bracket is not closed", position)
    body = text[position + 1 : end]
    if not body.strip():
        raise RequirementParseError(ERROR["MALFORMED_REQUIREMENT"], "extras list must not be empty", position)
    pieces = body.split(",")
    if len(pieces) > 32:
        raise RequirementParseError(ERROR["MALFORMED_REQUIREMENT"], "at most 32 extras are supported", position)
    extras = []
    cursor = position + 1
    for piece in pieces:
        extra = piece.strip()
        try:
            validate_distribution_name(extra, cursor)
        except RequirementParseError:
            raise
        extras.append(extra)
        cursor += len(piece) + 1
    return tuple(extras), end + 1


def _skip_spaces(text: str, position: int) -> int:
    while position < len(text) and text[position] in " \t":
        position += 1
    return position


def validate_marker_text(marker: str, policy: SemverPolicy) -> None:
    """Validate a useful PEP 508 marker grammar without evaluating it."""

    try:
        validate_text(marker, "environment marker", policy.max_marker_bytes, ascii_only=True, allow_tab=True)
    except SemverInputError as error:
        raise RequirementParseError(error.code, error.detail, error.offset) from error
    lowered = marker.lower()
    for forbidden in ("__", "import", "eval", "exec", "open(", "os.", "sys.", "subprocess"):
        if forbidden in lowered:
            raise RequirementParseError(ERROR["MALFORMED_MARKER"], "environment marker contains forbidden evaluator-like text")

    tokens: List[Tuple[str, str, int]] = []
    position = 0
    length = len(marker)
    while position < length:
        character = marker[position]
        if character.isspace():
            position += 1
            continue
        if character == "(":
            tokens.append(("LPAR", character, position))
            position += 1
            continue
        if character == ")":
            tokens.append(("RPAR", character, position))
            position += 1
            continue
        if character in ('"', "'"):
            quote = character
            start = position
            position += 1
            escaped = False
            closed = False
            while position < length:
                current = marker[position]
                if escaped:
                    escaped = False
                    position += 1
                    continue
                if current == "\\":
                    escaped = True
                    position += 1
                    continue
                if current == quote:
                    position += 1
                    closed = True
                    break
                position += 1
            if not closed:
                raise RequirementParseError(ERROR["MALFORMED_MARKER"], "marker string literal is not closed", start)
            tokens.append(("STRING", marker[start:position], start))
            continue
        matched_operator = ""
        for operator in ("==", "!=", "<=", ">=", "~=", "<", ">"):
            if marker.startswith(operator, position):
                matched_operator = operator
                break
        if matched_operator:
            tokens.append(("OP", matched_operator, position))
            position += len(matched_operator)
            continue
        if ascii_identifier(character) or character in "._":
            start = position
            while position < length and (ascii_identifier(marker[position]) or marker[position] in "._"):
                position += 1
            word = marker[start:position]
            lowered_word = word.lower()
            if lowered_word == "and":
                tokens.append(("AND", word, start))
            elif lowered_word == "or":
                tokens.append(("OR", word, start))
            elif lowered_word == "not":
                tokens.append(("NOT", word, start))
            elif lowered_word == "in":
                tokens.append(("IN", word, start))
            else:
                tokens.append(("IDENT", word, start))
            continue
        raise RequirementParseError(ERROR["MALFORMED_MARKER"], "environment marker contains an unexpected character", position)
    tokens.append(("EOF", "", length))

    state = {"position": 0}

    def current() -> Tuple[str, str, int]:
        return tokens[state["position"]]

    def advance() -> Tuple[str, str, int]:
        token = current()
        state["position"] += 1
        return token

    def fail(message: str, token: Tuple[str, str, int]) -> None:
        raise RequirementParseError(ERROR["MALFORMED_MARKER"], message, token[2])

    def parse_variable() -> None:
        token = current()
        if token[0] not in ("IDENT", "STRING"):
            fail("expected a marker variable or string literal", token)
        advance()

    def parse_operator() -> None:
        token = current()
        if token[0] in ("OP", "IN"):
            advance()
            return
        if token[0] == "NOT":
            advance()
            if current()[0] != "IN":
                fail("expected 'in' after 'not' in a marker operator", current())
            advance()
            return
        fail("expected a marker comparison operator", token)

    def parse_expression(depth: int) -> None:
        if depth > 32:
            fail("environment marker nesting is too deep", current())
        token = current()
        if token[0] == "LPAR":
            advance()
            parse_or(depth + 1)
            if current()[0] != "RPAR":
                fail("expected a closing parenthesis in environment marker", current())
            advance()
            return
        parse_variable()
        parse_operator()
        parse_variable()

    def parse_and(depth: int) -> None:
        parse_expression(depth)
        while current()[0] == "AND":
            advance()
            parse_expression(depth)

    def parse_or(depth: int) -> None:
        parse_and(depth)
        while current()[0] == "OR":
            advance()
            parse_and(depth)

    if not tokens or tokens[0][0] == "EOF":
        raise RequirementParseError(ERROR["MALFORMED_MARKER"], "environment marker must not be empty")
    parse_or(0)
    if current()[0] != "EOF":
        fail("unexpected trailing text in environment marker", current())


def parse_requirement_line(
    line: str,
    policy: Optional[Union[str, SemverPolicy]] = None,
    line_number: Optional[int] = None,
    editable: bool = False,
) -> ParsedRequirement:
    """Parse the structural form of one PEP 508 requirement line."""

    active_policy = get_policy(policy)
    try:
        text = validate_text(line, "requirement", active_policy.max_requirement_bytes, allow_tab=True)
    except SemverInputError as error:
        raise RequirementParseError(error.code, error.detail, error.offset) from error
    stripped = text.strip()
    if not stripped:
        raise RequirementParseError(ERROR["MALFORMED_REQUIREMENT"], "requirement line must not be empty")
    core, marker, _marker_offset = _split_marker(stripped)
    core = core.strip()
    if marker is not None:
        marker = marker.strip()
        if not marker:
            raise RequirementParseError(ERROR["MALFORMED_MARKER"], "environment marker must not be empty")
        validate_marker_text(marker, active_policy)
    if not core:
        raise RequirementParseError(ERROR["MALFORMED_REQUIREMENT"], "requirement name must not be empty")

    position = 0
    while position < len(core) and _name_character(core[position]):
        position += 1
    name = core[:position]
    name_offset = len(stripped) - len(core)
    validate_distribution_name(name, name_offset)
    extras, position = _parse_extras(core, position, active_policy)
    position = _skip_spaces(core, position)

    direct_reference: Optional[str] = None
    specifier = ""
    if position < len(core) and core[position] == "@":
        position += 1
        position = _skip_spaces(core, position)
        direct_reference = core[position:].strip()
        if not direct_reference:
            raise RequirementParseError(ERROR["MALFORMED_REQUIREMENT"], "direct reference must not be empty", position)
        if any(character.isspace() for character in direct_reference):
            raise RequirementParseError(ERROR["MALFORMED_REQUIREMENT"], "direct references must not contain whitespace", position)
    else:
        specifier = core[position:].strip()
        if specifier and specifier[0] not in "(<>=!~":
            raise RequirementParseError(ERROR["MALFORMED_REQUIREMENT"], "version specifier must start with a comparison operator", position)
        if specifier.startswith("("):
            if not specifier.endswith(")"):
                raise RequirementParseError(ERROR["MALFORMED_REQUIREMENT"], "parenthesized version specifier is not closed", position)
            specifier = specifier[1:-1].strip()
        if specifier and specifier.startswith("@"):  # unreachable after the direct branch, kept explicit for clarity
            raise RequirementParseError(ERROR["MALFORMED_REQUIREMENT"], "malformed direct reference", position)
    return ParsedRequirement(
        name=name,
        normalized_name=normalize_pep503_name(name),
        extras=extras,
        specifier=specifier,
        direct_reference=direct_reference,
        marker=marker,
        raw=line,
        line_number=line_number,
        editable=editable,
    )
