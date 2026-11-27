"""Bounded text validation helpers shared by parsers and auditors."""
from __future__ import annotations

import re
import unicodedata
from typing import Optional, Tuple

from .errors import PYSEMVERCAGE_ERROR_CODES as ERROR
from .errors import SemverInputError

BIDI_CONTROLS = frozenset(
    "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)
ZERO_WIDTH_CONTROLS = frozenset("\u200b\u200c\u200d\ufeff\u2060")
SHELL_METACHARACTERS = frozenset(";&|`$<>\\")


def is_surrogate(character: str) -> bool:
    codepoint = ord(character)
    return 0xD800 <= codepoint <= 0xDFFF


def has_surrogate(text: str) -> bool:
    return any(is_surrogate(character) for character in text)


def is_control(character: str, allow_tab: bool = False, allow_newline: bool = False) -> bool:
    codepoint = ord(character)
    if character == "\t" and allow_tab:
        return False
    if character in "\r\n" and allow_newline:
        return False
    return codepoint < 0x20 or codepoint == 0x7F


_CONTROL_PATTERNS = {
    (False, False): re.compile(r"[\x00-\x1f\x7f]"),
    (True, False): re.compile(r"[\x00-\x08\x0a-\x1f\x7f]"),
    (False, True): re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]"),
    (True, True): re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]"),
}


def control_offset(text: str, allow_tab: bool = False, allow_newline: bool = False) -> Optional[int]:
    match = _CONTROL_PATTERNS[(allow_tab, allow_newline)].search(text)
    return match.start() if match is not None else None


def format_offset(text: str) -> Optional[int]:
    if text.isascii():
        return None
    for index, character in enumerate(text):
        if character in BIDI_CONTROLS or character in ZERO_WIDTH_CONTROLS:
            return index
        if unicodedata.category(character) == "Cf":
            return index
    return None


def has_bidi(text: str) -> bool:
    return any(character in BIDI_CONTROLS for character in text)


def utf8_size(text: str, field: str = "input") -> int:
    try:
        return len(text.encode("utf-8", "strict"))
    except UnicodeEncodeError as error:
        if has_surrogate(text):
            raise SemverInputError(ERROR["UNPAIRED_SURROGATE"], field + " contains a lone UTF-16 surrogate") from error
        raise SemverInputError(ERROR["INVALID_UTF8"], field + " is not valid Unicode scalar text") from error


def validate_text(
    value: object,
    field: str,
    max_bytes: int,
    *,
    ascii_only: bool = False,
    allow_empty: bool = False,
    allow_tab: bool = False,
    allow_newline: bool = False,
) -> str:
    """Validate input type, UTF-8 scalar safety, size, and control characters."""

    if type(value) is not str:
        raise SemverInputError(ERROR["INVALID_INPUT"], field + " must be a str")
    size = utf8_size(value, field)
    if size > max_bytes:
        raise SemverInputError(
            ERROR["INPUT_TOO_LARGE"],
            field + " is limited to " + str(max_bytes) + " UTF-8 bytes",
        )
    if not value and not allow_empty:
        raise SemverInputError(ERROR["INVALID_INPUT"], field + " must not be empty")
    if "\x00" in value:
        raise SemverInputError(ERROR["NUL_BYTE"], field + " contains a NUL byte", value.index("\x00"))
    offset = control_offset(value, allow_tab=allow_tab, allow_newline=allow_newline)
    if offset is not None:
        raise SemverInputError(ERROR["CONTROL_CHARACTER"], field + " contains a control character", offset)
    offset = format_offset(value)
    if offset is not None:
        raise SemverInputError(ERROR["FORMAT_CHARACTER"], field + " contains a bidi or zero-width format character", offset)
    if ascii_only and not value.isascii():
        offset = next(index for index, character in enumerate(value) if ord(character) > 0x7F)
        raise SemverInputError(ERROR["NON_ASCII"], field + " must contain only ASCII characters", offset)
    return value


def ascii_identifier(character: str) -> bool:
    return ("a" <= character <= "z") or ("A" <= character <= "Z") or ("0" <= character <= "9")


def semver_identifier_character(character: str) -> bool:
    return ascii_identifier(character) or character == "-"


def pep440_local_character(character: str) -> bool:
    return ascii_identifier(character) or character in "-_"


def strip_terminal_controls(text: str) -> str:
    """Return single-line terminal-safe text without changing ordinary content."""

    output = []
    for character in text:
        codepoint = ord(character)
        if character == "\n":
            output.append("\\n")
        elif character == "\r":
            output.append("\\r")
        elif character == "\t":
            output.append("\\t")
        elif codepoint < 0x20 or codepoint == 0x7F or unicodedata.category(character) == "Cf":
            output.append("?")
        else:
            output.append(character)
    return "".join(output)


def split_shell_metacharacters(text: str) -> Tuple[int, ...]:
    return tuple(index for index, character in enumerate(text) if character in SHELL_METACHARACTERS)


def looks_non_latin_confusable(text: str) -> bool:
    """Heuristic for common homoglyph scripts without external Unicode data."""

    for character in text:
        codepoint = ord(character)
        if 0x0400 <= codepoint <= 0x052F:  # Cyrillic
            return True
        if 0x0370 <= codepoint <= 0x03FF:  # Greek
            return True
        if 0xFF00 <= codepoint <= 0xFFEF:  # fullwidth forms
            return True
        if 0x2000 <= codepoint <= 0x206F and character not in " ":
            return True
    return False


def nfkc_changed(text: str) -> bool:
    return unicodedata.normalize("NFKC", text) != text
