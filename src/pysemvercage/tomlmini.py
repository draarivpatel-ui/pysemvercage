"""A bounded, dependency-free TOML subset parser used on Python 3.9 and 3.10.

It intentionally implements the TOML constructs needed by ordinary project
metadata: tables, array tables, dotted keys, strings, numbers, booleans,
arrays, and inline tables. Unsupported or malformed input raises a typed
TomlParseError instead of being guessed at.
"""
from __future__ import annotations

import math
import re
from typing import Any, Dict, List, Optional, Tuple, Union

from ._text import is_surrogate, validate_text
from .errors import PYSEMVERCAGE_ERROR_CODES as ERROR
from .errors import SemverInputError, TomlParseError
from .policy import SemverPolicy, get_policy

_MAX_DEPTH = 32
_MAX_STRING_BYTES = 65536
_MAX_SCALAR_CHARACTERS = 256
_SCALAR_DELIMITER_RE = re.compile(r"[ \t\r\n,#\]}]")
_BASIC_STRING_TOKEN_RE = re.compile(r'["\\\n\r\x00-\x08\x0b\x0c\x0e-\x1f\x7f]')
_MULTILINE_BASIC_TOKEN_RE = re.compile(r'(?:"""|\\|\x00-\x08\x0b\x0c\x0e-\x1f\x7f)')
_LITERAL_STRING_TOKEN_RE = re.compile(r"['\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_MULTILINE_LITERAL_TOKEN_RE = re.compile(r"(?:'''|\x00-\x08\x0b\x0c\x0e-\x1f\x7f)")


def _error(code: str, detail: str, position: Optional[int] = None) -> TomlParseError:
    return TomlParseError(code, detail, position)


class _Parser:
    def __init__(self, text: str, policy: SemverPolicy) -> None:
        self.text = text
        self.length = len(text)
        self.position = 0
        self.policy = policy
        self.root: Dict[str, Any] = {}
        self.defined_tables = set()

    def eof(self) -> bool:
        return self.position >= self.length

    def current(self) -> str:
        return self.text[self.position]

    def fail(self, detail: str, code: str = ERROR["TOML_MALFORMED"], position: Optional[int] = None) -> None:
        raise _error(code, detail, self.position if position is None else position)

    def skip_inline_space(self) -> None:
        while not self.eof() and self.current() in " \t":
            self.position += 1

    def skip_space_comments_and_newlines(self) -> None:
        while not self.eof():
            character = self.current()
            if character in " \t\r\n":
                self.position += 1
                continue
            if character == "#":
                while not self.eof() and self.current() not in "\r\n":
                    self.position += 1
                continue
            break

    def end_statement(self) -> None:
        self.skip_inline_space()
        if not self.eof() and self.current() == "#":
            while not self.eof() and self.current() not in "\r\n":
                self.position += 1
        if self.eof():
            return
        if self.current() == "\r":
            self.position += 1
            if not self.eof() and self.current() == "\n":
                self.position += 1
            return
        if self.current() == "\n":
            self.position += 1
            return
        self.fail("unexpected characters after a TOML statement")

    def parse(self) -> Dict[str, Any]:
        current_table = self.root
        while True:
            self.skip_space_comments_and_newlines()
            if self.eof():
                return self.root
            if self.current() == "[":
                parts, array_table = self.parse_table_header()
                current_table = self.navigate_table(parts, array_table)
                self.end_statement()
                continue
            key = self.parse_key()
            self.skip_inline_space()
            if self.eof() or self.current() != "=":
                self.fail("expected '=' after a TOML key")
            self.position += 1
            self.skip_inline_space()
            value = self.parse_value(0)
            self.assign_value(current_table, key, value)
            self.end_statement()

    def parse_bare_key_part(self) -> str:
        start = self.position
        while not self.eof():
            character = self.current()
            if ("a" <= character <= "z") or ("A" <= character <= "Z") or ("0" <= character <= "9") or character in "_-":
                self.position += 1
                continue
            break
        if self.position == start:
            self.fail("expected a bare or quoted TOML key")
        return self.text[start:self.position]

    def parse_key(self) -> Tuple[str, ...]:
        parts = []
        while True:
            self.skip_inline_space()
            if self.eof():
                self.fail("unexpected end of input in a TOML key")
            if self.current() == '"':
                part = self.parse_basic_string(multiline=False, key_context=True)
            elif self.current() == "'":
                part = self.parse_literal_string(multiline=False, key_context=True)
            else:
                part = self.parse_bare_key_part()
            if not part:
                self.fail("TOML key parts must not be empty")
            parts.append(part)
            self.skip_inline_space()
            if not self.eof() and self.current() == ".":
                self.position += 1
                continue
            return tuple(parts)

    def parse_table_header(self) -> Tuple[Tuple[str, ...], bool]:
        if self.current() != "[":
            self.fail("expected a TOML table header")
        self.position += 1
        array_table = False
        if not self.eof() and self.current() == "[":
            array_table = True
            self.position += 1
        key = self.parse_key()
        self.skip_inline_space()
        if self.eof() or self.current() != "]":
            self.fail("TOML table header is missing its closing bracket")
        self.position += 1
        if array_table:
            if self.eof() or self.current() != "]":
                self.fail("TOML array table header is missing its second closing bracket")
            self.position += 1
        return key, array_table

    def navigate_table(self, parts: Tuple[str, ...], array_table: bool) -> Dict[str, Any]:
        table = self.root
        for depth, part in enumerate(parts):
            final = depth == len(parts) - 1
            if final:
                if array_table:
                    existing = table.get(part)
                    if existing is None:
                        existing = []
                        table[part] = existing
                    if not isinstance(existing, list):
                        self.fail("TOML array table conflicts with an existing value")
                    new_table: Dict[str, Any] = {}
                    existing.append(new_table)
                    return new_table
                key_path = tuple(parts[: depth + 1])
                if key_path in self.defined_tables:
                    self.fail("TOML table is defined more than once")
                existing = table.get(part)
                if existing is None:
                    existing = {}
                    table[part] = existing
                if not isinstance(existing, dict):
                    self.fail("TOML table conflicts with an existing value")
                self.defined_tables.add(key_path)
                return existing
            existing = table.get(part)
            if existing is None:
                existing = {}
                table[part] = existing
            if isinstance(existing, list):
                if not existing or not isinstance(existing[-1], dict):
                    self.fail("TOML array table has no current table")
                table = existing[-1]
                continue
            if not isinstance(existing, dict):
                self.fail("TOML dotted table path conflicts with an existing value")
            table = existing
        return table

    def assign_value(self, table: Dict[str, Any], parts: Tuple[str, ...], value: Any) -> None:
        current = table
        for part in parts[:-1]:
            existing = current.get(part)
            if existing is None:
                existing = {}
                current[part] = existing
            if isinstance(existing, list):
                if not existing or not isinstance(existing[-1], dict):
                    self.fail("TOML dotted key conflicts with an array value")
                existing = existing[-1]
            if not isinstance(existing, dict):
                self.fail("TOML dotted key conflicts with an existing value")
            current = existing
        final = parts[-1]
        if final in current:
            self.fail("TOML key is defined more than once")
        current[final] = value

    def parse_escape(self) -> str:
        if self.eof():
            self.fail("unterminated escape sequence in a basic string")
        character = self.current()
        self.position += 1
        simple = {
            "b": "\b",
            "t": "\t",
            "n": "\n",
            "f": "\f",
            "r": "\r",
            '"': '"',
            "\\": "\\",
        }
        if character in simple:
            return simple[character]
        if character in ("u", "U"):
            count = 4 if character == "u" else 8
            if self.position + count > self.length:
                self.fail("unicode escape sequence is truncated")
            digits = self.text[self.position : self.position + count]
            if not all(("0" <= item <= "9") or ("a" <= item.lower() <= "f") for item in digits):
                self.fail("unicode escape sequence contains non-hexadecimal digits")
            self.position += count
            codepoint = int(digits, 16)
            if 0xD800 <= codepoint <= 0xDFFF or codepoint > 0x10FFFF:
                self.fail("unicode escape sequence is not a Unicode scalar value")
            return chr(codepoint)
        self.fail("unsupported escape sequence in a basic string")

    def check_string(self, output: List[str], multiline: bool) -> str:
        value = "".join(output)
        if len(value.encode("utf-8", "strict")) > _MAX_STRING_BYTES:
            self.fail("TOML string exceeds the byte bound", ERROR["TOML_TOO_LARGE"])
        for index, character in enumerate(value):
            if is_surrogate(character):
                self.fail("TOML string contains a lone UTF-16 surrogate", ERROR["TOML_MALFORMED"])
        return value

    def parse_basic_string(self, multiline: bool, key_context: bool = False) -> str:
        quote_size = 3 if multiline else 1
        self.position += quote_size
        output: List[str] = []
        if multiline and not self.eof() and self.current() == "\n":
            self.position += 1
        elif multiline and self.text.startswith("\r\n", self.position):
            self.position += 2
        byte_size = 0
        cursor = self.position
        token_re = _MULTILINE_BASIC_TOKEN_RE if multiline else _BASIC_STRING_TOKEN_RE
        while True:
            match = token_re.search(self.text, cursor)
            if match is None:
                self.fail("basic string is not closed")
            chunk = self.text[cursor:match.start()]
            if chunk:
                byte_size += len(chunk.encode("utf-8", "strict"))
                if byte_size > _MAX_STRING_BYTES:
                    self.fail("TOML string exceeds the byte bound", ERROR["TOML_TOO_LARGE"])
                output.append(chunk)
            token = match.group(0)
            if (multiline and token == '"""') or (not multiline and token == '"'):
                self.position = match.end()
                return self.check_string(output, multiline)
            if token == "\\":
                self.position = match.start() + 1
                escaped = self.parse_escape()
                byte_size += len(escaped.encode("utf-8", "strict"))
                if byte_size > _MAX_STRING_BYTES:
                    self.fail("TOML string exceeds the byte bound", ERROR["TOML_TOO_LARGE"])
                output.append(escaped)
                cursor = self.position
                continue
            if not multiline and token in "\r\n":
                self.fail("single-line basic string contains a newline")
            self.fail("TOML string contains a raw control character", ERROR["TOML_MALFORMED"], match.start())

    def parse_literal_string(self, multiline: bool, key_context: bool = False) -> str:
        quote_size = 3 if multiline else 1
        self.position += quote_size
        output: List[str] = []
        if multiline and not self.eof() and self.current() == "\n":
            self.position += 1
        elif multiline and self.text.startswith("\r\n", self.position):
            self.position += 2
        while not self.eof():
            if multiline and self.text.startswith("'''", self.position):
                self.position += 3
                return self.check_string(output, True)
            if not multiline and self.current() == "'":
                self.position += 1
                return self.check_string(output, False)
            character = self.current()
            if not multiline and character in "\r\n":
                self.fail("single-line literal string contains a newline")
            codepoint = ord(character)
            raw_allowed = character == "\t" or (multiline and character in "\r\n")
            if (codepoint < 0x20 or codepoint == 0x7F) and not raw_allowed:
                self.fail("TOML string contains a raw control character", ERROR["TOML_MALFORMED"])
            output.append(character)
            self.position += 1
            if len(output) > _MAX_STRING_BYTES:
                self.fail("TOML string exceeds the byte bound", ERROR["TOML_TOO_LARGE"])
        self.fail("literal string is not closed")

    def parse_array(self, depth: int) -> List[Any]:
        self.position += 1
        output: List[Any] = []
        while True:
            self.skip_space_comments_and_newlines()
            if self.eof():
                self.fail("TOML array is not closed")
            if self.current() == "]":
                self.position += 1
                return output
            if len(output) >= 4096:
                self.fail("TOML array contains too many items", ERROR["TOML_TOO_LARGE"])
            output.append(self.parse_value(depth + 1))
            self.skip_space_comments_and_newlines()
            if self.eof():
                self.fail("TOML array is not closed")
            if self.current() == ",":
                self.position += 1
                continue
            if self.current() == "]":
                self.position += 1
                return output
            self.fail("expected a comma or closing bracket in a TOML array")

    def parse_inline_table(self, depth: int) -> Dict[str, Any]:
        self.position += 1
        output: Dict[str, Any] = {}
        while True:
            self.skip_inline_space()
            if self.eof():
                self.fail("TOML inline table is not closed")
            if self.current() == "}":
                self.position += 1
                return output
            if len(output) >= 1024:
                self.fail("TOML inline table contains too many keys", ERROR["TOML_TOO_LARGE"])
            key = self.parse_key()
            self.skip_inline_space()
            if self.eof() or self.current() != "=":
                self.fail("expected '=' inside a TOML inline table")
            self.position += 1
            self.skip_inline_space()
            value = self.parse_value(depth + 1)
            self.assign_value(output, key, value)
            self.skip_inline_space()
            if self.eof():
                self.fail("TOML inline table is not closed")
            if self.current() == ",":
                self.position += 1
                continue
            if self.current() == "}":
                self.position += 1
                return output
            if self.current() in "\r\n":
                self.fail("newlines are not supported inside inline tables")
            self.fail("expected a comma or closing brace in a TOML inline table")

    def clean_number(self, token: str) -> str:
        if token.startswith("_") or token.endswith("_") or "__" in token:
            self.fail("TOML numeric underscores are misplaced")
        return token.replace("_", "")

    def parse_scalar_token(self) -> Any:
        start = self.position
        match = _SCALAR_DELIMITER_RE.search(self.text, start)
        end = self.length if match is None else match.start()
        self.position = end
        token = self.text[start:end]
        if not token:
            self.fail("expected a TOML value", position=start)
        if len(token) > _MAX_SCALAR_CHARACTERS:
            self.fail("TOML scalar exceeds the bounded length", ERROR["TOML_TOO_LARGE"], start)
        lowered = token.lower()
        if lowered in ("inf", "+inf", "-inf"):
            return float(token.replace("+", "").replace("inf", "inf"))
        if lowered in ("nan", "+nan", "-nan"):
            return math.nan
        signless = token[1:] if token.startswith(("+", "-")) else token
        sign = -1 if token.startswith("-") else 1
        lowered_signless = signless.lower()
        try:
            if lowered_signless.startswith("0x"):
                digits = self.clean_number(signless[2:])
                if not digits or not all(("0" <= c <= "9") or ("a" <= c.lower() <= "f") for c in digits):
                    self.fail("malformed hexadecimal integer", position=start)
                return sign * int(digits, 16)
            if lowered_signless.startswith("0o"):
                digits = self.clean_number(signless[2:])
                if not digits or not all("0" <= c <= "7" for c in digits):
                    self.fail("malformed octal integer", position=start)
                return sign * int(digits, 8)
            if lowered_signless.startswith("0b"):
                digits = self.clean_number(signless[2:])
                if not digits or not all(c in "01" for c in digits):
                    self.fail("malformed binary integer", position=start)
                return sign * int(digits, 2)
            cleaned = self.clean_number(signless)
            if cleaned and all("0" <= c <= "9" for c in cleaned):
                return sign * int(cleaned, 10)
            float_characters = frozenset("0123456789.eE+-")
            if any(c in cleaned for c in ".eE") and cleaned and all(c in float_characters for c in cleaned):
                return sign * float(cleaned)
        except ValueError:
            self.fail("malformed numeric value", position=start)
        if self.looks_like_datetime(token):
            return token
        self.fail("unsupported or malformed TOML scalar value", ERROR["TOML_UNSUPPORTED"], start)

    def looks_like_datetime(self, token: str) -> bool:
        if len(token) < 8:
            return False
        if len(token) >= 10 and token[4] == "-" and token[7] == "-" and token[:4].isdigit() and token[5:7].isdigit() and token[8:10].isdigit():
            return True
        if len(token) >= 8 and token[2] == ":" and token[5] == ":" and token[:2].isdigit() and token[3:5].isdigit() and token[6:8].isdigit():
            return True
        return False

    def parse_value(self, depth: int) -> Any:
        if depth > _MAX_DEPTH:
            self.fail("TOML value nesting is too deep", ERROR["TOML_TOO_DEEP"])
        if self.eof():
            self.fail("expected a TOML value")
        if self.text.startswith('"""', self.position):
            return self.parse_basic_string(multiline=True)
        if self.text.startswith("'''", self.position):
            return self.parse_literal_string(multiline=True)
        character = self.current()
        if character == '"':
            return self.parse_basic_string(multiline=False)
        if character == "'":
            return self.parse_literal_string(multiline=False)
        if character == "[":
            return self.parse_array(depth + 1)
        if character == "{":
            return self.parse_inline_table(depth + 1)
        if self.text.startswith("true", self.position) and self.scalar_boundary(self.position + 4):
            self.position += 4
            return True
        if self.text.startswith("false", self.position) and self.scalar_boundary(self.position + 5):
            self.position += 5
            return False
        return self.parse_scalar_token()

    def scalar_boundary(self, position: int) -> bool:
        if position >= self.length:
            return True
        return self.text[position] in " \t\r\n,#]}"


def loads(text: str, policy: Optional[Union[str, SemverPolicy]] = None) -> Dict[str, Any]:
    """Parse bounded TOML text into ordinary Python dictionaries and lists."""

    active_policy = get_policy(policy)
    try:
        checked = validate_text(text, "toml document", active_policy.max_input_bytes, allow_empty=True, allow_tab=True, allow_newline=True)
    except SemverInputError as error:
        raise TomlParseError(error.code, error.detail, error.offset) from error
    parser = _Parser(checked, active_policy)
    return parser.parse()
