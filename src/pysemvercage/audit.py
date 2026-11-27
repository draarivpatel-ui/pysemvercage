"""PEP 508, requirements.txt, pyproject.toml, and upgrade security audits."""
from __future__ import annotations

import posixpath
import shlex
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from ._text import (
    control_offset,
    format_offset,
    has_bidi,
    looks_non_latin_confusable,
    nfkc_changed,
    split_shell_metacharacters,
)
from .errors import PYSEMVERCAGE_ERROR_CODES as ERROR
from .errors import RequirementParseError, SemverCageError
from .model import SemverAuditResult, SemverFinding, severity_rank
from .pep440 import Pep440Version, compare_pep440, parse_pep440, parse_pep440_specifier
from .policy import SemverPolicy, get_policy
from .requirement import ParsedRequirement, normalize_pep503_name, parse_requirement_line
from .semver import SemVer, compare_semver, parse_semver
from .tomlmini import loads as load_toml_subset

AUDIT_CODES: Dict[str, str] = {
    "UNPINNED_DEPENDENCY": "PYSEMVERCAGE_UNPINNED_DEPENDENCY",
    "PINNING_REQUIRED": "PYSEMVERCAGE_PINNING_REQUIRED",
    "BROAD_SPECIFIER": "PYSEMVERCAGE_BROAD_SPECIFIER",
    "NEGATIVE_ONLY_SPECIFIER": "PYSEMVERCAGE_NEGATIVE_ONLY_SPECIFIER",
    "WILDCARD_SPECIFIER": "PYSEMVERCAGE_WILDCARD_SPECIFIER",
    "PRERELEASE_SPECIFIER": "PYSEMVERCAGE_PRERELEASE_SPECIFIER",
    "ARBITRARY_EQUALITY": "PYSEMVERCAGE_ARBITRARY_EQUALITY",
    "DIRECT_URL_REFERENCE": "PYSEMVERCAGE_DIRECT_URL_REFERENCE",
    "VCS_URL_REFERENCE": "PYSEMVERCAGE_VCS_URL_REFERENCE",
    "MUTABLE_VCS_REFERENCE": "PYSEMVERCAGE_MUTABLE_VCS_REFERENCE",
    "LOCAL_PATH_REFERENCE": "PYSEMVERCAGE_LOCAL_PATH_REFERENCE",
    "CREDENTIALS_IN_URL": "PYSEMVERCAGE_CREDENTIALS_IN_URL",
    "INSECURE_HTTP_URL": "PYSEMVERCAGE_INSECURE_HTTP_URL",
    "UNTRUSTED_INDEX_HOST": "PYSEMVERCAGE_UNTRUSTED_INDEX_HOST",
    "NO_INDEX": "PYSEMVERCAGE_NO_INDEX",
    "EXTRA_INDEX_URL": "PYSEMVERCAGE_EXTRA_INDEX_URL",
    "TRUSTED_HOST": "PYSEMVERCAGE_TRUSTED_HOST",
    "FIND_LINKS": "PYSEMVERCAGE_FIND_LINKS",
    "NO_VERIFY": "PYSEMVERCAGE_NO_VERIFY",
    "PRERELEASE_ENABLEMENT": "PYSEMVERCAGE_PRERELEASE_ENABLEMENT",
    "REQUIREMENT_TRAVERSAL": "PYSEMVERCAGE_REQUIREMENT_TRAVERSAL",
    "UNKNOWN_PIP_OPTION": "PYSEMVERCAGE_UNKNOWN_PIP_OPTION",
    "SHELL_METACHARACTER": "PYSEMVERCAGE_SHELL_METACHARACTER",
    "CRLF_INJECTION": "PYSEMVERCAGE_CRLF_INJECTION",
    "LINE_SEPARATOR_INJECTION": "PYSEMVERCAGE_LINE_SEPARATOR_INJECTION",
    "WEAK_HASH": "PYSEMVERCAGE_WEAK_HASH",
    "INVALID_HASH": "PYSEMVERCAGE_INVALID_HASH",
    "UNSUPPORTED_HASH_ALGORITHM": "PYSEMVERCAGE_UNSUPPORTED_HASH_ALGORITHM",
    "MISSING_HASH": "PYSEMVERCAGE_MISSING_HASH",
    "NON_ASCII_PACKAGE_NAME": "PYSEMVERCAGE_NON_ASCII_PACKAGE_NAME",
    "HOMOGLYPH_PACKAGE_NAME": "PYSEMVERCAGE_HOMOGLYPH_PACKAGE_NAME",
    "BIDI_PACKAGE_NAME": "PYSEMVERCAGE_BIDI_PACKAGE_NAME",
    "PRIVATE_PACKAGE_NAME": "PYSEMVERCAGE_PRIVATE_PACKAGE_NAME",
    "NAME_NORMALIZATION_COLLISION": "PYSEMVERCAGE_NAME_NORMALIZATION_COLLISION",
    "DUPLICATE_REQUIREMENT": "PYSEMVERCAGE_DUPLICATE_REQUIREMENT",
    "DUPLICATE_CONFLICTING_ENTRY": "PYSEMVERCAGE_DUPLICATE_CONFLICTING_ENTRY",
    "ENVIRONMENT_MARKER_PRESENT": "PYSEMVERCAGE_ENVIRONMENT_MARKER_PRESENT",
    "INVALID_PYPROJECT_SHAPE": "PYSEMVERCAGE_INVALID_PYPROJECT_SHAPE",
    "DOWNGRADE_ATTACK": "PYSEMVERCAGE_DOWNGRADE_ATTACK",
    "MAJOR_VERSION_JUMP": "PYSEMVERCAGE_MAJOR_VERSION_JUMP",
    "PRERELEASE_TRANSITION": "PYSEMVERCAGE_PRERELEASE_TRANSITION",
    "BUILD_METADATA_CHANGE": "PYSEMVERCAGE_BUILD_METADATA_CHANGE",
    "LOCAL_VERSION_CHANGE": "PYSEMVERCAGE_LOCAL_VERSION_CHANGE",
    "EPOCH_CHANGE": "PYSEMVERCAGE_EPOCH_CHANGE",
    "INVALID_UPGRADE_INPUT": "PYSEMVERCAGE_INVALID_UPGRADE_INPUT",
    "MAX_FINDINGS": "PYSEMVERCAGE_MAX_FINDINGS",
}

CODE = AUDIT_CODES
_HASH_HEX_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64, "sha384": 96, "sha512": 128}
_VCS_SCHEMES = ("git+", "hg+", "svn+", "bzr+")
_ARCHIVE_SUFFIXES = (".whl", ".tar.gz", ".tgz", ".zip", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")
_BENIGN_OPTIONS = {
    "--no-input",
    "--disable-pip-version-check",
    "--use-pep517",
    "--no-use-pep517",
    "--no-build-isolation",
    "--no-cache-dir",
    "--no-deps",
    "--ignore-installed",
    "--upgrade",
    "--force-reinstall",
    "--no-binary",
    "--only-binary",
    "--prefer-binary",
    "--config-settings",
    "--global-option",
    "--compile-option",
    "--install-option",
    "--abi",
    "--platform",
    "--python-version",
    "--implementation",
    "--target",
    "--prefix",
    "--root",
    "--user",
    "--system",
}
_PIP_LONG_OPTIONS = {
    "--index-url": True,
    "--pypi-url": True,
    "--extra-index-url": True,
    "--no-index": False,
    "--no-verify": False,
    "--constraint": True,
    "--requirement": True,
    "--editable": True,
    "--find-links": True,
    "--no-binary": True,
    "--only-binary": True,
    "--prefer-binary": False,
    "--require-hashes": False,
    "--pre": False,
    "--all-releases": True,
    "--only-final": True,
    "--trusted-host": True,
    "--use-feature": True,
    "--hash": True,
    "--config-settings": True,
}
_PIP_SHORT_OPTIONS = {
    "-i": "--index-url",
    "-c": "--constraint",
    "-r": "--requirement",
    "-e": "--editable",
    "-f": "--find-links",
    "-C": "--config-settings",
}


@dataclass
class _Entry:
    name: str
    normalized_name: str
    raw_name: str
    specifier: str
    direct_reference: Optional[str]
    line: Optional[int]
    source: Optional[str]
    editable: bool = False
    hashes: Tuple[Tuple[str, str], ...] = field(default_factory=tuple)
    installable: bool = True


def _add_finding(
    findings: List[SemverFinding],
    policy: SemverPolicy,
    code: str,
    message: str,
    severity: str,
    *,
    line: Optional[int] = None,
    column: Optional[int] = None,
    source: Optional[str] = None,
    details: Optional[Mapping[str, Any]] = None,
) -> None:
    if len(findings) >= policy.max_findings:
        if code == AUDIT_CODES["MAX_FINDINGS"] or any(finding.code == AUDIT_CODES["MAX_FINDINGS"] for finding in findings):
            return
        lowest_index = min(range(len(findings)), key=lambda index: severity_rank(findings[index].severity))
        findings[lowest_index] = SemverFinding(
            code=AUDIT_CODES["MAX_FINDINGS"],
            message="finding limit reached; audit fails closed because later findings may be hidden",
            severity="critical",
            details={"max_findings": policy.max_findings, "triggering_code": code},
        )
        return
    findings.append(
        SemverFinding(
            code=code,
            message=message,
            severity=severity,
            line=line,
            column=column,
            source=source,
            details=dict(details or {}),
        )
    )


def _merge_findings(findings: List[SemverFinding], additions: Iterable[SemverFinding], policy: SemverPolicy) -> None:
    for finding in additions:
        _add_finding(
            findings,
            policy,
            finding.code,
            finding.message,
            finding.severity,
            line=finding.line,
            column=finding.column,
            source=finding.source,
            details=finding.details,
        )


def _result(subject: str, policy: SemverPolicy, findings: Sequence[SemverFinding], stats: Optional[Mapping[str, Any]] = None) -> SemverAuditResult:
    allowed = not any(policy.blocks(finding.severity) for finding in findings)
    return SemverAuditResult(
        allowed=allowed,
        findings=tuple(findings),
        subject=subject,
        policy=policy.name,
        stats=dict(stats or {}),
    )


def _coerce_audit_text(value: Any, field_name: str) -> Tuple[Optional[str], Optional[str]]:
    if type(value) is str:
        return value, None
    if type(value) is bytes:
        try:
            return value.decode("utf-8", "strict"), None
        except UnicodeDecodeError:
            return None, field_name + " is not valid UTF-8"
    return None, field_name + " must be str or bytes"


def _audit_text_safety(
    text: str,
    field_name: str,
    findings: List[SemverFinding],
    policy: SemverPolicy,
    *,
    line: Optional[int] = None,
    source: Optional[str] = None,
    allow_newline: bool = False,
) -> None:
    if "\x00" in text:
        _add_finding(findings, policy, ERROR["NUL_BYTE"], field_name + " contains a NUL byte", "critical", line=line, column=text.index("\x00"), source=source)
    control_index = control_offset(text, allow_tab=True, allow_newline=allow_newline)
    if control_index is not None:
        codepoint = ord(text[control_index])
        _add_finding(
            findings,
            policy,
            ERROR["CONTROL_CHARACTER"],
            field_name + " contains a control character",
            "critical",
            line=line,
            column=control_index,
            source=source,
            details={"codepoint": codepoint},
        )
    offset = format_offset(text)
    if offset is not None:
        _add_finding(
            findings,
            policy,
            ERROR["FORMAT_CHARACTER"],
            field_name + " contains a bidi or zero-width format character",
            "critical",
            line=line,
            column=offset,
            source=source,
        )
    for separator in ("\u2028", "\u2029"):
        if separator in text:
            _add_finding(
                findings,
                policy,
                AUDIT_CODES["LINE_SEPARATOR_INJECTION"],
                field_name + " contains a Unicode line separator",
                "high",
                line=line,
                column=text.index(separator),
                source=source,
            )
            break


def _strip_inline_comment(line: str) -> str:
    quote: Optional[str] = None
    escaped = False
    for index, character in enumerate(line):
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
        if character == "#" and (index == 0 or line[index - 1].isspace()):
            return line[:index]
    return line


def _shlex_tokens(line: str) -> Tuple[List[str], Optional[str]]:
    try:
        return shlex.split(line, posix=True), None
    except ValueError as error:
        return [], str(error)


def _split_option_value(tokens: Sequence[str], index: int = 0) -> Tuple[str, Optional[str], bool]:
    token = tokens[index] if index < len(tokens) else ""
    if "=" in token:
        name, value = token.split("=", 1)
        return name, value, True
    if index + 1 < len(tokens):
        return token, tokens[index + 1], False
    return token, None, False


def _resolve_long_option(raw_name: str) -> str:
    if raw_name in _PIP_LONG_OPTIONS:
        return raw_name
    matches = [name for name in _PIP_LONG_OPTIONS if name.startswith(raw_name)]
    if len(matches) == 1:
        return matches[0]
    return raw_name


def _scan_pip_options(tokens: Sequence[str]) -> Tuple[Tuple[str, str, Optional[str], bool], ...]:
    """Scan pip options the way optparse does, including abbreviations.

    Returned tuples are (raw name, canonical name, value, recognized). Values
    are consumed even when they start with a dash, matching optparse behavior.
    """

    output = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if not token.startswith("-") or token == "-":
            index += 1
            continue
        raw = token
        canonical = token
        value: Optional[str] = None
        recognized = False
        consumed = 1
        if token.startswith("--"):
            raw_name, separator, inline_value = token.partition("=")
            raw = raw_name
            canonical = _resolve_long_option(raw_name)
            recognized = canonical in _PIP_LONG_OPTIONS
            if recognized and _PIP_LONG_OPTIONS[canonical]:
                if separator:
                    value = inline_value if inline_value else None
                elif index + 1 < len(tokens):
                    value = tokens[index + 1]
                    consumed = 2
        else:
            short = token[:2]
            if short in _PIP_SHORT_OPTIONS:
                raw = short
                canonical = _PIP_SHORT_OPTIONS[short]
                recognized = True
                if len(token) > 2:
                    value = token[2:]
                elif index + 1 < len(tokens):
                    value = tokens[index + 1]
                    consumed = 2
        output.append((raw, canonical, value, recognized))
        index += consumed
    return tuple(output)


def _find_editable_target(tokens: Sequence[str]) -> Tuple[Optional[str], bool]:
    for _raw, canonical, value, recognized in _scan_pip_options(tokens):
        if recognized and canonical == "--editable":
            return value, True
    return None, False


def _safe_urlsplit(url: str) -> Tuple[Optional[urllib.parse.SplitResult], Optional[str]]:
    try:
        return urllib.parse.urlsplit(url), None
    except ValueError as error:
        return None, str(error)


def _host_from_parts(parts: urllib.parse.SplitResult) -> str:
    try:
        return (parts.hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _url_scheme(parts: urllib.parse.SplitResult) -> str:
    return parts.scheme.lower()


def _audit_url_hazards(
    url: str,
    context: str,
    findings: List[SemverFinding],
    policy: SemverPolicy,
    *,
    line: Optional[int],
    source: Optional[str],
) -> Tuple[bool, bool]:
    """Audit URL protocol, credential, and shell hazards.

    Return (is_vcs, is_local). This function intentionally does not decide that
    a URL is allowed; the caller adds the context-specific primary finding.
    """

    is_vcs = False
    is_local = False
    if len(url.encode("utf-8", "replace")) > 4096:
        _add_finding(findings, policy, ERROR["INPUT_TOO_LARGE"], context + " URL exceeds the bounded length", "critical", line=line, source=source)
        return is_vcs, is_local
    shell_offsets = split_shell_metacharacters(url)
    if shell_offsets:
        _add_finding(
            findings,
            policy,
            AUDIT_CODES["SHELL_METACHARACTER"],
            context + " URL contains shell metacharacters",
            "high",
            line=line,
            column=shell_offsets[0],
            source=source,
            details={"characters": sorted(set(url[index] for index in shell_offsets))},
        )
    parts, error = _safe_urlsplit(url)
    if parts is None:
        _add_finding(findings, policy, ERROR["MALFORMED_REQUIREMENT"], context + " URL cannot be parsed: " + str(error), "high", line=line, source=source)
        return is_vcs, is_local
    scheme = _url_scheme(parts)
    underlying_scheme = scheme.split("+", 1)[1] if "+" in scheme else scheme
    is_vcs = scheme.startswith(_VCS_SCHEMES)
    host = _host_from_parts(parts)
    try:
        has_credentials = parts.username is not None or parts.password is not None or "@" in parts.netloc
    except ValueError:
        has_credentials = True
    if has_credentials:
        _add_finding(
            findings,
            policy,
            AUDIT_CODES["CREDENTIALS_IN_URL"],
            context + " URL contains embedded credentials",
            "critical",
            line=line,
            source=source,
        )
    if underlying_scheme == "http":
        _add_finding(
            findings,
            policy,
            AUDIT_CODES["INSECURE_HTTP_URL"],
            context + " URL uses cleartext HTTP",
            "critical",
            line=line,
            source=source,
        )
    if underlying_scheme == "file" or not scheme:
        is_local = True
    if len(url) >= 2 and url[0].isalpha() and url[1] == ":":
        is_local = True
    if url.startswith(("./", "../", "/", "~")):
        is_local = True
    return is_vcs, is_local


def _audit_direct_reference(
    reference: str,
    findings: List[SemverFinding],
    policy: SemverPolicy,
    *,
    line: Optional[int],
    source: Optional[str],
    editable: bool = False,
) -> None:
    severity = "high"
    if policy.allow_direct_urls and policy.allow_vcs_urls and policy.allow_local_paths:
        severity = "low"
    _add_finding(
        findings,
        policy,
        AUDIT_CODES["DIRECT_URL_REFERENCE"],
        "requirement uses a direct URL, VCS, archive, or path reference instead of an index-resolved pinned distribution",
        severity,
        line=line,
        source=source,
        details={"editable": editable},
    )
    is_vcs, is_local = _audit_url_hazards(reference, "direct reference", findings, policy, line=line, source=source)
    parts, _error = _safe_urlsplit(reference)
    scheme = parts.scheme.lower() if parts is not None else ""
    if is_vcs:
        _add_finding(
            findings,
            policy,
            AUDIT_CODES["VCS_URL_REFERENCE"],
            "VCS requirements bypass normal package index artifact resolution",
            "high" if not policy.allow_vcs_urls else "medium",
            line=line,
            source=source,
        )
        path = parts.path if parts is not None else reference
        revision = ""
        if "@" in path:
            revision = path.rsplit("@", 1)[1]
        if not revision:
            _add_finding(
                findings,
                policy,
                AUDIT_CODES["MUTABLE_VCS_REFERENCE"],
                "VCS reference does not name a revision",
                "high",
                line=line,
                source=source,
            )
        elif not (len(revision) == 40 and all(character in "0123456789abcdef" for character in revision.lower())):
            _add_finding(
                findings,
                policy,
                AUDIT_CODES["MUTABLE_VCS_REFERENCE"],
                "VCS reference names a branch or tag rather than a full immutable commit hash",
                "medium",
                line=line,
                source=source,
                details={"revision_length": len(revision)},
            )
    if is_local:
        _add_finding(
            findings,
            policy,
            AUDIT_CODES["LOCAL_PATH_REFERENCE"],
            "local path or file URL requirements can change outside package index control",
            "high" if not policy.allow_local_paths else "medium",
            line=line,
            source=source,
        )
    if not is_vcs and not is_local and scheme and not scheme.startswith(("http", "https")) and "+" not in scheme:
        _add_finding(
            findings,
            policy,
            ERROR["MALFORMED_REQUIREMENT"],
            "direct reference uses an unusual URL scheme",
            "high",
            line=line,
            source=source,
            details={"scheme": scheme},
        )


def _audit_index_or_links_url(
    option: str,
    url: Optional[str],
    findings: List[SemverFinding],
    policy: SemverPolicy,
    *,
    line: Optional[int],
    source: Optional[str],
) -> None:
    if not url:
        _add_finding(findings, policy, ERROR["MALFORMED_REQUIREMENT"], option + " is missing its URL value", "high", line=line, source=source)
        return
    if url.startswith("-"):
        _add_finding(findings, policy, ERROR["MALFORMED_REQUIREMENT"], option + " does not contain a URL host", "high", line=line, source=source)
        return
    is_vcs, is_local = _audit_url_hazards(url, option, findings, policy, line=line, source=source)
    parts, _error = _safe_urlsplit(url)
    host = _host_from_parts(parts) if parts is not None else ""
    if not host and not is_local:
        _add_finding(findings, policy, ERROR["MALFORMED_REQUIREMENT"], option + " does not contain a URL host", "high", line=line, source=source)
    trusted = bool(host) and policy.is_host_trusted(host)
    if option == "--extra-index-url":
        severity = "critical" if policy.name == "strict" else "high"
        if policy.allow_extra_index_urls:
            severity = "low"
        _add_finding(
            findings,
            policy,
            AUDIT_CODES["EXTRA_INDEX_URL"],
            "extra package indexes enable dependency confusion and priority confusion attacks",
            severity,
            line=line,
            source=source,
            details={"host": host or None},
        )
    elif option in ("--index-url", "-i") and host and not trusted and not policy.allow_untrusted_index_hosts:
        _add_finding(
            findings,
            policy,
            AUDIT_CODES["UNTRUSTED_INDEX_HOST"],
            "primary package index host is not in the trusted host policy",
            "high",
            line=line,
            source=source,
            details={"host": host},
        )
    if option in ("--find-links", "-f"):
        severity = "high" if not trusted else "medium"
        _add_finding(
            findings,
            policy,
            AUDIT_CODES["FIND_LINKS"],
            "find-links locations bypass normal index resolution and provenance checks",
            severity,
            line=line,
            source=source,
            details={"host": host or None, "local": is_local},
        )


def _audit_include_path(
    option: str,
    value: Optional[str],
    findings: List[SemverFinding],
    policy: SemverPolicy,
    *,
    line: Optional[int],
    source: Optional[str],
) -> None:
    if not value:
        _add_finding(findings, policy, ERROR["MALFORMED_REQUIREMENT"], option + " is missing its path value", "high", line=line, source=source)
        return
    normalized = value.replace("\\", "/")
    parts = [piece for piece in normalized.split("/") if piece not in ("", ".")]
    traversal = ".." in parts
    absolute = normalized.startswith("/") or (len(normalized) >= 2 and normalized[0].isalpha() and normalized[1] == ":")
    remote = "://" in normalized
    if traversal or absolute or remote:
        _add_finding(
            findings,
            policy,
            AUDIT_CODES["REQUIREMENT_TRAVERSAL"],
            "nested requirements or constraint include can escape the audited directory or fetch a remote file",
            "critical" if traversal else "high",
            line=line,
            source=source,
            details={"traversal": traversal, "absolute": absolute, "remote": remote},
        )
    else:
        _add_finding(
            findings,
            policy,
            AUDIT_CODES["REQUIREMENT_TRAVERSAL"],
            "nested requirements include is outside the single-file audit boundary",
            "low",
            line=line,
            source=source,
        )


def _audit_option_line(
    line: str,
    tokens: Sequence[str],
    findings: List[SemverFinding],
    policy: SemverPolicy,
    *,
    line_number: Optional[int],
    source: Optional[str],
) -> None:
    if not tokens:
        _add_finding(findings, policy, ERROR["MALFORMED_REQUIREMENT"], "pip option line cannot be tokenized", "high", line=line_number, source=source)
        return
    scanned = _scan_pip_options(tokens)
    if not scanned:
        _add_finding(findings, policy, ERROR["MALFORMED_REQUIREMENT"], "pip option line contains no options", "high", line=line_number, source=source)
        return
    for raw, canonical, value, recognized in scanned:
        if not recognized:
            if raw in _BENIGN_OPTIONS or canonical in _BENIGN_OPTIONS:
                continue
            _add_finding(
                findings,
                policy,
                AUDIT_CODES["UNKNOWN_PIP_OPTION"],
                "requirements file contains an unrecognized pip option",
                "medium",
                line=line_number,
                source=source,
                details={"option": raw},
            )
            continue
        if canonical in ("--extra-index-url", "--index-url", "--pypi-url", "--find-links"):
            audit_name = "--index-url" if canonical == "--pypi-url" else canonical
            _audit_index_or_links_url(audit_name, value, findings, policy, line=line_number, source=source)
            continue
        if canonical == "--trusted-host":
            _add_finding(
                findings,
                policy,
                AUDIT_CODES["TRUSTED_HOST"],
                "trusted-host disables normal TLS certificate verification for a package host",
                "critical",
                line=line_number,
                source=source,
                details={"host": value},
            )
            continue
        if canonical == "--no-index":
            _add_finding(
                findings,
                policy,
                AUDIT_CODES["NO_INDEX"],
                "no-index disables normal package index resolution and shifts trust to alternate artifact locations",
                "high",
                line=line_number,
                source=source,
            )
            continue
        if canonical == "--no-verify":
            _add_finding(
                findings,
                policy,
                AUDIT_CODES["NO_VERIFY"],
                "no-verify disables artifact verification",
                "critical",
                line=line_number,
                source=source,
            )
            continue
        if canonical in ("--pre", "--all-releases"):
            _add_finding(
                findings,
                policy,
                AUDIT_CODES["PRERELEASE_ENABLEMENT"],
                "requirements file enables prerelease dependency resolution",
                "medium",
                line=line_number,
                source=source,
                details={"option": canonical},
            )
            continue
        if canonical in ("--requirement", "--constraint"):
            _audit_include_path(canonical, value, findings, policy, line=line_number, source=source)
            continue
        if canonical == "--require-hashes":
            _add_finding(
                findings,
                policy,
                AUDIT_CODES["MISSING_HASH"],
                "hash-checking mode is declared, but every install requirement still needs a strong per-artifact hash for strict enforcement",
                "info",
                line=line_number,
                source=source,
            )
            continue
        if canonical in ("--no-binary", "--only-binary", "--prefer-binary", "--only-final", "--hash", "--config-settings"):
            continue
        _add_finding(
            findings,
            policy,
            AUDIT_CODES["UNKNOWN_PIP_OPTION"],
            "requirements file contains a pip option outside the audited resolution model",
            "medium",
            line=line_number,
            source=source,
            details={"option": canonical},
        )


def _extract_hashes(line: str) -> Tuple[str, List[Tuple[str, str]], List[str]]:
    """Split trailing --hash options from a requirement line."""

    matches: List[Tuple[int, str]] = []
    index = 0
    while index < len(line):
        found = line.find("--hash=", index)
        if found < 0:
            break
        if found > 0 and not line[found - 1].isspace():
            index = found + 7
            continue
        start = found + len("--hash=")
        end = start
        while end < len(line) and not line[end].isspace():
            end += 1
        matches.append((found, line[start:end]))
        index = end
    if not matches:
        return line, [], []
    first = matches[0][0]
    trailing = line[first:].strip()
    unexpected = []
    cursor = 0
    trailing_tokens = trailing.split()
    expected_count = len(matches)
    actual_hash_tokens = [token for token in trailing_tokens if token.startswith("--hash=")]
    if len(actual_hash_tokens) != len(trailing_tokens) or len(actual_hash_tokens) != expected_count:
        unexpected = [token for token in trailing_tokens if not token.startswith("--hash=")]
    hashes = []
    for _position, value in matches:
        if ":" in value:
            algorithm, digest = value.split(":", 1)
        else:
            algorithm, digest = "", value
        hashes.append((algorithm.lower(), digest))
    return line[:first].rstrip(), hashes, unexpected


def _audit_hashes(
    hashes: Sequence[Tuple[str, str]],
    findings: List[SemverFinding],
    policy: SemverPolicy,
    *,
    line: Optional[int],
    source: Optional[str],
    installable: bool,
) -> int:
    strong_count = 0
    for algorithm, digest in hashes:
        if algorithm in ("md5", "sha1"):
            _add_finding(
                findings,
                policy,
                AUDIT_CODES["WEAK_HASH"],
                "requirements hash uses a collision-weak digest algorithm",
                "critical" if policy.name == "strict" else "high",
                line=line,
                source=source,
                details={"algorithm": algorithm},
            )
            continue
        if algorithm not in policy.allowed_hash_algorithms:
            _add_finding(
                findings,
                policy,
                AUDIT_CODES["UNSUPPORTED_HASH_ALGORITHM"],
                "requirements hash algorithm is not in the approved policy set",
                "high",
                line=line,
                source=source,
                details={"algorithm": algorithm or None},
            )
            continue
        expected_length = _HASH_HEX_LENGTHS.get(algorithm, 0)
        if len(digest) != expected_length or any(character not in "0123456789abcdefABCDEF" for character in digest):
            _add_finding(
                findings,
                policy,
                AUDIT_CODES["INVALID_HASH"],
                "requirements hash digest has the wrong length or is not hexadecimal",
                "high",
                line=line,
                source=source,
                details={"algorithm": algorithm, "expected_length": expected_length},
            )
            continue
        strong_count += 1
    if policy.require_hashes and installable and strong_count == 0:
        _add_finding(
            findings,
            policy,
            AUDIT_CODES["MISSING_HASH"],
            "strict hash-pinning policy requires at least one strong sha256, sha384, or sha512 hash",
            "high",
            line=line,
            source=source,
        )
    return strong_count


def _split_specifier_clauses_text(specifier: str) -> List[str]:
    return [piece.strip() for piece in specifier.split(",")]


def _specifier_operator_operand(clause: str) -> Tuple[str, str]:
    for operator in ("===", "~=", "==", "!=", "<=", ">=", "<", ">"):
        if clause.startswith(operator):
            return operator, clause[len(operator):].strip()
    return "", clause.strip()


def _audit_specifier(
    specifier: str,
    findings: List[SemverFinding],
    policy: SemverPolicy,
    *,
    line: Optional[int],
    source: Optional[str],
    editable: bool,
) -> None:
    clauses_text = _split_specifier_clauses_text(specifier)
    operators: List[str] = []
    operands: List[str] = []
    wildcard = False
    arbitrary = False
    prerelease_boundary = False
    for clause in clauses_text:
        operator, operand = _specifier_operator_operand(clause)
        operators.append(operator)
        operands.append(operand)
        if operand == "*" or operand.endswith(".*"):
            wildcard = True
        if operator == "===":
            arbitrary = True
        lowered = operand.lower()
        if any(marker in lowered for marker in ("a", "b", "rc", "dev")):
            try:
                boundary_version = parse_pep440(operand[:-2] if operand.endswith(".*") else operand, policy)
                prerelease_boundary = prerelease_boundary or boundary_version.is_prerelease
            except SemverCageError:
                pass
    if wildcard:
        _add_finding(
            findings,
            policy,
            AUDIT_CODES["WILDCARD_SPECIFIER"],
            "wildcard version specifiers permit unreviewed dependency drift",
            "high",
            line=line,
            source=source,
        )
    if arbitrary:
        _add_finding(
            findings,
            policy,
            AUDIT_CODES["ARBITRARY_EQUALITY"],
            "arbitrary equality does not provide PEP 440 version ordering semantics",
            "medium",
            line=line,
            source=source,
        )
    if prerelease_boundary:
        _add_finding(
            findings,
            policy,
            AUDIT_CODES["PRERELEASE_SPECIFIER"],
            "specifier explicitly admits prerelease or development versions",
            "high" if policy.name == "strict" else "medium",
            line=line,
            source=source,
        )
    nonempty_operators = [operator for operator in operators if operator]
    negative_only = bool(nonempty_operators) and all(operator == "!=" for operator in nonempty_operators)
    if negative_only:
        _add_finding(
            findings,
            policy,
            AUDIT_CODES["NEGATIVE_ONLY_SPECIFIER"],
            "negative-only exclusions leave every other version available",
            "high",
            line=line,
            source=source,
        )
    has_lower = any(operator in (">", ">=") for operator in operators)
    has_upper = any(operator in ("<", "<=", "~=") for operator in operators)
    has_exact = any(operator == "==" and not (operand == "*" or operand.endswith(".*")) for operator, operand in zip(operators, operands))
    if has_lower and not has_upper and not has_exact and not negative_only:
        _add_finding(
            findings,
            policy,
            AUDIT_CODES["BROAD_SPECIFIER"],
            "lower-bounded specifier has no upper bound and permits future breaking releases",
            "high",
            line=line,
            source=source,
        )
    if policy.require_exact_pins and not editable and not has_exact:
        _add_finding(
            findings,
            policy,
            AUDIT_CODES["PINNING_REQUIRED"],
            "strict policy requires exactly pinned == version specifiers",
            "high",
            line=line,
            source=source,
        )
    try:
        parse_pep440_specifier(specifier, policy)
    except SemverCageError as error:
        _add_finding(
            findings,
            policy,
            ERROR["MALFORMED_PEP440_SPECIFIER"],
            "requirement version specifier cannot be parsed: " + error.detail,
            "high",
            line=line,
            source=source,
        )


def _leading_name_candidate(text: str) -> str:
    end = 0
    while end < len(text) and not text[end].isspace() and text[end] not in "[;@<>=!~,":
        end += 1
    return text[:end]


def _audit_name_hygiene(
    candidate: str,
    parsed: Optional[ParsedRequirement],
    findings: List[SemverFinding],
    policy: SemverPolicy,
    *,
    line: Optional[int],
    source: Optional[str],
) -> None:
    name = candidate or (parsed.name if parsed is not None else "")
    if not name:
        return
    if any(ord(character) > 0x7F for character in name):
        _add_finding(
            findings,
            policy,
            AUDIT_CODES["NON_ASCII_PACKAGE_NAME"],
            "package name contains non-ASCII characters outside the PEP 508 namespace",
            "critical",
            line=line,
            source=source,
        )
    if has_bidi(name):
        _add_finding(
            findings,
            policy,
            AUDIT_CODES["BIDI_PACKAGE_NAME"],
            "package name contains bidirectional override controls that can disguise dependency confusion",
            "critical",
            line=line,
            source=source,
        )
    if nfkc_changed(name) or looks_non_latin_confusable(name):
        _add_finding(
            findings,
            policy,
            AUDIT_CODES["HOMOGLYPH_PACKAGE_NAME"],
            "package name has compatibility-normalization or confusable-script characteristics",
            "high",
            line=line,
            source=source,
        )
    normalized = parsed.normalized_name if parsed is not None else normalize_pep503_name(name)
    for prefix in policy.private_name_prefixes:
        if normalized.startswith(prefix):
            _add_finding(
                findings,
                policy,
                AUDIT_CODES["PRIVATE_PACKAGE_NAME"],
                "private-looking unscoped package name is vulnerable to public-index dependency confusion",
                "medium",
                line=line,
                source=source,
                details={"prefix": prefix},
            )
            break


def _looks_like_bare_direct_target(text: str) -> bool:
    stripped = text.strip()
    if not stripped or any(character.isspace() for character in stripped):
        return False
    scheme_position = stripped.find("://")
    at_position = stripped.find("@")
    if scheme_position >= 0 and 0 <= at_position < scheme_position:
        return False
    if "://" in stripped or stripped.startswith(("git+", "hg+", "svn+", "bzr+", "file:", "./", "../", "/", "~")):
        return True
    if len(stripped) >= 2 and stripped[0].isalpha() and stripped[1] == ":":
        return True
    if any(stripped.lower().endswith(suffix) for suffix in _ARCHIVE_SUFFIXES):
        return True
    return False


def _egg_name(reference: str) -> str:
    fragment = reference.rsplit("#", 1)[-1] if "#" in reference else ""
    for piece in fragment.split("&"):
        if piece.startswith("egg="):
            value = piece[4:].strip()
            if value:
                return value
    return "direct-reference"


def _audit_logical_line(
    raw_line: str,
    line_number: Optional[int],
    policy: SemverPolicy,
    *,
    source: Optional[str] = None,
    enforce_hashes: bool = True,
) -> Tuple[List[SemverFinding], Optional[_Entry], int]:
    findings: List[SemverFinding] = []
    installable = False
    if len(raw_line.encode("utf-8", "replace")) > policy.max_requirement_bytes:
        _add_finding(findings, policy, ERROR["REQUIREMENT_TOO_LARGE"], "requirement line exceeds the configured byte bound", "critical", line=line_number, source=source)
        return findings, None, 0
    _audit_text_safety(raw_line, "requirement line", findings, policy, line=line_number, source=source)
    uncommented = _strip_inline_comment(raw_line).strip()
    if not uncommented:
        return findings, None, 0
    tokens, token_error = _shlex_tokens(uncommented)
    if token_error is not None:
        _add_finding(findings, policy, ERROR["MALFORMED_REQUIREMENT"], "requirement line has unbalanced quoting: " + token_error, "high", line=line_number, source=source)
    first = tokens[0] if tokens else uncommented.split(None, 1)[0]
    editable_target, editable = _find_editable_target(tokens) if first.startswith("-") else (None, False)
    if first.startswith("-") and not editable:
        _audit_option_line(uncommented, tokens, findings, policy, line_number=line_number, source=source)
        return findings, None, 0

    core, hashes, unexpected_hash_tokens = _extract_hashes(uncommented)
    for token in unexpected_hash_tokens:
        _add_finding(
            findings,
            policy,
            AUDIT_CODES["INVALID_HASH"],
            "unexpected trailing token after a requirements hash option",
            "high",
            line=line_number,
            source=source,
            details={"token_prefix": token[:32]},
        )
    installable = True
    strong_hashes = 0
    entry: Optional[_Entry] = None

    if "@" in core and ";" in core:
        direct_tail = core.split("@", 1)[1]
        if ";" in direct_tail:
            _add_finding(
                findings,
                policy,
                AUDIT_CODES["SHELL_METACHARACTER"],
                "direct reference contains a semicolon shell metacharacter or ambiguous marker separator",
                "high",
                line=line_number,
                column=core.index(";"),
                source=source,
            )

    if editable:
        target = editable_target or ""
        if not target:
            _add_finding(findings, policy, ERROR["MALFORMED_REQUIREMENT"], "editable requirement is missing its target", "high", line=line_number, source=source)
            strong_hashes = _audit_hashes(hashes, findings, policy, line=line_number, source=source, installable=enforce_hashes)
            return findings, None, strong_hashes
        _audit_direct_reference(target, findings, policy, line=line_number, source=source, editable=True)
        strong_hashes = _audit_hashes(hashes, findings, policy, line=line_number, source=source, installable=enforce_hashes)
        name = _egg_name(target)
        entry = _Entry(name, normalize_pep503_name(name), name, "", target, line_number, source, True, tuple(hashes), True)
        return findings, entry, strong_hashes

    if _looks_like_bare_direct_target(core):
        _audit_direct_reference(core, findings, policy, line=line_number, source=source, editable=editable)
        strong_hashes = _audit_hashes(hashes, findings, policy, line=line_number, source=source, installable=enforce_hashes)
        name = _egg_name(core)
        entry = _Entry(name, normalize_pep503_name(name), name, "", core, line_number, source, editable, tuple(hashes), True)
        return findings, entry, strong_hashes

    candidate = _leading_name_candidate(core)
    parsed: Optional[ParsedRequirement] = None
    try:
        parsed = parse_requirement_line(core, policy, line_number=line_number, editable=editable)
    except RequirementParseError as error:
        _add_finding(
            findings,
            policy,
            error.code,
            "requirement cannot be parsed safely: " + error.detail,
            "high",
            line=line_number,
            column=error.offset,
            source=source,
        )
    _audit_name_hygiene(candidate, parsed, findings, policy, line=line_number, source=source)
    if parsed is not None:
        if parsed.direct_reference is not None:
            _audit_direct_reference(parsed.direct_reference, findings, policy, line=line_number, source=source, editable=editable)
        elif not parsed.specifier:
            _add_finding(
                findings,
                policy,
                AUDIT_CODES["UNPINNED_DEPENDENCY"],
                "requirement has no version specifier or artifact pin",
                "high",
                line=line_number,
                source=source,
            )
            if policy.require_exact_pins:
                _add_finding(
                    findings,
                    policy,
                    AUDIT_CODES["PINNING_REQUIRED"],
                    "strict policy requires exactly pinned == version specifiers",
                    "high",
                    line=line_number,
                    source=source,
                )
        else:
            _audit_specifier(parsed.specifier, findings, policy, line=line_number, source=source, editable=editable)
        if parsed.marker:
            _add_finding(
                findings,
                policy,
                AUDIT_CODES["ENVIRONMENT_MARKER_PRESENT"],
                "environment markers can hide platform-specific dependency behavior from one-line review",
                "info",
                line=line_number,
                source=source,
            )
        entry = _Entry(
            parsed.name,
            parsed.normalized_name,
            parsed.name,
            parsed.specifier,
            parsed.direct_reference,
            line_number,
            source,
            editable,
            tuple(hashes),
            True,
        )
    strong_hashes = _audit_hashes(hashes, findings, policy, line=line_number, source=source, installable=installable and enforce_hashes)
    return findings, entry, strong_hashes


def _logical_lines(text: str) -> Tuple[List[Tuple[int, str]], int]:
    physical = text.split("\n")
    output: List[Tuple[int, str]] = []
    current = ""
    current_start = 1
    bare_cr = 0
    for index, raw in enumerate(physical, 1):
        if raw.endswith("\r"):
            raw = raw[:-1]
        elif "\r" in raw:
            bare_cr += raw.count("\r")
            raw = raw.replace("\r", "")
        if not current:
            current_start = index
        backslash_count = 0
        for character in reversed(raw):
            if character == "\\":
                backslash_count += 1
            else:
                break
        if backslash_count % 2 == 1:
            current += raw[:-1]
            continue
        current += raw
        output.append((current_start, current))
        current = ""
    if current:
        output.append((current_start, current))
    return output, bare_cr


def _audit_name_collisions(entries: Sequence[_Entry], findings: List[SemverFinding], policy: SemverPolicy) -> None:
    groups: Dict[str, List[_Entry]] = {}
    for entry in entries:
        if entry.normalized_name:
            groups.setdefault(entry.normalized_name, []).append(entry)
    for normalized, group in sorted(groups.items()):
        if len(group) < 2:
            continue
        raw_names = {entry.raw_name for entry in group}
        lines = sorted(entry.line for entry in group if entry.line is not None)
        first_line = lines[0] if lines else None
        if len(raw_names) > 1:
            _add_finding(
                findings,
                policy,
                AUDIT_CODES["NAME_NORMALIZATION_COLLISION"],
                "different spellings normalize to the same PEP 503 package name",
                "critical",
                line=first_line,
                details={"normalized_name": normalized, "spellings": sorted(raw_names), "lines": lines},
            )
        shapes = {(entry.specifier, entry.direct_reference, entry.editable) for entry in group}
        if len(shapes) > 1:
            _add_finding(
                findings,
                policy,
                AUDIT_CODES["DUPLICATE_CONFLICTING_ENTRY"],
                "duplicate requirement entries have conflicting specifiers or references",
                "high",
                line=first_line,
                details={"normalized_name": normalized, "lines": lines},
            )
        else:
            _add_finding(
                findings,
                policy,
                AUDIT_CODES["DUPLICATE_REQUIREMENT"],
                "duplicate requirement entry repeats the same package constraint",
                "medium",
                line=first_line,
                details={"normalized_name": normalized, "lines": lines},
            )


def audit_requirement(requirement: str, policy: Optional[Union[str, SemverPolicy]] = None) -> SemverAuditResult:
    """Audit one PEP 508 requirement or pip requirements.txt line."""

    active_policy = get_policy(policy)
    findings: List[SemverFinding] = []
    text, error = _coerce_audit_text(requirement, "requirement")
    if error is not None or text is None:
        _add_finding(findings, active_policy, ERROR["INVALID_INPUT"], error or "invalid requirement input", "critical")
        return _result(str(type(requirement).__name__), active_policy, findings, {"requirements": 0})
    if "\n" in text or "\r" in text:
        _add_finding(
            findings,
            active_policy,
            AUDIT_CODES["CRLF_INJECTION"],
            "single requirement input contains a line break that can smuggle additional pip directives",
            "critical",
            column=next((index for index, character in enumerate(text) if character in "\r\n"), None),
        )
    line_findings, entry, hash_count = _audit_logical_line(text, 1, active_policy)
    _merge_findings(findings, line_findings, active_policy)
    entries = [entry] if entry is not None else []
    _audit_name_collisions(entries, findings, active_policy)
    stats = {"requirements": 1 if entry is not None else 0, "strong_hashes": hash_count, "lines": 1}
    return _result(text[:160], active_policy, findings, stats)


def audit_requirements_txt(requirements_text: str, policy: Optional[Union[str, SemverPolicy]] = None) -> SemverAuditResult:
    """Audit the contents of a pip requirements.txt file."""

    active_policy = get_policy(policy)
    findings: List[SemverFinding] = []
    text, error = _coerce_audit_text(requirements_text, "requirements.txt")
    if error is not None or text is None:
        _add_finding(findings, active_policy, ERROR["INVALID_INPUT"], error or "invalid requirements input", "critical")
        return _result("requirements.txt", active_policy, findings, {"lines": 0})
    if len(text.encode("utf-8", "replace")) > active_policy.max_input_bytes:
        _add_finding(findings, active_policy, ERROR["INPUT_TOO_LARGE"], "requirements input exceeds the configured byte bound", "critical")
        return _result("requirements.txt", active_policy, findings, {"lines": 0})
    _audit_text_safety(text, "requirements.txt", findings, active_policy, allow_newline=True)
    lines, bare_cr = _logical_lines(text)
    if bare_cr:
        _add_finding(
            findings,
            active_policy,
            AUDIT_CODES["CRLF_INJECTION"],
            "requirements input contains bare carriage returns or mixed line-ending injection",
            "high",
            details={"bare_carriage_returns": bare_cr},
        )
    if len(lines) > active_policy.max_requirements_lines:
        _add_finding(findings, active_policy, ERROR["TOO_MANY_REQUIREMENTS"], "requirements input exceeds the configured line bound", "critical")
        lines = lines[: active_policy.max_requirements_lines]
    entries: List[_Entry] = []
    total_strong_hashes = 0
    install_count = 0
    for line_number, line in lines:
        line_findings, entry, strong_hashes = _audit_logical_line(line, line_number, active_policy)
        _merge_findings(findings, line_findings, active_policy)
        total_strong_hashes += strong_hashes
        if entry is not None:
            entries.append(entry)
            install_count += 1
    _audit_name_collisions(entries, findings, active_policy)
    stats = {
        "lines": len(lines),
        "requirements": install_count,
        "strong_hashes": total_strong_hashes,
        "unique_normalized_names": len({entry.normalized_name for entry in entries}),
    }
    return _result("requirements.txt", active_policy, findings, stats)


def _validate_pyproject_shape(value: Any, depth: int = 0, max_depth: int = 32, max_items: int = 4096) -> bool:
    if depth > max_depth:
        return False
    if isinstance(value, dict):
        if len(value) > max_items:
            return False
        for key, item in value.items():
            if type(key) is not str or len(key) > 256 or not _validate_pyproject_shape(item, depth + 1, max_depth, max_items):
                return False
        return True
    if isinstance(value, list):
        if len(value) > max_items:
            return False
        return all(_validate_pyproject_shape(item, depth + 1, max_depth, max_items) for item in value)
    return value is None or isinstance(value, (str, int, float, bool))


def _requirements_from_pyproject(document: Mapping[str, Any]) -> List[Tuple[str, str]]:
    output: List[Tuple[str, str]] = []
    build_system = document.get("build-system")
    if isinstance(build_system, Mapping):
        requires = build_system.get("requires")
        if isinstance(requires, list):
            for index, item in enumerate(requires):
                if type(item) is str:
                    output.append(("build-system.requires[" + str(index) + "]", item))
    project = document.get("project")
    if isinstance(project, Mapping):
        dependencies = project.get("dependencies")
        if isinstance(dependencies, list):
            for index, item in enumerate(dependencies):
                if type(item) is str:
                    output.append(("project.dependencies[" + str(index) + "]", item))
        optional = project.get("optional-dependencies")
        if isinstance(optional, Mapping):
            for extra_name in sorted(optional):
                values = optional[extra_name]
                if isinstance(values, list):
                    for index, item in enumerate(values):
                        if type(item) is str:
                            output.append(("project.optional-dependencies." + extra_name + "[" + str(index) + "]", item))
    return output


def _pyproject_shape_findings(document: Mapping[str, Any], findings: List[SemverFinding], policy: SemverPolicy) -> None:
    build_system = document.get("build-system")
    if build_system is not None and not isinstance(build_system, Mapping):
        _add_finding(findings, policy, AUDIT_CODES["INVALID_PYPROJECT_SHAPE"], "build-system must be a TOML table", "high")
    elif isinstance(build_system, Mapping) and "requires" in build_system and not (
        isinstance(build_system.get("requires"), list) and all(type(item) is str for item in build_system.get("requires", []))
    ):
        _add_finding(findings, policy, AUDIT_CODES["INVALID_PYPROJECT_SHAPE"], "build-system.requires must be a list of requirement strings", "high", source="build-system.requires")
    project = document.get("project")
    if project is not None and not isinstance(project, Mapping):
        _add_finding(findings, policy, AUDIT_CODES["INVALID_PYPROJECT_SHAPE"], "project must be a TOML table", "high")
        return
    if isinstance(project, Mapping):
        dependencies = project.get("dependencies")
        if dependencies is not None and not (isinstance(dependencies, list) and all(type(item) is str for item in dependencies)):
            _add_finding(findings, policy, AUDIT_CODES["INVALID_PYPROJECT_SHAPE"], "project.dependencies must be a list of requirement strings", "high", source="project.dependencies")
        optional = project.get("optional-dependencies")
        if optional is not None:
            if not isinstance(optional, Mapping):
                _add_finding(findings, policy, AUDIT_CODES["INVALID_PYPROJECT_SHAPE"], "project.optional-dependencies must be a TOML table", "high", source="project.optional-dependencies")
            else:
                for key, value in optional.items():
                    if not (isinstance(value, list) and all(type(item) is str for item in value)):
                        _add_finding(
                            findings,
                            policy,
                            AUDIT_CODES["INVALID_PYPROJECT_SHAPE"],
                            "optional dependency entries must be lists of requirement strings",
                            "high",
                            source="project.optional-dependencies." + str(key),
                        )


def audit_pyproject(toml_text_or_dict: Union[str, bytes, Mapping[str, Any]], policy: Optional[Union[str, SemverPolicy]] = None) -> SemverAuditResult:
    """Audit dependency arrays in pyproject.toml text or an equivalent mapping.

    TOML text is parsed with the same bounded stdlib-only subset parser on
    every supported Python version, avoiding a Python-version-dependent API.
    """

    active_policy = get_policy(policy)
    findings: List[SemverFinding] = []
    document: Optional[Mapping[str, Any]] = None
    parse_error: Optional[str] = None
    if isinstance(toml_text_or_dict, Mapping):
        document = toml_text_or_dict
    else:
        text, error = _coerce_audit_text(toml_text_or_dict, "pyproject.toml")
        if error is not None or text is None:
            parse_error = error or "invalid pyproject input"
        else:
            _audit_text_safety(text, "pyproject.toml", findings, active_policy, allow_newline=True)
            try:
                document = load_toml_subset(text, active_policy)
            except SemverCageError as error_value:
                parse_error = error_value.detail
    if parse_error is not None:
        _add_finding(findings, active_policy, ERROR["MALFORMED_PYPROJECT"], "pyproject.toml cannot be parsed safely: " + parse_error, "critical")
        return _result("pyproject.toml", active_policy, findings, {"requirements": 0})
    if document is None or not _validate_pyproject_shape(document):
        _add_finding(findings, active_policy, AUDIT_CODES["INVALID_PYPROJECT_SHAPE"], "pyproject document is not a bounded mapping of TOML values", "critical")
        return _result("pyproject.toml", active_policy, findings, {"requirements": 0})
    _pyproject_shape_findings(document, findings, active_policy)
    requirements = _requirements_from_pyproject(document)
    entries: List[_Entry] = []
    total_strong_hashes = 0
    for source, requirement in requirements:
        line_findings, entry, strong_hashes = _audit_logical_line(requirement, None, active_policy, source=source, enforce_hashes=False)
        _merge_findings(findings, line_findings, active_policy)
        total_strong_hashes += strong_hashes
        if entry is not None:
            entries.append(entry)
    _audit_name_collisions(entries, findings, active_policy)
    stats = {
        "requirements": len(entries),
        "strong_hashes": total_strong_hashes,
        "sections": sorted({entry.source for entry in entries if entry.source}),
    }
    return _result("pyproject.toml", active_policy, findings, stats)


def _parse_upgrade_version(value: str, policy: SemverPolicy) -> Tuple[Optional[Union[SemVer, Pep440Version]], str, Optional[str]]:
    try:
        return parse_semver(value, policy), "semver", None
    except SemverCageError as semver_error:
        try:
            return parse_pep440(value, policy), "pep440", None
        except SemverCageError as pep_error:
            return None, "invalid", str(semver_error.detail) + "; " + str(pep_error.detail)


def audit_upgrade(from_ver: str, to_ver: str, policy: Optional[Union[str, SemverPolicy]] = None) -> SemverAuditResult:
    """Audit a proposed version transition for downgrade and spoofing hazards."""

    active_policy = get_policy(policy)
    findings: List[SemverFinding] = []
    first, first_kind, first_error = _parse_upgrade_version(from_ver, active_policy)
    second, second_kind, second_error = _parse_upgrade_version(to_ver, active_policy)
    if first is None or second is None:
        details = {}
        if first_error:
            details["from_error"] = first_error
        if second_error:
            details["to_error"] = second_error
        _add_finding(
            findings,
            active_policy,
            AUDIT_CODES["INVALID_UPGRADE_INPUT"],
            "upgrade versions must parse as SemVer or PEP 440 versions",
            "critical",
            details=details,
        )
        return _result(str(from_ver) + " -> " + str(to_ver), active_policy, findings, {"version_system": "invalid"})
    if first_kind != second_kind:
        try:
            first = parse_pep440(str(first), active_policy)
            second = parse_pep440(str(second), active_policy)
            first_kind = "pep440"
            second_kind = "pep440"
        except SemverCageError:
            _add_finding(
                findings,
                active_policy,
                AUDIT_CODES["INVALID_UPGRADE_INPUT"],
                "upgrade versions cannot be normalized into one supported version system",
                "critical",
            )
            return _result(str(from_ver) + " -> " + str(to_ver), active_policy, findings, {"version_system": "invalid"})

    if first_kind == "semver":
        comparison = compare_semver(first, second)  # type: ignore[arg-type]
    else:
        comparison = compare_pep440(first, second)  # type: ignore[arg-type]
    if comparison > 0:
        _add_finding(
            findings,
            active_policy,
            AUDIT_CODES["DOWNGRADE_ATTACK"],
            "target version is older than the current version",
            "critical",
            details={"from": str(first), "to": str(second)},
        )
    if first_kind == "semver":
        assert isinstance(first, SemVer) and isinstance(second, SemVer)
        if comparison <= 0 and second.major > first.major:
            jump = second.major - first.major
            if jump > active_policy.max_major_jump:
                _add_finding(
                    findings,
                    active_policy,
                    AUDIT_CODES["MAJOR_VERSION_JUMP"],
                    "upgrade jumps across more major versions than policy permits",
                    "high",
                    details={"major_jump": jump, "policy_maximum": active_policy.max_major_jump},
                )
        if not first.is_prerelease and second.is_prerelease:
            _add_finding(
                findings,
                active_policy,
                AUDIT_CODES["PRERELEASE_TRANSITION"],
                "upgrade moves from a stable release to a prerelease",
                "high",
                details={"from": str(first), "to": str(second)},
            )
        elif first.is_prerelease and second.is_prerelease:
            _add_finding(
                findings,
                active_policy,
                AUDIT_CODES["PRERELEASE_TRANSITION"],
                "upgrade keeps the dependency on a prerelease track",
                "medium",
                details={"from": str(first), "to": str(second)},
            )
        if first.build != second.build:
            severity = "high" if not active_policy.allow_build_metadata_change else "low"
            _add_finding(
                findings,
                active_policy,
                AUDIT_CODES["BUILD_METADATA_CHANGE"],
                "SemVer build metadata changed even though build metadata is ignored for precedence",
                severity,
                details={"from_build": list(first.build), "to_build": list(second.build)},
            )
    else:
        assert isinstance(first, Pep440Version) and isinstance(second, Pep440Version)
        if first.epoch != second.epoch:
            _add_finding(
                findings,
                active_policy,
                AUDIT_CODES["EPOCH_CHANGE"],
                "upgrade changes the PEP 440 epoch, an unusual and high-risk version namespace transition",
                "high",
                details={"from_epoch": first.epoch, "to_epoch": second.epoch},
            )
        if comparison <= 0 and len(first.release) > 0 and len(second.release) > 0 and second.release[0] > first.release[0]:
            jump = second.release[0] - first.release[0]
            if jump > active_policy.max_major_jump:
                _add_finding(
                    findings,
                    active_policy,
                    AUDIT_CODES["MAJOR_VERSION_JUMP"],
                    "upgrade jumps across more major versions than policy permits",
                    "high",
                    details={"major_jump": jump, "policy_maximum": active_policy.max_major_jump},
                )
        if not first.is_prerelease and second.is_prerelease:
            _add_finding(
                findings,
                active_policy,
                AUDIT_CODES["PRERELEASE_TRANSITION"],
                "upgrade moves from a stable release to a prerelease or development release",
                "high",
                details={"from": str(first), "to": str(second)},
            )
        elif first.is_prerelease and second.is_prerelease:
            _add_finding(
                findings,
                active_policy,
                AUDIT_CODES["PRERELEASE_TRANSITION"],
                "upgrade keeps the dependency on a prerelease or development track",
                "medium",
                details={"from": str(first), "to": str(second)},
            )
        if first.local != second.local:
            severity = "high" if not active_policy.allow_local_version_change else "low"
            _add_finding(
                findings,
                active_policy,
                AUDIT_CODES["LOCAL_VERSION_CHANGE"],
                "PEP 440 local version labels changed, which can disguise downstream or attacker-controlled builds",
                severity,
                details={"from_local": list(first.local), "to_local": list(second.local)},
            )
    stats = {"version_system": first_kind, "comparison": comparison}
    return _result(str(first) + " -> " + str(second), active_policy, findings, stats)
