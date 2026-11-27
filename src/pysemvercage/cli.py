"""Command line interface for pysemvercage."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from ._text import strip_terminal_controls
from .audit import audit_requirement, audit_requirements_txt, audit_upgrade
from .errors import PYSEMVERCAGE_ERROR_CODES as ERROR
from .errors import SemverCageError
from .pep440 import parse_pep440, satisfies_pep440
from .policy import get_policy, policy_names
from .semver import parse_semver, satisfies_semver

JSON_MIME_TYPE = "application/json"


def _safe_text(value: object) -> str:
    return strip_terminal_controls(str(value))


def _json_print(payload: Dict[str, Any]) -> None:
    print(json.dumps(payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")))


def _error_payload(code: str, message: str) -> Dict[str, Any]:
    return {"allowed": False, "error": {"code": code, "message": _safe_text(message)}}


def _emit_error(args: Optional[argparse.Namespace], code: str, message: str) -> int:
    if args is not None and getattr(args, "json", False):
        _json_print(_error_payload(code, message))
    else:
        print("pysemvercage: error: " + _safe_text(message), file=sys.stderr)
    return 2


def _common_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--json", action="store_true", help="write machine-readable JSON")
    policy_group = common.add_mutually_exclusive_group()
    policy_group.add_argument("--strict", action="store_true", help="use the strict audit policy")
    policy_group.add_argument("--policy", choices=policy_names(), default=None, help="audit policy preset")
    return common


def build_parser() -> argparse.ArgumentParser:
    common = _common_parser()
    parser = argparse.ArgumentParser(
        prog="pysemvercage",
        description="Bounded SemVer, PEP 440, and Python dependency supply-chain security firewall",
    )
    parser.add_argument("--version", action="version", version="pysemvercage 1.0.0")
    subparsers = parser.add_subparsers(dest="command", required=True)

    parse_cmd = subparsers.add_parser("parse", parents=[common], help="parse and normalize a version")
    parse_cmd.add_argument("version", help="version text to parse")
    parse_cmd.add_argument("--kind", choices=("auto", "semver", "pep440"), default="auto", help="version grammar")

    satisfies_cmd = subparsers.add_parser("satisfies", parents=[common], help="test a version against a specifier")
    satisfies_cmd.add_argument("version", help="candidate version")
    satisfies_cmd.add_argument("specifier", help="specifier or range expression")
    satisfies_cmd.add_argument("--kind", choices=("auto", "semver", "pep440"), default="auto", help="version grammar")
    satisfies_cmd.add_argument("--allow-prereleases", action="store_true", help="allow PEP 440 prerelease candidates")

    audit_req = subparsers.add_parser("audit-req", parents=[common], help="audit one requirement line")
    audit_req.add_argument("requirement", help="PEP 508 requirement or pip requirements line")

    audit_requirements = subparsers.add_parser("audit-requirements", parents=[common], help="audit a requirements.txt file")
    audit_requirements.add_argument("path", help="requirements file path, or '-' for standard input")

    upgrade = subparsers.add_parser("audit-upgrade", parents=[common], help="audit a version upgrade or downgrade")
    upgrade.add_argument("from_version", help="current version")
    upgrade.add_argument("to_version", help="proposed target version")
    return parser


def _selected_policy(args: argparse.Namespace):
    if getattr(args, "strict", False):
        return get_policy("strict")
    return get_policy(getattr(args, "policy", None))


def _parse_command(args: argparse.Namespace) -> int:
    errors: List[SemverCageError] = []
    if args.kind in ("auto", "semver"):
        try:
            parsed = parse_semver(args.version)
            payload = {"allowed": True, "kind": "semver", "version": parsed.to_dict()}
            if args.json:
                _json_print(payload)
            else:
                print("kind=semver canonical=" + _safe_text(parsed.canonical()))
            return 0
        except SemverCageError as error:
            errors.append(error)
            if args.kind == "semver":
                return _emit_error(args, error.code, error.detail)
    try:
        parsed = parse_pep440(args.version)
        payload = {"allowed": True, "kind": "pep440", "version": parsed.to_dict()}
        if args.json:
            _json_print(payload)
        else:
            print("kind=pep440 canonical=" + _safe_text(parsed.canonical()))
        return 0
    except SemverCageError as error:
        errors.append(error)
    detail = errors[-1].detail if errors else "version cannot be parsed"
    code = errors[-1].code if errors else ERROR["MALFORMED_PEP440"]
    return _emit_error(args, code, detail)


def _looks_semver_specifier(specifier: str) -> bool:
    if any(marker in specifier for marker in ("^", "~", "||", " - ")):
        return True
    lowered = specifier.lower()
    if "x" in lowered or "*" in lowered:
        return True
    first = specifier.strip().split(None, 1)[0] if specifier.strip() else ""
    if first and first[0].isdigit() and not first.startswith(("==", ">=", "<=", "!=", "~=")):
        return True
    return False


def _satisfies_command(args: argparse.Namespace) -> int:
    kind = args.kind
    if kind == "auto":
        kind = "semver" if _looks_semver_specifier(args.specifier) else "pep440"
    try:
        if kind == "semver":
            matched = satisfies_semver(args.version, args.specifier)
        else:
            matched = satisfies_pep440(args.version, args.specifier, allow_prereleases=args.allow_prereleases)
    except SemverCageError as error:
        return _emit_error(args, error.code, error.detail)
    payload = {"allowed": matched, "kind": kind, "satisfies": matched}
    if args.json:
        _json_print(payload)
    else:
        print(("allow" if matched else "block") + " kind=" + kind)
    return 0 if matched else 1


def _read_requirements_path(path_text: str, max_bytes: int) -> bytes:
    if path_text == "-":
        return sys.stdin.buffer.read(max_bytes + 1)
    path = Path(path_text)
    with path.open("rb") as handle:
        return handle.read(max_bytes + 1)


def _audit_result_output(result: Any, args: argparse.Namespace) -> int:
    if args.json:
        _json_print(result.to_dict())
    else:
        state = "allow" if result.allowed else "block"
        print(state + " policy=" + result.policy + " findings=" + str(len(result.findings)))
        for finding in result.findings:
            location = ""
            if finding.line is not None:
                location = " line=" + str(finding.line)
            print(finding.severity + " " + finding.code + location + " " + _safe_text(finding.message))
    return 0 if result.allowed else 1


def _dispatch(args: argparse.Namespace) -> int:
    if args.command == "parse":
        return _parse_command(args)
    if args.command == "satisfies":
        return _satisfies_command(args)
    policy = _selected_policy(args)
    if args.command == "audit-req":
        result = audit_requirement(args.requirement, policy)
        return _audit_result_output(result, args)
    if args.command == "audit-requirements":
        try:
            data = _read_requirements_path(args.path, policy.max_input_bytes)
        except (OSError, UnicodeError) as error:
            return _emit_error(args, ERROR["INVALID_INPUT"], "cannot read requirements file: " + str(error))
        result = audit_requirements_txt(data, policy)
        return _audit_result_output(result, args)
    if args.command == "audit-upgrade":
        result = audit_upgrade(args.from_version, args.to_version, policy)
        return _audit_result_output(result, args)
    return _emit_error(args, ERROR["INVALID_INPUT"], "unknown command")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        raise
    try:
        return _dispatch(args)
    except SemverCageError as error:
        return _emit_error(args, error.code, error.detail)
    except (OSError, UnicodeError) as error:
        return _emit_error(args, ERROR["INVALID_INPUT"], str(error))
    except Exception as error:
        return _emit_error(args, ERROR["INTERNAL_ERROR"], "unhandled input processing failure: " + type(error).__name__)


def entrypoint() -> None:
    raise SystemExit(main())


if __name__ == "__main__":
    entrypoint()
