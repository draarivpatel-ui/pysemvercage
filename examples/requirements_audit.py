#!/usr/bin/env python3
"""Audit safe and hostile requirements.txt input."""
from __future__ import annotations

from pysemvercage import audit_requirements_txt

SAFE_REQUIREMENTS = """requests==2.32.5 --hash=sha256:{digest}
urllib3==2.5.0 --hash=sha256:{digest2}
""".format(digest="a" * 64, digest2="b" * 64)

HOSTILE_REQUIREMENTS = """--extra-index-url https://packages.invalid/simple
--trusted-host packages.invalid
requests>=2.0
internal_tool==1.0.0
internal-tool==1.0.1
evil @ git+https://example.invalid/repo.git
"""


def print_report(title: str, report) -> None:
    print(title + ":", "allow" if report.allowed else "block")
    for finding in report.findings:
        print(" ", finding.severity, finding.code, finding.message)


def main() -> int:
    safe = audit_requirements_txt(SAFE_REQUIREMENTS, "strict")
    hostile = audit_requirements_txt(HOSTILE_REQUIREMENTS, "balanced")
    print_report("safe requirements", safe)
    print_report("hostile requirements", hostile)
    if not safe.allowed or hostile.allowed:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
