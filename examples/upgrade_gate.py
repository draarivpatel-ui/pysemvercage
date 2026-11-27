#!/usr/bin/env python3
"""Example upgrade gate for CI dependency review."""
from __future__ import annotations

from pysemvercage import audit_pyproject, audit_upgrade

PYPROJECT = """
[build-system]
requires = ["setuptools==80.9.0"]
build-backend = "setuptools.build_meta"

[project]
name = "demo"
version = "1.0.0"
dependencies = ["requests==2.32.5"]

[project.optional-dependencies]
test = ["pytest==8.4.2"]
"""


def show_upgrade(current: str, target: str) -> bool:
    result = audit_upgrade(current, target, "balanced")
    print(current, "to", target + ":", "allow" if result.allowed else "block")
    for finding in result.findings:
        print(" ", finding.severity, finding.code, finding.message)
    return result.allowed


def main() -> int:
    pyproject = audit_pyproject(PYPROJECT, "balanced")
    print("pyproject:", "allow" if pyproject.allowed else "block")
    normal = show_upgrade("1.4.2", "1.4.3")
    downgrade = show_upgrade("2.1.0", "1.9.9")
    prerelease = show_upgrade("1.4.2", "1.5.0rc1")
    if not pyproject.allowed or not normal or downgrade or prerelease:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
