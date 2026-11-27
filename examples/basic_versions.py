#!/usr/bin/env python3
"""Basic SemVer and PEP 440 parsing and matching example."""
from __future__ import annotations

from pysemvercage import compare_pep440, compare_semver, parse_pep440, parse_semver, satisfies_pep440, satisfies_semver


def main() -> int:
    semver = parse_semver("1.4.2-rc.1+build.7")
    print("semver canonical:", semver.canonical())
    print("semver precedence compare:", compare_semver("1.4.2-rc.1", "1.4.2"))
    print("semver caret range:", satisfies_semver("1.4.2", "^1.2.0"))

    pep440 = parse_pep440("1!2.0rc1.post1.dev3+local.1")
    print("pep440 canonical:", pep440.canonical())
    print("pep440 compare:", compare_pep440("2.0", "2.0.post1"))
    print("pep440 range:", satisfies_pep440("2.0", ">=1.0,<3.0"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
