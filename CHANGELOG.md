# Changelog

## 1.0.0

Initial production release.

### Added

- Strict bounded SemVer 2.0.0 parser, comparator, and safe range matcher.
- Bounded PEP 440 parser, comparator, and specifier engine.
- PEP 508 requirement auditing for pinning, breadth, direct references, VCS
  mutability, URL credentials, package confusion, and prerelease drift.
- requirements.txt auditing for index confusion, TLS verification bypasses,
  unsafe includes, hash weaknesses, shell metacharacters, line-ending
  injection, duplicates, and normalization collisions.
- pyproject.toml dependency auditing through a bounded stdlib-only TOML subset
  parser that behaves consistently on Python 3.9 through 3.13.
- Upgrade auditing for downgrades, major jumps, prerelease transitions, build
  metadata changes, local version changes, and epoch changes.
- Immutable typed findings, audit results, errors, and policy presets.
- Command line interface with parse, satisfies, audit-req,
  audit-requirements, and audit-upgrade subcommands.
- Wheel typing marker, source distribution checks, examples, documentation,
  CI matrix, and hardened release workflow.
