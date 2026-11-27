# pysemvercage

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/draarivpatel-ui/pysemvercage/badge)](https://scorecard.dev/viewer/?uri=github.com/draarivpatel-ui/pysemvercage)

`pysemvercage` is a zero-dependency, stdlib-only Python security firewall for
strict SemVer 2.0.0, PEP 440 versions, PEP 508 requirement lines,
`requirements.txt` files, `pyproject.toml` dependency arrays, and version
upgrade decisions.

It is built for security gates that must not collapse when given hostile input.
Parsers are deterministic character scanners with explicit byte, identifier,
component, nesting, and line bounds. Version parsing does not use nested or
backtracking-heavy regular expressions.

## Features

- Strict SemVer 2.0.0 parsing and precedence comparison.
- PEP 440 parsing with epoch, release, prerelease, postrelease, devrelease,
  and local version segments.
- PEP 440 specifier support for `==`, `===`, `!=`, `<`, `<=`, `>`, `>=`, and `~=`.
- Safe bounded SemVer range matching with exact versions, comparison
  operators, wildcards, partial versions, caret ranges, tilde ranges, hyphen
  ranges, and `||` alternatives.
- PEP 508 requirement audit findings for unpinned dependencies, broad ranges,
  negative-only exclusions, wildcard specifiers, prerelease drift, direct URLs,
  VCS references, mutable branches or tags, local paths, and embedded URL
  credentials.
- `requirements.txt` audit findings for `--extra-index-url`, unexpected
  `--index-url` hosts, `--trusted-host`, `--find-links`, `--no-verify`, `--pre`,
  unsafe nested `-r` and `-c` includes, weak hashes, missing hashes, shell
  metacharacters, NUL bytes, Unicode line separator injection, CRLF injection,
  package normalization collisions, private-looking names, homoglyph-like
  names, duplicates, and conflicting duplicate entries.
- `pyproject.toml` auditing for `[project].dependencies`,
  `[project.optional-dependencies]`, and `[build-system].requires`.
- Upgrade auditing for downgrade attacks, major-version jumps, prerelease
  transitions, PEP 440 epoch changes, SemVer build metadata changes, and PEP
  440 local version changes.
- Frozen typed result objects, stable machine-readable `PYSEMVERCAGE_*` codes,
  severity levels, and strict, balanced, and ci policy presets.
- Python 3.9 through 3.13 support with no runtime dependencies.

## Install

```console
python3 -m pip install pysemvercage
```

For local development from a source checkout:

```console
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## Quick start

```python
from pysemvercage import (
    audit_requirement,
    audit_requirements_txt,
    audit_upgrade,
    compare_semver,
    parse_pep440,
    parse_semver,
    satisfies_pep440,
    satisfies_semver,
)

version = parse_semver("1.4.2-rc.1+build.7")
assert compare_semver("1.4.2-rc.1", "1.4.2") < 0
assert satisfies_semver("1.4.2", "^1.2.0")

pep440_version = parse_pep440("1!2.0rc1.post1.dev3+local.1")
assert satisfies_pep440("2.0", ">=1.0,<3.0")

result = audit_requirement("requests>=2.0", "strict")
assert result.blocked
for finding in result.findings:
    print(finding.severity, finding.code, finding.message)

requirements = """
--extra-index-url https://packages.invalid/simple
requests>=2.0
"""
report = audit_requirements_txt(requirements)
assert not report.allowed

upgrade = audit_upgrade("2.1.0", "1.9.9")
assert upgrade.blocked  # downgrade attack
```

## CLI

The module and console entry points have the same interface.

```console
python3 -m pysemvercage parse 1.2.3 --kind semver
python3 -m pysemvercage satisfies 1.2.3 '^1.0.0' --kind semver
python3 -m pysemvercage audit-req 'requests>=2.0' --json
python3 -m pysemvercage audit-requirements requirements.txt --strict
python3 -m pysemvercage audit-upgrade 1.2.3 1.2.4 --json
```

Exit codes:

- `0` means the parse or audit allowed the input, or the candidate satisfies
  the specifier.
- `1` means the candidate does not satisfy the specifier, or the audit policy
  blocks the input.
- `2` means the input, file, or arguments were invalid.

Hostile input is converted into typed errors or findings. The CLI does not
intentionally emit tracebacks for parser, audit, file, or encoding failures.

## Audit policies

`balanced` is the default. It blocks high and critical findings.

`strict` blocks medium, high, and critical findings. It also requires exact
`==` pins, strong per-artifact hashes, and does not permit major-version jumps.

`ci` uses the same blocking threshold as strict and is intended for locked CI
environments that need exact pins and hash evidence.

A custom immutable `SemverPolicy` can be supplied when an organization needs
different trusted index hosts, hash algorithms, numeric limits, private name
prefixes, or block severities.

```python
from pysemvercage import BALANCED_POLICY, audit_requirement

policy = BALANCED_POLICY.replace(
    trusted_index_hosts=("pypi.org", "files.pythonhosted.org", "packages.example.com"),
    allow_untrusted_index_hosts=False,
)
result = audit_requirement("demo==1.0.0", policy)
```

## Important finding codes

| Code | Meaning |
| --- | --- |
| `PYSEMVERCAGE_UNPINNED_DEPENDENCY` | no version constraint or artifact pin |
| `PYSEMVERCAGE_BROAD_SPECIFIER` | lower-bounded range without an upper bound |
| `PYSEMVERCAGE_NEGATIVE_ONLY_SPECIFIER` | only `!=` exclusions constrain the dependency |
| `PYSEMVERCAGE_WILDCARD_SPECIFIER` | wildcard permits unreviewed version drift |
| `PYSEMVERCAGE_PRERELEASE_SPECIFIER` | constraint admits prerelease or development versions |
| `PYSEMVERCAGE_DIRECT_URL_REFERENCE` | dependency bypasses package-index resolution |
| `PYSEMVERCAGE_VCS_URL_REFERENCE` | dependency is fetched from a VCS URL |
| `PYSEMVERCAGE_MUTABLE_VCS_REFERENCE` | VCS reference is absent, a branch, or a mutable tag |
| `PYSEMVERCAGE_LOCAL_PATH_REFERENCE` | dependency comes from a local path or file URL |
| `PYSEMVERCAGE_CREDENTIALS_IN_URL` | URL embeds a username or password |
| `PYSEMVERCAGE_INSECURE_HTTP_URL` | URL uses cleartext HTTP |
| `PYSEMVERCAGE_EXTRA_INDEX_URL` | extra index creates dependency confusion risk |
| `PYSEMVERCAGE_UNTRUSTED_INDEX_HOST` | index host is outside the trusted host policy |
| `PYSEMVERCAGE_TRUSTED_HOST` | pip TLS verification is disabled for a host |
| `PYSEMVERCAGE_FIND_LINKS` | artifact links bypass normal index provenance |
| `PYSEMVERCAGE_REQUIREMENT_TRAVERSAL` | nested include escapes the audit boundary |
| `PYSEMVERCAGE_WEAK_HASH` | md5 or sha1 hash is present |
| `PYSEMVERCAGE_MISSING_HASH` | strict hash pinning lacks a strong hash |
| `PYSEMVERCAGE_NAME_NORMALIZATION_COLLISION` | multiple spellings collapse under PEP 503 |
| `PYSEMVERCAGE_DUPLICATE_CONFLICTING_ENTRY` | duplicate entries do not agree |
| `PYSEMVERCAGE_DOWNGRADE_ATTACK` | target version is older than the current version |
| `PYSEMVERCAGE_MAJOR_VERSION_JUMP` | major jump exceeds policy |
| `PYSEMVERCAGE_PRERELEASE_TRANSITION` | upgrade enters or remains on a prerelease track |
| `PYSEMVERCAGE_BUILD_METADATA_CHANGE` | SemVer build metadata changed |
| `PYSEMVERCAGE_LOCAL_VERSION_CHANGE` | PEP 440 local labels changed |
| `PYSEMVERCAGE_EPOCH_CHANGE` | PEP 440 epoch changed |

Every finding has one of these severities: `critical`, `high`, `medium`,
`low`, or `info`.

## SemVer security behavior

The SemVer parser rejects:

- leading zeroes in numeric core components and numeric prerelease identifiers
- empty identifiers
- non-ASCII characters
- NUL, control, bidi, zero-width, and whitespace smuggling
- lone UTF-16 surrogates
- overlong versions, identifiers, identifier lists, and oversized numeric
  components

Build metadata is preserved for auditing but ignored for precedence, as SemVer
requires. `audit_upgrade` still treats build metadata changes as suspicious
because precedence equality can otherwise hide a different artifact.

The SemVer range language is intentionally bounded. It supports the operators
and wildcards commonly used in application constraints without implementing a
shell-like or evaluable language.

## PEP 440 security behavior

The PEP 440 parser implements epochs, release segments, prerelease aliases,
postreleases, devreleases, and local labels with deterministic normalization.
It accepts standard forms such as `1!2.0rc1.post1.dev3+local.1` and rejects
truncated suffixes, empty local labels, excess components, and unsafe Unicode
or control input.

Prerelease and development candidates do not satisfy specifiers by default
unless the caller allows prereleases or the specifier itself contains a
prerelease boundary. This conservative default avoids accidental installation
of unstable artifacts in automated gates.

## requirements.txt security behavior

The auditor understands inline comments, line continuations, editable lines,
hash options, nested includes, index options, direct URLs, bare archives, and
PEP 508 environment markers. It does not follow `-r` or `-c` includes. That is
intentional: a single-file audit reports the boundary crossing instead of
silently trusting attacker-controlled path recursion.

In strict and ci modes, install requirements need at least one strong
`sha256`, `sha384`, or `sha512` hash. `md5` and `sha1` are rejected as weak.
A `--require-hashes` line is useful context but does not replace per-artifact
hash evidence in this firewall.

## pyproject.toml behavior

`audit_pyproject` accepts either TOML text or an already decoded mapping. TOML
text is parsed by the same bounded stdlib-only subset parser on Python 3.9,
3.10, 3.11, 3.12, and 3.13. The subset supports ordinary project metadata:
tables, array tables, dotted keys, strings, numbers, booleans, arrays, and
inline tables. Unsupported or malformed TOML raises a typed error instead of
being guessed at. This avoids making audit behavior depend on whether the
running interpreter happens to include `tomllib`.

## ReDoS and resource exhaustion resistance

Version and requirement parsing is linear-scan oriented and explicitly bounded.
The library does not use catastrophic-backtracking regexes for version parsing.
Inputs containing long whitespace runs, repeated prerelease separators, long
build metadata, deeply nested TOML, huge requirement files, or repeated hash
options are rejected or truncated by policy before unbounded work occurs.

## Development

```console
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 examples/basic_versions.py
PYTHONPATH=src python3 examples/requirements_audit.py
PYTHONPATH=src python3 examples/upgrade_gate.py
python3 -m build
python3 scripts/check_dist.py dist
```

The package has no runtime dependencies. Build-time use of `python3 -m build`
is only a development convenience and is not imported by the library.

## Security reporting

Read [SECURITY.md](SECURITY.md) before reporting a vulnerability. Do not open
a public issue with exploit details.
