# Contributing

## Ground rules

- Keep the runtime library dependency-free and stdlib-only.
- Support Python 3.9 through 3.13 from one source tree.
- Use deterministic bounded parsers. Do not introduce eval, shell execution,
  network access, or catastrophic-backtracking regular expressions.
- Preserve stable `PYSEMVERCAGE_*` finding and error codes whenever possible.
- Treat every hostile input as a typed error or audit finding, not a traceback.
- Do not weaken the strict or ci policies to make a test pass.

## Development setup

No runtime dependencies are required. Run tests directly from the source tree:

```console
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Run examples:

```console
PYTHONPATH=src python3 examples/basic_versions.py
PYTHONPATH=src python3 examples/requirements_audit.py
PYTHONPATH=src python3 examples/upgrade_gate.py
```

Build and inspect distributions:

```console
python3 -m pip install build
python3 -m build
python3 scripts/check_dist.py dist
```

## Test expectations

Add tests for every parser branch and every new finding. Include hostile input
cases, not only valid examples. Useful categories are:

- exact boundary lengths
- NUL and control characters
- bidi and zero-width characters
- lone UTF-16 surrogates
- oversized numeric components
- leading zeroes where forbidden
- ambiguous package name spellings
- direct URLs with credentials
- mixed line endings and line continuations
- prerelease and build metadata transitions
- CLI exit codes and JSON shape

Tests must use `unittest` and must not require network access.

## Coding style

Use compact, idiomatic Python. Keep type annotations compatible with Python
3.9. Runtime unions must use `typing.Union` or `typing.Optional`; do not use
the Python 3.10 union operator. Keep public result objects frozen and convert
mutable detail containers to immutable forms.

## Security reports

Follow [SECURITY.md](SECURITY.md). Do not attach live secrets, private package
indexes, credential-bearing URLs, or unredacted internal dependency files to
issues or pull requests.
