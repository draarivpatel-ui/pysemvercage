# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | Yes |
| < 1.0 | No |

Security fixes land on the latest 1.x release. Upgrade before reporting an issue that only reproduces on an older release.

## Reporting a vulnerability

Report suspected vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/draarivpatel-ui/pysemvercage/security/advisories/new). Do not open a public issue for an unpatched vulnerability.

Include:

- The affected pysemvercage version or commit.
- The Python version and operating system.
- The API or CLI command used.
- Whether the issue is a parser bypass, resource exhaustion, incorrect block decision, or packaging integrity problem.
- A minimal redacted input shape, expected behavior, and observed behavior.

Do not include real credentials, tokens, cookies, private keys, customer data, dependency files with secrets, or personal data in a report. Redact secrets before attaching logs.

## Acknowledgment and coordinated disclosure timeline

- We aim to acknowledge a vulnerability report within 3 business days.
- We aim to complete initial triage and severity assessment within 14 days.
- We aim to release a fix or documented mitigation within 90 days of confirming a vulnerability, sooner for high severity issues when practical.
- We coordinate public disclosure with the reporter. A public advisory is normally published after a fixed release is available or on a mutually agreed date.
- Credit is given in release notes and the advisory unless the reporter prefers otherwise.
- If a report is not accepted as a vulnerability, we will explain the reasoning before closing the advisory.

## Vulnerability handling process

1. Receive the private report through the GitHub security advisory.
2. Reproduce the issue, determine affected versions and assess severity.
3. Develop a fix with regression tests.
4. Publish the fixed state and prepare the advisory.
5. Publish coordinated disclosure notes with affected and fixed versions.

## Scope

In scope:

- ReDoS or other resource exhaustion in version, requirement, TOML, or specifier parsing.
- Incorrect acceptance of direct URLs, VCS references, malicious index options, weak hashes, package confusion patterns, downgrades, or prerelease drift.
- Malformed input that causes a traceback rather than a typed error or finding.
- Distribution files that differ from the source tree or contain unintended data.

Out of scope:

- Vulnerabilities in pip, PyPI, Git hosting providers, or Python itself.
- Malicious packages after a user intentionally disables the firewall decision.
- Social engineering unrelated to the parser or audit logic.
- Findings that require writing to a victim machine outside this library's API.

## Security design notes

The library is stdlib-only at runtime. It does not install packages, resolve requirements, evaluate environment markers, open network connections, execute shell commands, or follow nested requirements files. Audit functions return findings and leave enforcement to the caller.

The CLI exit code is part of the security boundary. An allowed result exits with zero. A blocked audit or unsatisfied specifier exits nonzero. Invalid input exits with a distinct nonzero code.
