"""pysemvercage: bounded version parsing and dependency supply-chain auditing."""
from __future__ import annotations

from .audit import audit_pyproject, audit_requirement, audit_requirements_txt, audit_upgrade
from .errors import (
    ERROR_CODES,
    PYSEMVERCAGE_ERROR_CODES,
    Pep440ParseError,
    Pep440SpecifierError,
    PyprojectParseError,
    RequirementParseError,
    SemverCageError,
    SemverInputError,
    SemverParseError,
    SemverPolicyError,
    SemverSpecifierError,
    TomlParseError,
)
from .model import SemverAuditResult, SemverFinding
from .pep440 import Pep440Specifier, Pep440Version, compare_pep440, parse_pep440, parse_pep440_specifier, satisfies_pep440
from .policy import BALANCED_POLICY, CI_POLICY, STRICT_POLICY, SemverPolicy, get_policy, normalize_policy, policy_names
from .requirement import normalize_pep503_name
from .semver import SemVer, compare_semver, parse_semver, satisfies_semver

__version__ = "1.0.0"

__all__ = (
    "__version__",
    "BALANCED_POLICY",
    "CI_POLICY",
    "ERROR_CODES",
    "PYSEMVERCAGE_ERROR_CODES",
    "STRICT_POLICY",
    "Pep440ParseError",
    "Pep440Specifier",
    "Pep440SpecifierError",
    "Pep440Version",
    "PyprojectParseError",
    "RequirementParseError",
    "SemVer",
    "SemverAuditResult",
    "SemverCageError",
    "SemverFinding",
    "SemverInputError",
    "SemverParseError",
    "SemverPolicy",
    "SemverPolicyError",
    "SemverSpecifierError",
    "TomlParseError",
    "audit_pyproject",
    "audit_requirement",
    "audit_requirements_txt",
    "audit_upgrade",
    "compare_pep440",
    "compare_semver",
    "get_policy",
    "normalize_pep503_name",
    "normalize_policy",
    "parse_pep440",
    "parse_pep440_specifier",
    "parse_semver",
    "policy_names",
    "satisfies_pep440",
    "satisfies_semver",
)
