"""Immutable public result models for pysemvercage."""
from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Dict, Mapping, Optional, Tuple

from ._immutable import harden_frozen_dataclass

SEVERITY_ORDER: Dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def severity_rank(severity: str) -> int:
    return SEVERITY_ORDER.get(severity, -1)


def _freeze_detail(value: Any, active: set) -> Any:
    if value is None or isinstance(value, (str, bytes, int, float, bool)):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    identity = id(value)
    if identity in active:
        raise ValueError("recursive containers cannot be frozen safely")
    if isinstance(value, Mapping):
        active.add(identity)
        try:
            copied = {}
            for key, item in value.items():
                copied[_freeze_detail(key, active)] = _freeze_detail(item, active)
            return MappingProxyType(copied)
        finally:
            active.discard(identity)
    if isinstance(value, (list, tuple)):
        active.add(identity)
        try:
            return tuple(_freeze_detail(item, active) for item in value)
        finally:
            active.discard(identity)
    if isinstance(value, (set, frozenset)):
        active.add(identity)
        try:
            return frozenset(_freeze_detail(item, active) for item in value)
        finally:
            active.discard(identity)
    raise TypeError("unsupported mutable or opaque object cannot be frozen safely")


def freeze_detail(value: Any) -> Any:
    try:
        return _freeze_detail(value, set())
    except RecursionError as error:
        raise TypeError("detail container nesting is too deep to freeze safely") from error


@harden_frozen_dataclass
@dataclass(frozen=True)
class SemverFinding:
    """One machine readable syntax, policy, or supply-chain security finding."""

    code: str
    message: str
    severity: str = "high"
    line: Optional[int] = None
    column: Optional[int] = None
    source: Optional[str] = None
    details: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.severity not in SEVERITY_ORDER:
            raise ValueError("unknown severity " + repr(self.severity))
        object.__setattr__(self, "details", freeze_detail(dict(self.details)))

    def to_dict(self) -> Dict[str, Any]:
        output: Dict[str, Any] = {
            "code": self.code,
            "message": self.message,
            "severity": self.severity,
        }
        if self.line is not None:
            output["line"] = self.line
        if self.column is not None:
            output["column"] = self.column
        if self.source is not None:
            output["source"] = self.source
        if self.details:
            output["details"] = dict(self.details)
        return output


@harden_frozen_dataclass
@dataclass(frozen=True)
class SemverAuditResult:
    """Non-mutating audit result with a policy-derived allow or block decision."""

    allowed: bool
    findings: Tuple[SemverFinding, ...] = field(default_factory=tuple)
    subject: str = ""
    policy: str = "custom"
    stats: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "findings", tuple(self.findings))
        object.__setattr__(self, "stats", freeze_detail(dict(self.stats)))

    @property
    def blocked(self) -> bool:
        return not self.allowed

    @property
    def highest_severity(self) -> Optional[str]:
        if not self.findings:
            return None
        return max((finding.severity for finding in self.findings), key=severity_rank)

    def severity_counts(self) -> Dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowed": self.allowed,
            "blocked": self.blocked,
            "subject": self.subject,
            "policy": self.policy,
            "highest_severity": self.highest_severity,
            "severity_counts": self.severity_counts(),
            "findings": [finding.to_dict() for finding in self.findings],
            "stats": dict(self.stats),
        }
