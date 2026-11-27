"""Immutable security policy objects and validated presets."""
from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional, Tuple, Union

from ._immutable import harden_frozen_dataclass
from .errors import PYSEMVERCAGE_ERROR_CODES as ERROR
from .errors import SemverPolicyError
from .model import SEVERITY_ORDER

DEFAULT_TRUSTED_INDEX_HOSTS = ("pypi.org", "files.pythonhosted.org")
DEFAULT_PRIVATE_PREFIXES = ("internal-", "corp-", "private-", "company-")
DEFAULT_HASH_ALGORITHMS = ("sha256", "sha384", "sha512")
DEFAULT_BLOCK_SEVERITIES = ("critical", "high")
STRICT_BLOCK_SEVERITIES = ("critical", "high", "medium")


def _invalid_policy(message: str, field_name: str) -> SemverPolicyError:
    return SemverPolicyError(ERROR["INVALID_POLICY"], message + " for " + field_name)


def _validate_bool(instance: "SemverPolicy", name: str) -> None:
    if type(getattr(instance, name)) is not bool:
        raise _invalid_policy("expected a boolean", name)


def _validate_int(instance: "SemverPolicy", name: str, minimum: int, maximum: int) -> None:
    value = getattr(instance, name)
    if type(value) is not int or value < minimum or value > maximum:
        raise _invalid_policy("expected an integer between " + str(minimum) + " and " + str(maximum), name)


def _freeze_string_tuple(value: Iterable[str], field_name: str, maximum: int, item_maximum: int) -> Tuple[str, ...]:
    if isinstance(value, (str, bytes, bytearray, memoryview)):
        raw_items = (value,)
    else:
        try:
            raw_items = tuple(value)
        except TypeError:
            raise _invalid_policy("expected an iterable of strings", field_name)
    if len(raw_items) > maximum:
        raise _invalid_policy("at most " + str(maximum) + " items are supported", field_name)
    output = []
    for item in raw_items:
        if type(item) is not str:
            raise _invalid_policy("items must be strings", field_name)
        if not item:
            raise _invalid_policy("items must not be empty", field_name)
        if len(item) > item_maximum:
            raise _invalid_policy("items are limited to " + str(item_maximum) + " characters", field_name)
        if any(ord(character) < 0x20 or ord(character) == 0x7F for character in item):
            raise _invalid_policy("items must not contain control characters", field_name)
        output.append(item)
    return tuple(output)


@harden_frozen_dataclass
@dataclass(frozen=True)
class SemverPolicy:
    """Immutable parser resource bounds and supply-chain audit policy.

    The default values are conservative. Presets named strict, balanced, and ci
    are provided by STRICT_POLICY, BALANCED_POLICY, and CI_POLICY.
    """

    name: str = "custom"
    max_input_bytes: int = 1048576
    max_version_bytes: int = 256
    max_identifier_bytes: int = 64
    max_identifiers: int = 32
    max_release_parts: int = 16
    max_numeric_value: int = 2147483647
    max_requirement_bytes: int = 8192
    max_requirements_lines: int = 2048
    max_findings: int = 512
    max_marker_bytes: int = 2048
    max_major_jump: int = 1
    require_exact_pins: bool = False
    require_hashes: bool = False
    allow_prereleases: bool = False
    allow_direct_urls: bool = False
    allow_vcs_urls: bool = False
    allow_local_paths: bool = False
    allow_extra_index_urls: bool = False
    allow_untrusted_index_hosts: bool = False
    allow_build_metadata_change: bool = False
    allow_local_version_change: bool = False
    trusted_index_hosts: Tuple[str, ...] = field(default=DEFAULT_TRUSTED_INDEX_HOSTS)
    private_name_prefixes: Tuple[str, ...] = field(default=DEFAULT_PRIVATE_PREFIXES)
    allowed_hash_algorithms: Tuple[str, ...] = field(default=DEFAULT_HASH_ALGORITHMS)
    block_severities: Tuple[str, ...] = field(default=DEFAULT_BLOCK_SEVERITIES)

    def __post_init__(self) -> None:
        if type(self.name) is not str or not self.name or len(self.name) > 64:
            raise _invalid_policy("expected a non-empty name of at most 64 characters", "name")
        for name in (
            "require_exact_pins",
            "require_hashes",
            "allow_prereleases",
            "allow_direct_urls",
            "allow_vcs_urls",
            "allow_local_paths",
            "allow_extra_index_urls",
            "allow_untrusted_index_hosts",
            "allow_build_metadata_change",
            "allow_local_version_change",
        ):
            _validate_bool(self, name)
        for name, minimum, maximum in (
            ("max_input_bytes", 128, 67108864),
            ("max_version_bytes", 16, 8192),
            ("max_identifier_bytes", 8, 512),
            ("max_identifiers", 2, 256),
            ("max_release_parts", 1, 128),
            ("max_numeric_value", 255, 9223372036854775807),
            ("max_requirement_bytes", 128, 1048576),
            ("max_requirements_lines", 1, 100000),
            ("max_findings", 1, 10000),
            ("max_marker_bytes", 64, 65536),
            ("max_major_jump", 0, 1000000),
        ):
            _validate_int(self, name, minimum, maximum)
        object.__setattr__(
            self,
            "trusted_index_hosts",
            tuple(item.lower().rstrip(".") for item in _freeze_string_tuple(self.trusted_index_hosts, "trusted_index_hosts", 64, 253)),
        )
        object.__setattr__(
            self,
            "private_name_prefixes",
            tuple(item.lower() for item in _freeze_string_tuple(self.private_name_prefixes, "private_name_prefixes", 64, 128)),
        )
        object.__setattr__(
            self,
            "allowed_hash_algorithms",
            tuple(item.lower() for item in _freeze_string_tuple(self.allowed_hash_algorithms, "allowed_hash_algorithms", 32, 64)),
        )
        severities = _freeze_string_tuple(self.block_severities, "block_severities", len(SEVERITY_ORDER), 16)
        unknown = [item for item in severities if item not in SEVERITY_ORDER]
        if unknown:
            raise _invalid_policy("unknown severity " + repr(unknown[0]), "block_severities")
        object.__setattr__(self, "block_severities", tuple(sorted(set(severities), key=lambda item: SEVERITY_ORDER[item], reverse=True)))
        if not self.allowed_hash_algorithms:
            raise _invalid_policy("at least one hash algorithm is required", "allowed_hash_algorithms")
        weak = [item for item in self.allowed_hash_algorithms if item in ("md5", "sha1")]
        if weak:
            raise _invalid_policy("weak hash algorithms cannot be allowed", "allowed_hash_algorithms")

    def replace(self, **changes: Any) -> "SemverPolicy":
        return dataclasses.replace(self, **changes)

    def blocks(self, severity: str) -> bool:
        return severity in self.block_severities

    def is_host_trusted(self, host: str) -> bool:
        normalized = host.lower().rstrip(".")
        if normalized in self.trusted_index_hosts:
            return True
        return any(normalized.endswith("." + trusted) for trusted in self.trusted_index_hosts)


STRICT_POLICY = SemverPolicy(
    name="strict",
    require_exact_pins=True,
    require_hashes=True,
    allow_prereleases=False,
    block_severities=STRICT_BLOCK_SEVERITIES,
    max_major_jump=0,
)

BALANCED_POLICY = SemverPolicy(
    name="balanced",
    require_exact_pins=False,
    require_hashes=False,
    allow_prereleases=False,
    block_severities=DEFAULT_BLOCK_SEVERITIES,
    max_major_jump=1,
)

CI_POLICY = SemverPolicy(
    name="ci",
    require_exact_pins=True,
    require_hashes=True,
    allow_prereleases=False,
    block_severities=STRICT_BLOCK_SEVERITIES,
    max_major_jump=0,
)

_POLICIES = {
    "strict": STRICT_POLICY,
    "balanced": BALANCED_POLICY,
    "ci": CI_POLICY,
}


def get_policy(policy: Optional[Union[str, SemverPolicy]] = None) -> SemverPolicy:
    if policy is None:
        return BALANCED_POLICY
    if isinstance(policy, SemverPolicy):
        return policy
    if type(policy) is str:
        normalized = policy.lower().strip()
        if normalized in _POLICIES:
            return _POLICIES[normalized]
    raise SemverPolicyError(ERROR["INVALID_POLICY"], "unknown policy " + repr(policy))


def normalize_policy(policy: Optional[Union[str, SemverPolicy]] = None) -> SemverPolicy:
    return get_policy(policy)


def policy_names() -> Tuple[str, ...]:
    return tuple(sorted(_POLICIES))
