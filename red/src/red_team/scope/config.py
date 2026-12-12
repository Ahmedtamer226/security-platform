"""Allowlist configuration for the scope guard (M04-01).

Two layers decide what is allowed:

1. **Hard-coded safety floor (this module, in code).** Address ranges that can
   never be admitted, whatever the config says: public internet addresses,
   cloud-metadata / link-local, unspecified, multicast, broadcast and
   reserved space. The SRS calls M04-01 a *hard-coded* guardrail; this floor is
   what makes it hard-coded. Editing the YAML cannot widen scope past it.

2. **Operator allowlist (YAML config).** The explicit entries a human has
   approved: hostnames (e.g. ``localhost``, ``juice-shop.lab``) and networks
   (``127.0.0.1/32``, the Docker lab subnet). The team plan requires these to
   live in config, not code, so the lab subnet can change without a code edit.

A config entry that falls outside the floor (for example ``8.8.8.0/24``) is
rejected when the config is loaded, so the service refuses to start rather
than running with an unsafe scope.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Annotated

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from red_team.scope.errors import ScopeConfigError

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

# --------------------------------------------------------------------------
# Hard-coded safety floor
# --------------------------------------------------------------------------

#: Ranges that are always denied, even if an allowlisted network overlaps them.
#: 169.254.0.0/16 covers the AWS/GCP/Azure metadata endpoint 169.254.169.254.
#: Python's ``ipaddress`` treats link-local as "private", so it must be listed
#: explicitly - relying on ``is_private`` alone would let metadata through.
ALWAYS_DENIED_NETWORKS: tuple[IPNetwork, ...] = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",  # "this network" / unspecified
        "169.254.0.0/16",  # IPv4 link-local, cloud metadata
        "100.64.0.0/10",  # carrier-grade NAT (not lab space)
        "224.0.0.0/4",  # multicast
        "240.0.0.0/4",  # reserved + limited broadcast
        "::/128",  # IPv6 unspecified
        "fe80::/10",  # IPv6 link-local
        "ff00::/8",  # IPv6 multicast
        "fd00:ec2::254/128",  # AWS IPv6 metadata endpoint
    )
)

#: Schemes the guard will ever consider. Config may narrow this, never widen it.
SUPPORTED_SCHEMES: frozenset[str] = frozenset({"http", "https"})


def normalize_ip(ip: IPAddress) -> IPAddress:
    """Collapse IPv4-mapped IPv6 (``::ffff:8.8.8.8``) to plain IPv4.

    Without this, ``::ffff:8.8.8.8`` would be compared as IPv6 and could slip
    past IPv4 rules.
    """
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def is_hard_denied(ip: IPAddress) -> bool:
    """True if ``ip`` is inside the hard-coded safety floor's deny set."""
    ip = normalize_ip(ip)
    if any(ip in net for net in ALWAYS_DENIED_NETWORKS if net.version == ip.version):
        return True
    # Anything globally routable is public internet: never a lab target.
    return bool(ip.is_global)


def _network_is_lab_safe(net: IPNetwork) -> bool:
    """A network may be allowlisted only if it is loopback or private lab space
    and does not overlap any always-denied range."""
    if not (net.is_loopback or net.is_private):
        return False
    return not any(net.overlaps(d) for d in ALWAYS_DENIED_NETWORKS if d.version == net.version)


# --------------------------------------------------------------------------
# Operator allowlist (loaded from YAML)
# --------------------------------------------------------------------------

Hostname = Annotated[str, Field(min_length=1, max_length=253)]


class ScopeConfig(BaseModel):
    """Validated allowlist. Immutable once loaded."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    version: int = Field(1, ge=1, le=1)
    allowed_hosts: frozenset[Hostname] = Field(default_factory=frozenset)
    allowed_networks: tuple[IPNetwork, ...] = Field(default_factory=tuple)
    allowed_schemes: frozenset[str] = Field(default=frozenset({"http", "https"}))
    #: Team plan rule 2 allows a hostname into scope if it "resolves inside an
    #: already-approved subnet". We default to False (stricter): a DNS name must
    #: also be explicitly listed. IP literals are unaffected.
    admit_unlisted_hosts_in_allowed_networks: bool = False

    @field_validator("allowed_hosts", mode="before")
    @classmethod
    def _normalize_hosts(cls, v: object) -> frozenset[str]:
        if v is None:
            return frozenset()
        if not isinstance(v, list | tuple | set | frozenset):
            raise ValueError("allowed_hosts must be a list")
        hosts = set()
        for h in v:
            if not isinstance(h, str):
                raise ValueError(f"host entry must be a string: {h!r}")
            h = h.strip().lower().rstrip(".")
            if not h or "*" in h or "/" in h or ":" in h:
                # No wildcards: every host is an explicit, human-approved entry.
                raise ValueError(f"invalid host entry (no wildcards, ports or paths): {h!r}")
            try:
                ipaddress.ip_address(h)
            except ValueError:
                hosts.add(h)
            else:
                raise ValueError(f"put IP addresses in allowed_networks, not allowed_hosts: {h!r}")
        return frozenset(hosts)

    @field_validator("allowed_networks", mode="before")
    @classmethod
    def _parse_networks(cls, v: object) -> tuple[IPNetwork, ...]:
        if v is None:
            return ()
        if not isinstance(v, list | tuple):
            raise ValueError("allowed_networks must be a list")
        nets = []
        for raw in v:
            try:
                net = ipaddress.ip_network(str(raw), strict=True)
            except ValueError as exc:
                raise ValueError(f"invalid network {raw!r}: {exc}") from exc
            if not _network_is_lab_safe(net):
                raise ValueError(
                    f"network {net} is not lab-safe: only loopback/private ranges that avoid "
                    "link-local, metadata, multicast and reserved space may be allowlisted"
                )
            nets.append(net)
        return tuple(nets)

    @field_validator("allowed_schemes", mode="before")
    @classmethod
    def _check_schemes(cls, v: object) -> frozenset[str]:
        if not isinstance(v, list | tuple | set | frozenset):
            raise ValueError("allowed_schemes must be a list")
        schemes = frozenset(str(s).lower() for s in v)
        unsupported = schemes - SUPPORTED_SCHEMES
        if unsupported:
            raise ValueError(f"unsupported schemes {sorted(unsupported)}; allowed: http, https")
        if not schemes:
            raise ValueError("allowed_schemes must not be empty")
        return schemes


def load_scope_config(path: str | Path) -> ScopeConfig:
    """Load and validate a YAML allowlist. Any problem raises ScopeConfigError."""
    path = Path(path)
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ScopeConfigError(f"scope config not found: {path}") from exc
    except yaml.YAMLError as exc:
        raise ScopeConfigError(f"scope config is not valid YAML: {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ScopeConfigError(f"scope config must be a mapping: {path}")
    try:
        return ScopeConfig.model_validate(raw)
    except ValidationError as exc:
        raise ScopeConfigError(f"invalid scope config {path}: {exc}") from exc
