"""M02-01 GRC-driven target prioritisation (SRS M02-01, P0; team plan Step 2).

Input: the asset profiles GRC serves on API-01 (``GET /api/v1/assets/profile``,
STD s.4): ``{asset_id, hostname, ip_or_url, criticality_tier, mtd_minutes,
rpo_minutes, applicable_standards[]}``. Output: a :class:`TargetPlan`, the in-scope
targets in a deterministic, explainable order, plus the assets that were left out
and why.

Rules:

* **An asset profile never grants scope** (plan scope rule 7, M04-01). Every asset's
  target URL goes through :meth:`ScopeGuard.check`; anything it does not allow is
  listed in ``skipped`` with the guard's reason code and is never ranked. This
  module opens no connection: the guard only resolves names.
* **No invented URLs.** ``ip_or_url`` may be a bare IP address or hostname: the API-01
  contract allows it, but a bare value names no scheme or port, so it does not say
  which service to test. Red does not guess one. Such an asset is valid and parsed,
  but it is skipped with :attr:`TargetSkipReason.NO_TARGET_URL` until GRC sends a
  URL (open question for the GRC ``openapi.yaml``). A value that has a scheme is used
  exactly as sent; the scope guard refuses anything but the allowed schemes.
* **Order** (most important first), applied as one sort key:
  1. ``criticality_tier`` ascending: tier 1 is the most critical (the STD requires human
     approval before containing a tier 1-2 asset);
  2. regulatory exposure descending: the number of distinct
     ``applicable_standards`` (compared case-insensitively);
  3. ``mtd_minutes`` ascending: less tolerable downtime first;
  4. ``asset_id``, so equal assets always come out in the same order.
  The tier is GRC's authoritative criticality, so exposure only orders assets of the
  same tier.

Interim model: the asset schema is GRC-owned (STD s.11) and not yet in
``/shared/contracts/``. :class:`AssetProfile` mirrors the STD field list and is
replaced by the generated model once that schema is approved (STD s.10).
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from pydantic import Field, StrictInt, StrictStr, TypeAdapter, ValidationError

from red_team.models.common import ContractModel, UuidV4
from red_team.scope import ScopeGuard, ScopeReason

log = logging.getLogger(__name__)

_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")


class TargetSkipReason(StrEnum):
    """Why an asset is left out before the scope check (scope refusals use ``ScopeReason``)."""

    #: ``ip_or_url`` is a bare IP or hostname: no scheme/port, so no URL to test.
    NO_TARGET_URL = "no_target_url"


class AssetProfile(ContractModel):
    """One API-01 item (STD s.4). Closed like every shared object (STD s.2)."""

    asset_id: UuidV4
    hostname: StrictStr = Field(min_length=1, max_length=253)
    #: A URL, or a bare IP address or hostname (see :attr:`target_url`).
    ip_or_url: StrictStr = Field(min_length=1, max_length=2048)
    criticality_tier: StrictInt = Field(ge=1, le=4)
    mtd_minutes: StrictInt = Field(ge=0)
    rpo_minutes: StrictInt = Field(ge=0)
    applicable_standards: list[StrictStr]

    @property
    def target_url(self) -> str | None:
        """The URL recon would start from, or ``None`` when ``ip_or_url`` has no scheme.

        Exactly ``ip_or_url`` when it starts with ``scheme://`` (unchanged, not
        stripped); the scope guard then decides. A bare value gives ``None``: no
        scheme is invented.
        """
        return self.ip_or_url if _SCHEME_RE.match(self.ip_or_url) else None

    @property
    def regulatory_exposure(self) -> int:
        """Number of distinct applicable standards (``PCI-DSS`` = ``pci-dss``)."""
        return len({s.strip().casefold() for s in self.applicable_standards if s.strip()})


_ASSET_LIST = TypeAdapter(list[AssetProfile])


def parse_asset_profiles(data: Any) -> list[AssetProfile]:
    """Validate an API-01 response body (a JSON array of asset profiles).

    Raises ``pydantic.ValidationError`` on a malformed item and ``ValueError`` when an
    ``asset_id`` appears twice (GRC creates asset IDs; Red never rewrites one, STD s.2).
    """
    assets = _ASSET_LIST.validate_python(data)
    seen: set[str] = set()
    for asset in assets:
        key = str(asset.asset_id)
        if key in seen:
            raise ValueError(f"duplicate asset_id {key} in the asset profiles")
        seen.add(key)
    return assets


class AssetProfileError(ValueError):
    """An asset-profile document breaks API-01. The message names fields, never values.

    The message is a predicate (``"is not valid JSON"``, ``"breaks the API-01 contract
    at: 0.hostname"``, ``"contains a duplicate asset_id ..."``) so each caller can prefix
    its own subject: ``"response ..."`` (GRC) or ``"assets.json ..."`` (fixture).
    """


def _reject_constant(value: str) -> Any:
    raise ValueError(f"non-standard JSON constant {value}")


def decode_asset_profiles(body: bytes) -> list[AssetProfile]:
    """Strict API-01 validation of raw bytes: the one path for GRC responses and fixtures.

    UTF-8 JSON without ``NaN``/``Infinity``, then :func:`parse_asset_profiles`.
    """
    try:
        data = json.loads(body.decode("utf-8"), parse_constant=_reject_constant)
    except (ValueError, UnicodeDecodeError):
        raise AssetProfileError("is not valid JSON") from None  # .doc holds the whole body
    try:
        return parse_asset_profiles(data)
    except ValidationError as exc:
        fields = sorted({".".join(str(p) for p in e["loc"]) for e in exc.errors()})
        raise AssetProfileError(f"breaks the API-01 contract at: {', '.join(fields)}") from None
    except ValueError as exc:  # duplicate asset_id; the ID is a GRC identifier, not a secret
        raise AssetProfileError(f"contains a {exc}") from None


def load_asset_profiles(path: Path) -> list[AssetProfile]:
    """Read asset profiles from a JSON file (Standalone Mode or a test fixture)."""
    return parse_asset_profiles(json.loads(path.read_text(encoding="utf-8")))


@dataclass(frozen=True, slots=True)
class RankedTarget:
    """An in-scope asset and its place in the plan (``rank`` 1 = attack first)."""

    rank: int
    asset: AssetProfile
    target_url: str

    @property
    def sort_key(self) -> tuple[int, int, int, str]:
        """The values the order was decided on, for logs and the oral defence."""
        return _sort_key(self.asset)


@dataclass(frozen=True, slots=True)
class SkippedAsset:
    """An asset left out of the plan: no target URL, or the scope guard refused it."""

    asset: AssetProfile
    target_url: str | None
    reason: ScopeReason | TargetSkipReason
    detail: str


@dataclass(frozen=True, slots=True)
class TargetPlan:
    targets: tuple[RankedTarget, ...]
    skipped: tuple[SkippedAsset, ...]


def _sort_key(asset: AssetProfile) -> tuple[int, int, int, str]:
    return (
        asset.criticality_tier,
        -asset.regulatory_exposure,
        asset.mtd_minutes,
        str(asset.asset_id),
    )


def rank_targets(assets: Iterable[AssetProfile], guard: ScopeGuard) -> TargetPlan:
    """Scope-check every asset, then rank the allowed ones (see the module docstring)."""
    allowed: list[tuple[AssetProfile, str]] = []
    skipped: list[SkippedAsset] = []
    for asset in assets:
        url = asset.target_url
        if url is None:
            log.info(
                "target_skipped asset_id=%s reason=%s",
                asset.asset_id,
                TargetSkipReason.NO_TARGET_URL.value,
            )
            skipped.append(
                SkippedAsset(
                    asset,
                    None,
                    TargetSkipReason.NO_TARGET_URL,
                    "ip_or_url has no scheme; Red does not invent one",
                )
            )
            continue
        decision = guard.check(url)
        if decision.allowed:
            allowed.append((asset, url))
            continue
        log.info(
            "target_skipped asset_id=%s reason=%s host=%s",
            asset.asset_id,
            decision.reason.value,
            decision.host,
        )
        skipped.append(SkippedAsset(asset, url, decision.reason, decision.detail))

    allowed.sort(key=lambda item: _sort_key(item[0]))
    targets = tuple(
        RankedTarget(rank, asset, url) for rank, (asset, url) in enumerate(allowed, start=1)
    )
    skipped.sort(key=lambda s: str(s.asset.asset_id))
    return TargetPlan(targets=targets, skipped=tuple(skipped))
