"""Shared data conventions (Shared Technical Standards §2).

- Shared IDs are canonical lowercase UUID v4 strings. Receivers never rewrite them, so
  we validate the exact string instead of converting it to uuid.UUID.
- Timestamps are UTC ISO 8601 ending in `Z`. Up to 6 fractional digits are accepted.
- Contract models forbid unknown fields (additionalProperties: false -> HTTP 422).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, StringConstraints

UUID4_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
UTC_TS_PATTERN = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$"
CWE_PATTERN = r"^CWE-[0-9]{1,5}$"
MITRE_PATTERN = r"^T[0-9]{4}(\.[0-9]{3})?$"
CVSS31_PATTERN = r"^CVSS:3\.1/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]$"
STEP_ID_PATTERN = r"^s([1-9]|10)$"


def parse_utc(value: str) -> datetime:
    """Parse a contract timestamp (already pattern-checked) into an aware UTC datetime."""
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(UTC)


def _check_timestamp(value: str) -> str:
    parse_utc(value)  # raises ValueError for impossible dates such as month 13
    return value


def format_utc(dt: datetime, *, micro: bool = False) -> str:
    """Format a datetime as the contract's UTC string.

    Whole seconds by default (what senders must send); `micro=True` keeps microseconds,
    which receivers accept and which `next_since` cursors need to stay precise.
    """
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    dt = dt.astimezone(UTC)
    if micro:
        return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def utcnow() -> datetime:
    return datetime.now(UTC)


Uuid4 = Annotated[str, StringConstraints(pattern=UUID4_PATTERN)]
UtcTimestamp = Annotated[
    str, StringConstraints(pattern=UTC_TS_PATTERN), AfterValidator(_check_timestamp)
]
Cwe = Annotated[str, StringConstraints(pattern=CWE_PATTERN)]
MitreId = Annotated[str, StringConstraints(pattern=MITRE_PATTERN)]
CvssVector = Annotated[str, StringConstraints(pattern=CVSS31_PATTERN)]
StepId = Annotated[str, StringConstraints(pattern=STEP_ID_PATTERN)]


class StrictModel(BaseModel):
    """Base for contract payloads: unknown fields rejected, no silent type coercion."""

    model_config = ConfigDict(extra="forbid", strict=True)


class ApiModel(BaseModel):
    """Base for GRC-internal request bodies (UI endpoints): unknown fields rejected."""

    model_config = ConfigDict(extra="forbid")
