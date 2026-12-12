"""Conventions shared by every Red Team contract model (DEP-01 schema freeze).

* Timestamps: UTC, ISO 8601, ``Z`` suffix (``2026-12-15T10:30:00Z``). Input may
  carry up to 6 fraction digits; output is always truncated to whole seconds.
* Shared entity IDs (asset_id, exercise_run_id, finding_id, poc_id): UUID v4.
* Local IDs (``ep-001``, ``form-001``, ``s1``) never leave their object.
* ``extra="forbid"``: an unknown field is an error, so field-name drift
  between Red, Blue and GRC is caught at validation time, not on Day 10.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Annotated

from pydantic import (
    UUID4,
    AwareDatetime,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    PlainSerializer,
    Strict,
)

# ---- regex patterns (mirrored 1:1 in the JSON Schemas) ----------------------

UTC_TIMESTAMP_PATTERN = r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$"
ENDPOINT_ID_PATTERN = r"^ep-\d{3,}$"
FORM_ID_PATTERN = r"^form-\d{3,}$"
STEP_ID_PATTERN = r"^s([1-9]|10)$"  # PoC v1.0: s1..s10
HTTP_URL_PATTERN = r"^https?://[^\s]+$"
CWE_PATTERN = r"^CWE-\d{1,5}$"
MITRE_ATTACK_PATTERN = r"^T\d{4}(\.\d{3})?$"
CVSS31_VECTOR_PATTERN = (
    r"^CVSS:3\.1/AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]$"
)
JSON_PATH_PATTERN = r"^\$.*$"
UUID4_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"

_UTC_RE = re.compile(UTC_TIMESTAMP_PATTERN)
_UUID4_RE = re.compile(UUID4_PATTERN)


def _require_z_suffix(value: object) -> object:
    """Accept only ``...Z`` strings (or aware datetimes already in UTC)."""
    if isinstance(value, str):
        if not _UTC_RE.match(value):
            raise ValueError("timestamp must be UTC ISO 8601 with a 'Z' suffix")
        return value
    if isinstance(value, datetime):
        if value.tzinfo is None or value.utcoffset() != timedelta(0):
            raise ValueError("datetime must be timezone-aware UTC")
        return value
    raise ValueError("timestamp must be a string")


def _serialize_utc(value: datetime) -> str:
    """Outgoing form: UTC, whole seconds, ``Z`` suffix - ``2026-12-15T10:30:00Z``.

    Shared Technical Standards s.2: senders truncate fractions (never round);
    receivers accept up to 6 fraction digits, which ``_require_z_suffix`` and
    the schema pattern still do. ``isoformat(timespec="seconds")`` truncates.
    """
    utc = value.astimezone(UTC)
    return utc.isoformat(timespec="seconds").removesuffix("+00:00") + "Z"


UtcTimestamp = Annotated[
    AwareDatetime,
    BeforeValidator(_require_z_suffix),
    PlainSerializer(_serialize_utc, return_type=str, when_used="json"),
]


def _require_canonical_uuid(value: object) -> object:
    """Only lower-case, hyphenated UUID v4 strings - same as the JSON Schema pattern.

    ``fullmatch``, not ``match``: with ``match`` the pattern's ``$`` also matches
    just before a trailing newline, so ``"<uuid>\\n"`` would pass this check and
    rely on pydantic's UUID parser to reject it. Non-string values (``uuid.UUID``
    objects built in Python code) are left to pydantic's ``UUID4`` type, which
    still enforces version 4.
    """
    if isinstance(value, str) and _UUID4_RE.fullmatch(value) is None:
        raise ValueError("must be a canonical lower-case UUID v4 string")
    return value


UuidV4 = Annotated[UUID4, BeforeValidator(_require_canonical_uuid)]

# Strict primitives: no "6.1" -> 6.1 or "true" -> True coercion, matching JSON Schema.
# (A strict float still accepts a JSON integer such as 10.)
StrictNumber = Annotated[float, Strict()]

HttpUrlStr = Annotated[str, Field(pattern=HTTP_URL_PATTERN, max_length=2048)]
EndpointId = Annotated[str, Field(pattern=ENDPOINT_ID_PATTERN)]
FormId = Annotated[str, Field(pattern=FORM_ID_PATTERN)]
StepId = Annotated[str, Field(pattern=STEP_ID_PATTERN)]
JsonPath = Annotated[str, Field(pattern=JSON_PATH_PATTERN, max_length=512)]


class HttpMethod(StrEnum):
    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    PATCH = "PATCH"
    DELETE = "DELETE"
    HEAD = "HEAD"
    OPTIONS = "OPTIONS"


class ContractModel(BaseModel):
    """Base for every model that crosses a service boundary."""

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=False,  # never silently alter payload bytes
        validate_assignment=True,
        use_enum_values=False,
    )
