"""UTC helpers that follow the shared standard (STD s.2).

Outgoing timestamps are UTC, ISO 8601, whole seconds, ``Z`` suffix
(``2026-12-15T10:30:00Z``). Incoming ones may carry up to 6 fraction digits.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime

_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$")


def parse_utc(value: str) -> datetime:
    """Parse a shared-format timestamp. Anything else is refused."""
    if not isinstance(value, str) or not _UTC_RE.match(value):
        raise ValueError(f"not a UTC ISO 8601 timestamp with Z suffix: {value!r}")
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def to_utc(dt: datetime) -> datetime:
    """Return ``dt`` as an aware UTC datetime (naive input is treated as UTC)."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def fmt_utc(dt: datetime) -> str:
    """Format as ``YYYY-MM-DDTHH:MM:SSZ`` (fractions truncated, never rounded)."""
    return to_utc(dt).isoformat(timespec="seconds").replace("+00:00", "Z")


def now_utc() -> datetime:
    return datetime.now(UTC)
