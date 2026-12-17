"""Red Operator action audit log (SRS M01-06, P1; STD s.6/s.11).

Every operator-initiated action in a run -- reading the active exercise, starting recon,
running an engine, posting a finding, ending the exercise -- is recorded here as one JSON
line: **who** (actor), **what** (action), **when** (ts), the **exercise_run_id**, the
**result**, and a few safe, non-secret fields. This is the Red Operator's audited action
trail; it is distinct from the standard per-request diagnostic log.

Nothing sensitive is ever written. The standard forbids Authorization, Cookie and token
values in any log (STD s.11), so every string the caller passes is run through
:func:`scrub` before it is written, and the known sensitive keys are dropped outright. The
audit log would rather keep the record and redact a value than lose the trail, so scrub
replaces -- it does not raise.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

REDACTED = "<redacted>"
#: field names whose value is always a secret: dropped before anything else
_SENSITIVE_KEYS = frozenset(
    {"token", "authorization", "cookie", "password", "secret", "service_token", "api_key"}
)
#: value shapes that look like a credential, replaced wherever they appear in a string
_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]+"),  # a bearer token
    re.compile(r"[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+"),  # a JWT (three dot parts)
    re.compile(r"(?i)\b(?:token|secret|password|api[_-]?key)\s*[=:]\s*\S+"),  # key=value secret
    re.compile(r"\b[A-Fa-f0-9]{32,}\b"),  # a long hex blob (hashes / hex tokens)
)


def scrub(value: str) -> str:
    """Replace anything that looks like a credential in ``value`` with ``<redacted>``."""
    for pattern in _SECRET_PATTERNS:
        value = pattern.sub(REDACTED, value)
    return value


def _clean(value: Any) -> Any:
    """Scrub strings, recurse into dict/list, pass through other JSON scalars."""
    if isinstance(value, str):
        return scrub(value)
    if isinstance(value, Mapping):
        return {
            k: (REDACTED if k.lower() in _SENSITIVE_KEYS else _clean(v)) for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_clean(v) for v in value]
    return value


class AuditLog:
    """Append-only JSON-lines audit trail for one actor. Thread-unsafe by design (one run)."""

    def __init__(
        self,
        path: str | Path,
        *,
        actor: str = "red-operator",
        service: str = "red",
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
        echo: bool = True,
    ) -> None:
        self._path = Path(path)
        self._actor = actor
        self._service = service
        self._now = now
        self._echo = echo  # also emit to the stdlib logger (STD stdout JSON lines)

    def record(
        self,
        action: str,
        *,
        result: str,
        exercise_run_id: str | None,
        target: str | None = None,
        **fields: Any,
    ) -> dict[str, Any]:
        """Write one audit line and return it. ``fields`` are extra safe, non-secret values."""
        line: dict[str, Any] = {
            "ts": self._now().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "service": self._service,
            "event": "operator_action",
            "actor": self._actor,
            "action": action,
            "exercise_run_id": exercise_run_id,
            "target": target,
            "result": result,
        }
        for key, value in fields.items():
            if key in line:  # never let a caller override the audited core fields
                continue
            line[key] = REDACTED if key.lower() in _SENSITIVE_KEYS else _clean(value)
        line = {k: (scrub(v) if isinstance(v, str) else v) for k, v in line.items()}
        self._write(line)
        return line

    def _write(self, line: dict[str, Any]) -> None:
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with self._path.open("a", encoding="utf-8") as handle:
                # default=str renders UUIDs, timestamps and the like; values stay non-secret
                handle.write(json.dumps(line, default=str) + "\n")
        except OSError as exc:  # the audit log must never break the run
            log.warning("audit log write failed: %s", exc)
        if self._echo:
            log.info(
                "operator_action actor=%s action=%s result=%s exercise_run_id=%s",
                line["actor"],
                line["action"],
                line["result"],
                line["exercise_run_id"],
            )


__all__ = ["AuditLog", "REDACTED", "scrub"]
