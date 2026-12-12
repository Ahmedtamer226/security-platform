"""API-02 exercise correlation tagging (SRS M01-03, P0; DEP-02).

Every scoped Red request carries two headers so Blue can correlate lab
telemetry with the exercise ground truth (team plan p.2, p.16):

* ``X-Exercise-Run-ID``: the exercise's UUID v4 (canonical lower case).
* ``X-Attack-Stage``: one of ``recon | exploit | chain | verify``.

This module only *holds and validates* the values. Where the
``exercise_run_id`` comes from (GRC, run config, standalone fixture) stays
outside: callers build a :class:`CorrelationContext` and pass it to
``build_scoped_client``. The transport then overwrites both headers on every
request and redirect hop, so a caller can neither omit nor spoof them.
"""

from __future__ import annotations

import re
import threading
from enum import StrEnum

import httpx

from red_team.models.common import UUID4_PATTERN
from red_team.scope.errors import ScopeError

EXERCISE_RUN_ID_HEADER = "X-Exercise-Run-ID"
ATTACK_STAGE_HEADER = "X-Attack-Stage"


class AttackStage(StrEnum):
    """Allowed ``X-Attack-Stage`` values (team plan p.2)."""

    RECON = "recon"
    EXPLOIT = "exploit"
    CHAIN = "chain"
    VERIFY = "verify"


class CorrelationError(ScopeError):
    """Correlation metadata is missing or invalid; the request is never sent."""


def _validate_run_id(value: object) -> str:
    # fullmatch: a trailing newline must not slip past "$".
    if not isinstance(value, str) or re.fullmatch(UUID4_PATTERN, value) is None:
        raise CorrelationError("exercise_run_id must be a canonical lower-case UUID v4 string")
    return value


def _validate_stage(value: object) -> AttackStage:
    if isinstance(value, AttackStage):
        return value
    if isinstance(value, str):
        try:
            return AttackStage(value)
        except ValueError:
            pass
    allowed = "|".join(s.value for s in AttackStage)
    raise CorrelationError(f"attack stage must be one of {allowed}")


class CorrelationContext:
    """The exercise ID (fixed for the context's life) and the current attack stage.

    One context per exercise run. The stage changes as the campaign moves on
    (:meth:`set_stage`) and every later request carries the new value.
    """

    __slots__ = ("_exercise_run_id", "_lock", "_stage")

    def __init__(self, exercise_run_id: str, stage: AttackStage | str = AttackStage.RECON) -> None:
        self._exercise_run_id = _validate_run_id(exercise_run_id)
        self._stage = _validate_stage(stage)
        self._lock = threading.Lock()

    @property
    def exercise_run_id(self) -> str:
        return self._exercise_run_id

    @property
    def stage(self) -> AttackStage:
        return self._stage

    def set_stage(self, stage: AttackStage | str) -> None:
        """Move to another stage. An invalid value raises and keeps the old stage."""
        new_stage = _validate_stage(stage)
        with self._lock:
            self._stage = new_stage

    def headers(self) -> dict[str, str]:
        """A fresh header dict for one request (re-validated, so it is never stale)."""
        with self._lock:
            run_id, stage = self._exercise_run_id, self._stage
        return {
            EXERCISE_RUN_ID_HEADER: _validate_run_id(run_id),
            ATTACK_STAGE_HEADER: _validate_stage(stage).value,
        }

    def __repr__(self) -> str:
        return f"CorrelationContext(exercise_run_id={self._exercise_run_id!r}, stage={self._stage})"


def require_correlation(value: object) -> CorrelationContext:
    """Fail closed when a scoped client/transport is built without a context."""
    if not isinstance(value, CorrelationContext):
        raise CorrelationError(
            "a CorrelationContext is required: every scoped request must carry "
            f"{EXERCISE_RUN_ID_HEADER} and {ATTACK_STAGE_HEADER} (SRS M01-03)"
        )
    return value


def apply_correlation_headers(headers: httpx.Headers, context: CorrelationContext) -> None:
    """Overwrite both headers in place.

    ``httpx.Headers.__setitem__`` matches names case-insensitively and removes
    duplicate entries, so any caller-supplied value is replaced, not appended.
    """
    for name, value in context.headers().items():
        headers[name] = value
