"""Structured assertion evaluation for PoC replay (R1, STD s.6.2).

Every ``subject x op`` combination has one defined meaning: either it is supported
(table :data:`SUPPORTED`, with the value type it needs) or the PoC is refused when
the replay is planned, before any request. Nothing is decided by guessing at run time.

Supported combinations:

==================  =======================  ===========================================
subject             ops                      value
==================  =======================  ===========================================
status              eq ne gt lt              integer
elapsed_ms          eq ne gt lt              integer or float
body_contains       contains not_contains    non-empty string (searched in the body text)
json_path_value     eq ne                    any scalar (strict types: true is not 1)
json_path_value     gt lt                    integer or float
json_path_value     contains not_contains    string (substring of a string, or an item
                                             of a list)
evidence_observed   eq ne                    boolean
==================  =======================  ===========================================

Verdicts are three-valued (:class:`Verdict`):

* an **absent** subject (path not found, body not JSON, wrong type to compare)
  never satisfies any assertion, ``ne`` and ``not_contains`` included. It is
  ``FAILS``, never ``HOLDS``, so a missing field can never look like proof;
* ``UNKNOWN`` comes only from a step that never ran, or from a probe that answered
  ``UNAVAILABLE``. The replay turns ``UNKNOWN`` into ``inconclusive``.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import StrEnum
from functools import cached_property
from typing import Any, Final

from red_team.models.poc import Assertion, AssertionOp, AssertionSubject
from red_team.verification.jsonpath import MISSING, JsonPathError, evaluate, parse_json_path
from red_team.verification.probes import Observation

_ORDER_OPS = frozenset({AssertionOp.EQ, AssertionOp.NE, AssertionOp.GT, AssertionOp.LT})
_EQ_OPS = frozenset({AssertionOp.EQ, AssertionOp.NE})
_CONTAINS_OPS = frozenset({AssertionOp.CONTAINS, AssertionOp.NOT_CONTAINS})

#: The ops each subject supports (value types are checked in :func:`check_supported`).
SUPPORTED: Final[dict[AssertionSubject, frozenset[AssertionOp]]] = {
    AssertionSubject.STATUS: _ORDER_OPS,
    AssertionSubject.ELAPSED_MS: _ORDER_OPS,
    AssertionSubject.BODY_CONTAINS: _CONTAINS_OPS,
    AssertionSubject.JSON_PATH_VALUE: _ORDER_OPS | _CONTAINS_OPS,
    AssertionSubject.EVIDENCE_OBSERVED: _EQ_OPS,
}


class AssertionSpecError(ValueError):
    """An assertion the replay cannot decide; raised when the replay is planned."""


class Verdict(StrEnum):
    HOLDS = "holds"
    FAILS = "fails"
    UNKNOWN = "unknown"


def _is_number(value: object) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def check_supported(assertion: Assertion) -> None:
    """Raise :class:`AssertionSpecError` unless ``assertion`` has a defined meaning."""
    subject, op, value = assertion.subject, assertion.op, assertion.value
    where = f"assertion on {assertion.step_id} ({subject.value} {op.value})"
    if op not in SUPPORTED[subject]:
        raise AssertionSpecError(f"{where}: operator not supported for this subject")
    if subject is AssertionSubject.STATUS:
        ok = isinstance(value, int) and not isinstance(value, bool)
    elif subject is AssertionSubject.ELAPSED_MS:
        ok = _is_number(value)
    elif subject is AssertionSubject.BODY_CONTAINS:
        ok = isinstance(value, str) and value != ""
    elif subject is AssertionSubject.EVIDENCE_OBSERVED:
        ok = isinstance(value, bool)
    else:  # json_path_value
        try:
            parse_json_path(assertion.json_path)
        except JsonPathError as exc:
            raise AssertionSpecError(f"{where}: {exc}") from None
        if op in (AssertionOp.GT, AssertionOp.LT):
            ok = _is_number(value)
        elif op in _CONTAINS_OPS:
            ok = isinstance(value, str)
        else:
            ok = True
    if not ok:
        raise AssertionSpecError(f"{where}: value has the wrong type")


@dataclass(frozen=True, slots=True)
class Exchange:
    """One step's response as the replay saw it. In-process only; never logged."""

    step_id: str
    status: int
    body: bytes = field(repr=False)
    elapsed_ms: float
    #: Lower-cased response header names (M02-02 session_fixation needs Set-Cookie).
    #: Never logged or included in repr: a session id is as sensitive as the body.
    headers: dict[str, str] = field(default_factory=dict, repr=False)


@dataclass
class ParsedResponse:
    """An exchange whose body is decoded once, on first use."""

    exchange: Exchange

    @cached_property
    def text(self) -> str:
        return self.exchange.body.decode("utf-8", errors="replace")

    @cached_property
    def document(self) -> Any:
        try:
            return json.loads(self.exchange.body.decode("utf-8"), parse_constant=_no_constant)
        except (UnicodeDecodeError, ValueError):
            return MISSING


def _no_constant(_name: str) -> Any:
    raise ValueError("NaN and Infinity are not JSON")


def parsed(exchange: Exchange) -> ParsedResponse:
    """A view of ``exchange`` that decodes the body once, on first use."""
    return ParsedResponse(exchange)


def _equal(left: Any, right: Any) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left is right
    if _is_number(left) and _is_number(right):
        return left == right
    if isinstance(left, str) and isinstance(right, str):
        return left == right
    return False


def _compare(op: AssertionOp, subject: Any, value: Any) -> bool:
    if subject is MISSING:
        return False
    if op is AssertionOp.EQ:
        return _equal(subject, value)
    if op is AssertionOp.NE:
        return not _equal(subject, value) and _comparable(subject, value)
    if op in (AssertionOp.GT, AssertionOp.LT):
        if not (_is_number(subject) and _is_number(value)):
            return False
        return subject > value if op is AssertionOp.GT else subject < value
    if isinstance(subject, str) and isinstance(value, str):
        inside = value in subject
    elif isinstance(subject, list):
        inside = any(_equal(item, value) for item in subject)
    else:
        return False
    return inside if op is AssertionOp.CONTAINS else not inside


def _comparable(subject: Any, value: Any) -> bool:
    """``ne`` needs a subject of the value's kind: absent or other kinds never satisfy it."""
    if isinstance(value, bool):
        return isinstance(subject, bool)
    if _is_number(value):
        return _is_number(subject)
    return isinstance(subject, str)


def evaluate_assertion(
    assertion: Assertion, response: ParsedResponse | None, evidence: Observation | None
) -> Verdict:
    """The verdict of one (already :func:`check_supported`) assertion.

    ``response`` is ``None`` when the step never ran; ``evidence`` is the probe's
    answer for that step (``None`` when no probe was asked).
    """
    if response is None:
        return Verdict.UNKNOWN
    subject = assertion.subject
    exchange = response.exchange
    if subject is AssertionSubject.EVIDENCE_OBSERVED:
        if evidence is None or evidence is Observation.UNAVAILABLE:
            return Verdict.UNKNOWN
        actual: Any = evidence is Observation.OBSERVED
    elif subject is AssertionSubject.STATUS:
        actual = exchange.status
    elif subject is AssertionSubject.ELAPSED_MS:
        actual = exchange.elapsed_ms
    elif subject is AssertionSubject.BODY_CONTAINS:
        actual = response.text
    else:
        document = response.document
        actual = MISSING if document is MISSING else evaluate(document, assertion.json_path or "")
    return Verdict.HOLDS if _compare(assertion.op, actual, assertion.value) else Verdict.FAILS
