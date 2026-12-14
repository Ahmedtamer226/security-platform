"""R1 assertion semantics: every subject x op is defined, verdicts are strict and three-valued."""

from __future__ import annotations

import itertools
import json
from typing import Any

import pytest

from red_team.models.poc import Assertion, AssertionOp, AssertionSubject
from red_team.verification.assertions import (
    SUPPORTED,
    AssertionSpecError,
    Exchange,
    Verdict,
    check_supported,
    evaluate_assertion,
    parsed,
)
from red_team.verification.probes import Observation

S, OP = AssertionSubject, AssertionOp
VALID_VALUE = {
    S.STATUS: 200,
    S.ELAPSED_MS: 1500,
    S.BODY_CONTAINS: "marker",
    S.EVIDENCE_OBSERVED: True,
}


def make(subject: S, op: OP, value: Any, path: str | None = None) -> Assertion:
    if subject is S.JSON_PATH_VALUE and path is None:
        path = "$.a"
    return Assertion.model_validate(
        {
            "step_id": "s1",
            "subject": subject.value,
            "op": op.value,
            "value": value,
            "json_path": path,
        }
    )


def response(body: Any = b"", status: int = 200, elapsed_ms: float = 10.0):
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    return parsed(Exchange("s1", status, raw, elapsed_ms))


# ---- the subject x op table ---------------------------------------------------------------


@pytest.mark.parametrize(("subject", "op"), list(itertools.product(S, OP)))
def test_every_combination_is_either_supported_or_refused(subject: S, op: OP) -> None:
    if subject is S.JSON_PATH_VALUE:
        value: Any = 3 if op in (OP.GT, OP.LT) else "x"
    else:
        value = VALID_VALUE[subject]
    assertion = make(subject, op, value)
    if op in SUPPORTED[subject]:
        check_supported(assertion)
    else:
        with pytest.raises(AssertionSpecError, match="operator not supported"):
            check_supported(assertion)


@pytest.mark.parametrize(
    ("subject", "op", "value"),
    [
        (S.STATUS, OP.EQ, "200"),
        (S.STATUS, OP.EQ, True),
        (S.STATUS, OP.EQ, 200.0),
        (S.ELAPSED_MS, OP.GT, "fast"),
        (S.ELAPSED_MS, OP.GT, False),
        (S.BODY_CONTAINS, OP.CONTAINS, 5),
        (S.BODY_CONTAINS, OP.CONTAINS, ""),
        (S.EVIDENCE_OBSERVED, OP.EQ, 1),
        (S.EVIDENCE_OBSERVED, OP.EQ, "true"),
        (S.JSON_PATH_VALUE, OP.GT, "3"),
        (S.JSON_PATH_VALUE, OP.LT, True),
        (S.JSON_PATH_VALUE, OP.CONTAINS, 3),
    ],
)
def test_values_of_the_wrong_type_are_refused(subject: S, op: OP, value: Any) -> None:
    with pytest.raises(AssertionSpecError, match="wrong type"):
        check_supported(make(subject, op, value))


def test_an_unsupported_json_path_is_refused() -> None:
    with pytest.raises(AssertionSpecError, match="unsupported JSONPath"):
        check_supported(make(S.JSON_PATH_VALUE, OP.EQ, 1, "$..a"))


# ---- verdicts -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("assertion", "resp", "verdict"),
    [
        (make(S.STATUS, OP.EQ, 200), response(), Verdict.HOLDS),
        (make(S.STATUS, OP.NE, 200), response(), Verdict.FAILS),
        (make(S.STATUS, OP.GT, 399), response(status=403), Verdict.HOLDS),
        (make(S.STATUS, OP.LT, 300), response(status=403), Verdict.FAILS),
        (make(S.ELAPSED_MS, OP.GT, 1000), response(elapsed_ms=2500.5), Verdict.HOLDS),
        (make(S.ELAPSED_MS, OP.LT, 1000.0), response(elapsed_ms=2500.5), Verdict.FAILS),
        (make(S.BODY_CONTAINS, OP.CONTAINS, "mark"), response(b"<p>marker</p>"), Verdict.HOLDS),
        (make(S.BODY_CONTAINS, OP.NOT_CONTAINS, "mark"), response(b"<p>marker</p>"), Verdict.FAILS),
        (make(S.BODY_CONTAINS, OP.NOT_CONTAINS, "zzz"), response(b"\xff\xfe"), Verdict.HOLDS),
        (make(S.JSON_PATH_VALUE, OP.EQ, 2), response({"a": 2}), Verdict.HOLDS),
        (make(S.JSON_PATH_VALUE, OP.EQ, 2), response({"a": 2.0}), Verdict.HOLDS),
        (make(S.JSON_PATH_VALUE, OP.EQ, 1), response({"a": True}), Verdict.FAILS),
        (make(S.JSON_PATH_VALUE, OP.EQ, True), response({"a": 1}), Verdict.FAILS),
        (make(S.JSON_PATH_VALUE, OP.EQ, True), response({"a": True}), Verdict.HOLDS),
        (make(S.JSON_PATH_VALUE, OP.EQ, "x"), response({"a": "x"}), Verdict.HOLDS),
        (make(S.JSON_PATH_VALUE, OP.EQ, "1"), response({"a": 1}), Verdict.FAILS),
        (make(S.JSON_PATH_VALUE, OP.EQ, 1), response({"a": None}), Verdict.FAILS),
        (make(S.JSON_PATH_VALUE, OP.NE, 1), response({"a": 2}), Verdict.HOLDS),
        (make(S.JSON_PATH_VALUE, OP.NE, False), response({"a": True}), Verdict.HOLDS),
        (make(S.JSON_PATH_VALUE, OP.NE, "x"), response({"a": "y"}), Verdict.HOLDS),
        # an absent, null or differently-typed subject never satisfies "ne"
        (make(S.JSON_PATH_VALUE, OP.NE, 1), response({"b": 2}), Verdict.FAILS),
        (make(S.JSON_PATH_VALUE, OP.NE, 1), response({"a": None}), Verdict.FAILS),
        (make(S.JSON_PATH_VALUE, OP.NE, 1), response({"a": "2"}), Verdict.FAILS),
        (make(S.JSON_PATH_VALUE, OP.NE, False), response({"a": 0}), Verdict.FAILS),
        (make(S.JSON_PATH_VALUE, OP.NE, 1), response(b"<html>not json</html>"), Verdict.FAILS),
        (make(S.JSON_PATH_VALUE, OP.NE, 1), response(b'{"a": NaN}'), Verdict.FAILS),
        (make(S.JSON_PATH_VALUE, OP.GT, 1), response({"a": 2}), Verdict.HOLDS),
        (make(S.JSON_PATH_VALUE, OP.LT, 1), response({"a": 2}), Verdict.FAILS),
        (make(S.JSON_PATH_VALUE, OP.GT, 1), response({"a": "9"}), Verdict.FAILS),
        (make(S.JSON_PATH_VALUE, OP.GT, 0), response({"a": True}), Verdict.FAILS),
        (make(S.JSON_PATH_VALUE, OP.CONTAINS, "adm"), response({"a": "admin"}), Verdict.HOLDS),
        (
            make(S.JSON_PATH_VALUE, OP.CONTAINS, "admin"),
            response({"a": ["user", "admin"]}),
            Verdict.HOLDS,
        ),
        (
            make(S.JSON_PATH_VALUE, OP.NOT_CONTAINS, "admin"),
            response({"a": ["user"]}),
            Verdict.HOLDS,
        ),
        (make(S.JSON_PATH_VALUE, OP.NOT_CONTAINS, "adm"), response({"a": "user"}), Verdict.HOLDS),
        (make(S.JSON_PATH_VALUE, OP.NOT_CONTAINS, "adm"), response({"a": 5}), Verdict.FAILS),
        (make(S.JSON_PATH_VALUE, OP.NOT_CONTAINS, "adm"), response({"b": 1}), Verdict.FAILS),
        (make(S.JSON_PATH_VALUE, OP.CONTAINS, "x"), response({"a": {"x": 1}}), Verdict.FAILS),
    ],
)
def test_verdicts(assertion: Assertion, resp, verdict: Verdict) -> None:
    check_supported(assertion)
    assert evaluate_assertion(assertion, resp, None) is verdict


@pytest.mark.parametrize(
    ("op", "value", "observation", "verdict"),
    [
        (OP.EQ, True, Observation.OBSERVED, Verdict.HOLDS),
        (OP.EQ, True, Observation.NOT_OBSERVED, Verdict.FAILS),
        (OP.NE, True, Observation.NOT_OBSERVED, Verdict.HOLDS),
        (OP.EQ, False, Observation.NOT_OBSERVED, Verdict.HOLDS),
        (OP.EQ, True, Observation.UNAVAILABLE, Verdict.UNKNOWN),
        (OP.EQ, False, Observation.UNAVAILABLE, Verdict.UNKNOWN),
        (OP.EQ, True, None, Verdict.UNKNOWN),
    ],
)
def test_evidence_comes_only_from_the_probe(op, value, observation, verdict) -> None:
    assertion = make(S.EVIDENCE_OBSERVED, op, value)
    assert evaluate_assertion(assertion, response(b"anything"), observation) is verdict


def test_a_step_that_never_ran_is_unknown() -> None:
    assert evaluate_assertion(make(S.STATUS, OP.EQ, 200), None, None) is Verdict.UNKNOWN


def test_exchange_repr_hides_the_body() -> None:
    assert "secret-body" not in repr(Exchange("s1", 200, b"secret-body", 1.0))
